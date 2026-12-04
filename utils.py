import logging


logging.getLogger("scapy").setLevel(logging.CRITICAL)
import os
import re
import sys
import warnings
from itertools import combinations
import numpy as np
import pandas as pd
import tldextract
#import tlsh
from datasketch import MinHash
from nilsimsa import compare_digests, Nilsimsa
from scapy.layers.dns import DNSQR
from scapy.layers.inet import UDP
from scipy.stats import entropy, skew, kurtosis
from collections import Counter, defaultdict
import math

def split_dns_query(query_name):
    extracted = tldextract.extract(query_name)
    subdomain = extracted.subdomain
    main_domain = f"{extracted.domain}.{extracted.suffix}"
    return subdomain, main_domain

def compute_windowed_pairs_for_group(group, main_domain, window_sizes, hashing_method):
    results = []

    total_length = len(group)

    # Iterate over each window size
    for window_size in window_sizes:
        index = 0
        # Apply fixed window logic
        for start in range(0, total_length, window_size):
            window = group.iloc[start:start + window_size]

            # Generate all pairs of rows within the window
            for (i, row_a), (j, row_b) in combinations(window.iterrows(), 2):
                if hashing_method == 'min_hash':
                    score = row_a['Hash'].jaccard(row_b['Hash'])
                elif hashing_method == 'nilsimsa':
                    score = compare_digests(row_a['Hash'], row_b['Hash'])
                elif hashing_method == 'sim_hash':
                    score = row_a['Hash'].distance(row_b['Hash'])
                #elif hashing_method == 'tlsh':
                #    score = 300 if (row_a['Hash'] == 'TNULL' or row_b['Hash'] == 'TNULL') else tlsh.diff(row_a['Hash'],
                #                                                                                         row_b['Hash'])

                # Store the result with metadata
                entry = {
                    'Window_Size': window_size,
                    'Window_Index': index,
                    'Main_Domain': main_domain,
                    'Malicious': row_a['Malicious'],
                    'Malware': row_a['Malware'],
                    'Domain1': row_a['Query_Name'],
                    'Domain2': row_b['Query_Name'],
                    'Score': score
                }
                if 'Action' in row_a:
                    entry['Action'] = row_a['Action']
                results.append(entry)

            index +=1

    return pd.DataFrame(results)


def compute_window_tasks(group_data, main_domain, window_sizes, hashing_method, num_parts):
    tasks = []
    total_length = len(group_data)

    # Iterate over each window size
    for window_size in window_sizes:
        # Skip if the group is smaller than the window size
        # if total_length < window_size:
        #     continue

        for start_index in range(0, total_length, window_size):
            window = group_data.iloc[start_index:start_index + window_size]
            if window.empty or len(window) < window_size:
                continue

            task = (window_size, start_index, window, main_domain, hashing_method, num_parts)
            tasks.append(task)
    return tasks

def process_window(task):
    window_size, start_index, window, main_domain, hashing_method = task
    results = []

    # Generate all pairs of rows within the window
    for (i, row_a), (j, row_b) in combinations(window.iterrows(), 2):
        if hashing_method == 'min_hash':
            score = row_a['Hash'].jaccard(row_b['Hash'])
        elif hashing_method == 'nilsimsa':
            score = compare_digests(row_a['Hash'], row_b['Hash'])
        elif hashing_method == 'sim_hash':
            score = row_a['Hash'].distance(row_b['Hash'])
        #elif hashing_method == 'tlsh':
        #    score = 300 if (row_a['Hash'] == 'TNULL' or row_b['Hash'] == 'TNULL') else tlsh.diff(row_a['Hash'], row_b['Hash'])

        # Store the result with metadata
        results.append({
            'Window_Size': window_size,
            'Window_Index': start_index,
            'Main_Domain': main_domain,
            'Malicious': row_a['Malicious'],
            'Malware': row_a['Malware'],
            #'Action': row_a['Action'],
            'Domain1': row_a['Query_Name'],
            'Domain2': row_b['Query_Name'],
            'Score': score
        })
    return results

def compute_statistics(values):
    arr = np.asarray(values, dtype=float)
    mn = arr.min()
    mx = arr.max()

    stats_dict = {}
    stats_dict["mean"] = np.mean(arr)
    stats_dict["median"] = np.median(arr)
    stats_dict["q1"] = np.quantile(arr, 0.25)
    stats_dict["q3"] = np.quantile(arr, 0.75)
    stats_dict["variance"] = np.var(arr)
    stats_dict["range"] = float(mx - mn)
    stats_dict["min"] = float(mn)
    stats_dict["max"] = float(mx)

    return stats_dict

def shannon_entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    probs = [count / len(s) for count in counts.values()]
    return -sum(p * math.log2(p) for p in probs)

def process_window_2(task):
    window_size, start_index, window, main_domain, hashing_method, num_parts = task
    row_features = {
        'Malicious': window.iloc[-1]['Malicious'],
        'Malware': window.iloc[-1]['Malware'],
        'Main_Domain': main_domain,
        'Window_Size': window_size,
        'Window_Index': start_index,
    }
    try:
        row_features['Action'] = window.iloc[-1]['Action']
        row_features['File'] = window.iloc[-1]['File']
    except KeyError:
        pass

    for p in range(num_parts):
        sims = []
        entropies = []

        # Generate all pairs of rows within the window
        for (i, row_a), (j, row_b) in combinations(window.iterrows(), 2):
            hash1 = row_a["part_hashes"][p]
            hash2 = row_b["part_hashes"][p]
            score = compare_digests(hash1, hash2)
            sims.append(score)

        stats_dict = compute_statistics(sims)

        # Insert them into row_features with a part-specific prefix
        prefix = f"part{p + 1}"
        for stat_name, stat_value in stats_dict.items():
            col_name = f"{prefix}_{stat_name}"  # e.g. part1_mean, part1_median, ...
            row_features[col_name] = stat_value

    return row_features

def numerical_char_ratio(s: str) -> float:
    if s is None:
        return 0.0
    s = str(s)
    if len(s) == 0:
        return 0.0
    num_digits = sum(ch.isdigit() for ch in s)
    return num_digits / len(s)

def distinct_char_ratio(s: str) -> float:
    if s is None:
        return 0.0
    s = str(s)
    if len(s) == 0:
        return 0.0
    return len(set(s)) / len(s)

def ngram_diversity(s: str, n: int = 3, normalize: bool = True) -> float:
    """
    Ratio of unique n-grams to total n-grams (or unique count if normalize=False).
    For len(s) < n: returns 0.0
    """
    if not isinstance(s, str):
        s = "" if s is None else str(s)
    L = len(s)
    if L < n:
        return 0.0
    grams = [s[i:i+n] for i in range(L - n + 1)]
    uniq = len(set(grams))
    if not normalize:
        return float(uniq)
    return float(uniq) / float(len(grams))


def safe_div(a: float, b: float, eps: float = 1e-9) -> float:
    return float(a) / float(b + eps)

def split_into_parts(subdomain: str, num_parts: int = 4) -> list:
    """
    Splits 'subdomain' into num_parts roughly equal-sized segments.
    Returns a list of strings (the parts).
    """
    length = len(subdomain)
    if length == 0:
        return [""] * num_parts

    chunk_size = length // num_parts
    remainder = length % num_parts
    parts = []
    start = 0
    for i in range(num_parts):
        extra = 1 if i < remainder else 0
        end = start + chunk_size + extra
        parts.append(subdomain[start:end])
        start = end

    return parts

def casing_and_char_stats(s: str) -> dict:
    s = "" if s is None else str(s)
    L = len(s)
    if L == 0:
        return {
            "lower_ratio": 0.0,
            "upper_ratio": 0.0,
            "upper_lower_ratio": 0.0,
        }

    lower = sum(ch.islower() for ch in s)
    upper = sum(ch.isupper() for ch in s)

    eps = 1e-9
    return {
        "lower_ratio": lower / L,
        "upper_ratio": upper / L,
        "upper_lower_ratio": upper / (lower + eps),
    }

def process_window_3(task):
    window_size, start_index, window, main_domain, hashing_method, num_parts = task
    row_features = {
        'Malicious': window.iloc[-1]['Malicious'],
        'Malware': window.iloc[-1]['Malware'],
        'Main_Domain': main_domain,
        'Window_Size': window_size,
        'Window_Index': start_index,
    }
    try:
        row_features['Action'] = window.iloc[-1]['Action']
    except KeyError:
        pass
    try:
        row_features['File'] = window.iloc[-1]['File']
    except KeyError:
        pass

    entropies = []
    query_lengths = []
    distinct_char_ratios = []
    numerical_char_ratios = []
    lower_ratios = []
    upper_ratios = []
    upper_lower_ratios = []
    for subdomain in window["Subdomain"]:  # ggf. Spaltenname anpassen
        ent = shannon_entropy(subdomain)
        entropies.append(ent)
        query_lengths.append(len(subdomain))
        distinct_char_ratios.append(distinct_char_ratio(subdomain))
        numerical_char_ratios.append(numerical_char_ratio(subdomain))
        lower_ratios.append(casing_and_char_stats(subdomain)["lower_ratio"])
        upper_ratios.append(casing_and_char_stats(subdomain)["upper_ratio"])
        upper_lower_ratios.append(casing_and_char_stats(subdomain)["upper_lower_ratio"])

    stats_dict = compute_statistics(entropies)
    for stat_name, stat_value in stats_dict.items():
        row_features[f"entropy_{stat_name}"] = stat_value

    stats_dict = compute_statistics(query_lengths)
    for stat_name, stat_value in stats_dict.items():
        row_features[f"query_length_{stat_name}"] = stat_value

    stats_dict = compute_statistics(distinct_char_ratios)
    for stat_name, stat_value in stats_dict.items():
        row_features[f"distinct_char_ratio_{stat_name}"] = stat_value

    stats_dict = compute_statistics(numerical_char_ratios)
    for stat_name, stat_value in stats_dict.items():
        row_features[f"numerical_char_ratio_{stat_name}"] = stat_value

    for stat_name, stat_value in compute_statistics(lower_ratios).items():
        row_features[f"lower_ratio_{stat_name}"] = stat_value
    for stat_name, stat_value in compute_statistics(upper_ratios).items():
        row_features[f"upper_ratio_{stat_name}"] = stat_value
    for stat_name, stat_value in compute_statistics(upper_lower_ratios).items():
        row_features[f"upper_lower_ratio_{stat_name}"] = stat_value

    timestamps = window["Timestamp"].to_numpy()
    #timestamps = np.sort(timestamps)
    deltas = np.diff(timestamps)

    for stat_name, stat_value in compute_statistics(deltas).items():
        row_features[f"delta_t_{stat_name}"] = stat_value

    subdomains = [
        "" if sd is None or (isinstance(sd, float) and np.isnan(sd)) else str(sd)
        for sd in window["Subdomain"]
    ]

    subdomain_counts = Counter(subdomains)

    num_unique = len(subdomain_counts)
    window_len = len(subdomains)

    row_features["unique_subdomains_abs"] = num_unique
    row_features["unique_subdomains_ratio"] = num_unique / window_len if window_len > 0 else 0.0

    # Dominance of the most frequent subdomain (idle ≈ 1.0)
    most_common_count = subdomain_counts.most_common(1)[0][1] if window_len > 0 else 0
    row_features["subdomain_dominance_ratio"] = most_common_count / window_len if window_len > 0 else 0.0

    win = window.copy()
    # win["part_hashes"] = win["Subdomain"].apply(
    #     lambda sd: [compute_nilsimsa_digest(p) for p in split_into_parts(sd, num_parts)]
    # )
    # win["single_hashes"] = win["Subdomain"].apply(compute_nilsimsa_digest)

    ###  1-Segment feature computation (single_hashes) ###
    sims_by_metric = defaultdict(list)

    for (i, row_a), (j, row_b) in combinations(win.iterrows(), 2):
        hash1 = row_a["single_hashes"]
        hash2 = row_b["single_hashes"]

        if hashing_method == 'nilsimsa':
            sims_by_metric['nilsimsa'].append(compare_digests(hash1, hash2))
        elif hashing_method == 'simhash':
            sims_by_metric['nilsimsa'].append(hash1.distance(hash2))
        elif hashing_method == 'minhash':
            sims_by_metric['nilsimsa'].append(hash1.jaccard(hash2))
        #elif hashing_method == 'tlsh':
        #    sims_by_metric['nilsimsa'] = 300 if (hash1 == 'TNULL' or hash2 == 'TNULL') else tlsh.diff(hash1, hash2)



    for metric_name, scores in sims_by_metric.items():
        stats_dict = compute_statistics(scores)
        for stat_name, stat_value in stats_dict.items():
            col_name = f"single_{metric_name}_{stat_name}"
            row_features[col_name] = stat_value

    part_stats_cache = {}  # part_stats_cache[p][metric_name][stat_name] = value
    for p in range(num_parts):
        sims_by_metric = defaultdict(list)

        # Generate all pairs of rows within the window
        for (i, row_a), (j, row_b) in combinations(win.iterrows(), 2):
            hash1 = row_a["part_hashes"][p]
            hash2 = row_b["part_hashes"][p]
            if hashing_method == 'nilsimsa':
                sims_by_metric['nilsimsa'].append(compare_digests(hash1, hash2))
            elif hashing_method == 'simhash':
                sims_by_metric['nilsimsa'].append(hash1.distance(hash2))
            elif hashing_method == 'minhash':
                sims_by_metric['nilsimsa'].append(hash1.jaccard(hash2))
            #elif hashing_method == 'tlsh':
            #    sims_by_metric['nilsimsa'] = 300 if (hash1 == 'TNULL' or hash2 == 'TNULL') else tlsh.diff(hash1, hash2)


        # Insert them into row_features with a part-specific prefix
        part_stats_cache.setdefault(p, {})
        for metric_name, scores in sims_by_metric.items():
            stats_dict = compute_statistics(scores)
            part_stats_cache[p][metric_name] = dict(stats_dict)  # keep for deltas
            for stat_name, stat_value in stats_dict.items():
                col_name = f"part{p + 1}_{metric_name}_{stat_name}"
                row_features[col_name] = stat_value

    return row_features

def hamming_similarity(hash1, hash2):
    a = bytes.fromhex(hash1)
    b = bytes.fromhex(hash2)
    xor = int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')
    return 1.0 - (bin(xor).count('1') / 256.0)  # 256 bits in Nilsimsa

def calculate_entropy(series):
    series = pd.Series(series).dropna()
    value, counts = np.unique(series, return_counts=True)
    return entropy(counts)


def compute_metrics(data, tlsh=False):
    warnings.simplefilter("ignore", category=RuntimeWarning)
    if tlsh:
        return pd.Series({
            'mean': data.mean(),
            'median': data.median(),
            'min': data.min(),
            'max': data.max(),
            'range': data.max() - data.min(),
            'variance': data.var(),
            'entropy': calculate_entropy(data),
            'q1': data.quantile(0.25),
            'q3': data.quantile(0.75),
        })
    else:
        return pd.Series({
            'mean': data.mean(),
            'median': data.median(),
            #'std': data.std(),
            'min': data.min(),
            'max': data.max(),
            #'count': data.count(),
            'range': data.max() - data.min(),
            'variance': data.var(),
            'skewness': skew(data, bias=False),
            'kurtosis': kurtosis(data, fisher=True),
            'entropy': calculate_entropy(data),
            'q1': data.quantile(0.25),
            'q3': data.quantile(0.75),
        })


def extract_main_domain(subdomain):
    parts = subdomain.split('.')
    if len(parts) > 2:
        return '.'.join(parts[-2:])
    return subdomain


def compute_nilsimsa_digest(subdomain):
    nilsimsa = Nilsimsa(subdomain)
    return nilsimsa.hexdigest()


def compute_minhash_digest(data, num_perm=256):
    m = MinHash(num_perm)
    for d in data:
        m.update(d.encode('utf8'))
    return m


def extract_dns_queries(packets, replacement=None, to=''):
    domains = []
    for packet in packets:
        query = packet[DNSQR].qname.decode('latin-1')
        if replacement and replacement in query and len(to) > 0:
            query = query.replace(replacement, to)
        domain = query.rstrip('.')
        domains.append((domain, float(packet.time)))

    return domains


def parse_dns_query_format(data):
    labels = []
    idx = 0

    while idx < len(data):
        length = data[idx]
        if length == 0:
            break
        idx += 1
        label = data[idx:idx + length]
        labels.append(label.decode('utf-8'))
        idx += length

    return labels


def parse_dnscat_raw_packets(packets, replacement=None, to=None):
    domains = []
    for packet in packets:
        if packet.haslayer(UDP):
            udp_layer = packet.getlayer(UDP)
            raw_data = bytes(udp_layer.payload)

            # take the first 12 bytes for header
            header_data = raw_data[:12]

            # 3. byte is "QR"
            if header_data[2] != 1:
                continue

            # 5. and 6. byte are QD_Count and so on for other counter fields
            qd_count = int.from_bytes(header_data[4:6])
            an_count = int.from_bytes(header_data[6:8])
            ns_count = int.from_bytes(header_data[8:10])
            ar_count = int.from_bytes(header_data[10:12])
            if qd_count != 1 or an_count != 0 or ns_count != 0 or ar_count != 0:
                continue

            # Skip the first 12 bytes of the DNS header
            dns_header_offset = 12
            query_data = raw_data[dns_header_offset:]

            # Parse the DNS query format data
            labels = parse_dns_query_format(query_data)
            # print(labels)
            domain_string = '.'.join(labels)

            if replacement and (replacement in domain_string) and (to is not None):
                domain_string = domain_string.replace(replacement, to).rstrip(".")

            domains.append((domain_string, float(packet.time)))
    return domains


def get_malware_domains(file_path):
    # file_path = file_path.replace('.pcap*', '.txt')
    file_path = re.sub(r"\.pcap(?:ng)?$", ".txt", file_path)

    #try:
    with open(file_path, 'r') as file:
        domains = file.read().splitlines()  #[0]
    return domains
    #except FileNotFoundError as e:
    #    print(f"No corresponding .txt file found for {file_path}")

    #    return e


def is_subdomain_from(subdomain, base_domain):
    """
    Check if the domain or any of its subdomains match any of the malware domains.

    Parameters:
    domain (str): The domain to check.
    malware_domains (set): A set of malware-associated base domains.

    Returns:
    bool: True if the domain is a subdomain of any in the malware_domains, else False.
    """
    return subdomain.endswith('.' + base_domain) or subdomain == base_domain


def compute_rolling_pairwise_stats(group, window_size):
    rolling_scores = group['Score'].rolling(window=window_size, min_periods=1, center=True)
    group['mean'] = rolling_scores.mean()
    group['median'] = rolling_scores.median()
    group['entropy'] = rolling_scores.apply(lambda x: calculate_entropy(x), raw=False)
    group['q1'] = rolling_scores.quantile(0.25)
    group['q3'] = rolling_scores.quantile(0.75)
    group['variance'] = rolling_scores.var()
    group['std'] = rolling_scores.std()
    group['min'] = rolling_scores.min()
    group['max'] = rolling_scores.max()
    group['Window_Size'] = window_size
    return group


def process_window_size(metrics_all, window_size):
    return (metrics_all.
            groupby('Main_Domain', group_keys=False).apply(compute_rolling_pairwise_stats, window_size=window_size))
