import argparse
import sys
import time
from collections import deque
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np
import pandas as pd
from nilsimsa import compare_digests

from config import PROCESSED_DIR, ZIZA_CSV
from utils import compute_nilsimsa_digest, split_dns_query, compute_statistics, casing_and_char_stats, shannon_entropy


def process_window_3_fast_2(task):
    window_size, start_index, window, main_domain, hashing_method, num_parts = task

    last = window.iloc[-1]
    row_features = {
        'Malicious': last['Malicious'],
        'Malware': last['Malware'],
        'Main_Domain': main_domain,
        'Window_Size': window_size,
        'Window_Index': start_index,
    }
    if 'Action' in window.columns:
        row_features['Action'] = last['Action']
    if 'File' in window.columns:
        row_features['File'] = last['File']

    subdomains = window["Subdomain"].fillna("").astype(str).to_numpy()
    n = subdomains.shape[0]

    entropies = np.empty(n, dtype=np.float64)
    lwr = np.empty(n, dtype=np.float64)
    upr = np.empty(n, dtype=np.float64)
    ulr = np.empty(n, dtype=np.float64)

    for i, sd in enumerate(subdomains):
        entropies[i] = shannon_entropy(sd)
        cs = casing_and_char_stats(sd)  # nur 1x
        lwr[i] = cs["lower_ratio"]
        upr[i] = cs["upper_ratio"]
        ulr[i] = cs["upper_lower_ratio"]

    for stat, val in compute_statistics(entropies).items():
        row_features[f"entropy_{stat}"] = val
    for stat, val in compute_statistics(lwr).items():
        row_features[f"lower_ratio_{stat}"] = val
    for stat, val in compute_statistics(upr).items():
        row_features[f"upper_ratio_{stat}"] = val
    for stat, val in compute_statistics(ulr).items():
        row_features[f"upper_lower_ratio_{stat}"] = val

    for stat, val in compute_statistics(np.diff(window['Timestamp'].to_numpy())).items():
        row_features[f"delta_t_{stat}"] = val

    single_hashes = window["single_hashes"].to_numpy()
    part_hashes = window["part_hashes"].to_numpy()

    ii, jj = np.triu_indices(n, k=1)

    single_scores = []
    part1_scores = []
    part2_scores = []

    append_s = single_scores.append
    append_p1 = part1_scores.append
    append_p2 = part2_scores.append

    for a, b in zip(ii, jj):
        append_s(compare_digests(single_hashes[a], single_hashes[b]))
        ha1, ha2 = part_hashes[a]
        hb1, hb2 = part_hashes[b]
        append_p1(compare_digests(ha1, hb1))
        append_p2(compare_digests(ha2, hb2))

    for stat, val in compute_statistics(single_scores).items():
        row_features[f"single_{hashing_method}_{stat}"] = val

    stats_p1 = compute_statistics(part1_scores)
    stats_p2 = compute_statistics(part2_scores)

    for stat, val in stats_p1.items():
        row_features[f"part1_{hashing_method}_{stat}"] = val
    for stat, val in stats_p2.items():
        row_features[f"part2_{hashing_method}_{stat}"] = val

    return row_features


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


class SimilarityHistogram:
    def __init__(self):
        self.counts = np.zeros(257, dtype=np.int64)

    def change(self, scores, sign):
        self.counts += sign * np.bincount(
            np.asarray(scores, dtype=np.int64) + 128, minlength=257
        )

    def statistics(self):
        cumulative = np.cumsum(self.counts)
        count = int(cumulative[-1])
        if count == 0:
            raise ValueError('At least one pair is required.')
        values = np.arange(-128, 129, dtype=float)
        mean = np.dot(self.counts, values) / count

        def quantile(q):
            rank = (count - 1) * q
            lo, hi = int(np.floor(rank)), int(np.ceil(rank))
            a, b = np.searchsorted(cumulative, [lo, hi], side='right') - 128
            return float(a + (b - a) * (rank - lo))

        occupied = np.flatnonzero(self.counts)
        return {
            'mean': mean,
            'median': quantile(0.5),
            'q1': quantile(0.25),
            'q3': quantile(0.75),
            'variance': np.dot(self.counts, (values - mean) ** 2) / count,
            'range': float(occupied[-1] - occupied[0]),
            'min': float(occupied[0] - 128),
            'max': float(occupied[-1] - 128),
        }


class RollingWindowFeatures:
    def __init__(self, window_size, main_domain):
        if window_size < 2:
            raise ValueError('window_size must be at least 2')
        self.window_size = window_size
        self.main_domain = main_domain
        self.entries = deque()
        self.scores = np.zeros((3, window_size, window_size), dtype=np.int16)
        self.histograms = [SimilarityHistogram() for _ in range(3)]
        self.received = 0
        self.comparisons = 0
        self.stream_file = None

    def update(self, query):
        stream_file = query.get('File')
        stream_file = None if pd.isna(stream_file) else stream_file
        if query.get('Main_Domain', self.main_domain) != self.main_domain:
            raise ValueError('Use a separate rolling state for each domain.')
        if self.received and stream_file != self.stream_file:
            raise ValueError('Use a separate rolling state for each capture file.')
        timestamp = float(query['Timestamp'])
        if not np.isfinite(timestamp):
            raise ValueError('Timestamp must be finite.')
        if self.entries and timestamp < self.entries[-1]['timestamp']:
            raise ValueError('Queries must arrive in timestamp order.')

        sd = query['Subdomain']
        sd = '' if pd.isna(sd) else str(sd)
        hashes = [compute_nilsimsa_digest(sd)] + [
            compute_nilsimsa_digest(part) for part in split_into_parts(sd, 2)
        ]
        casing = casing_and_char_stats(sd)
        chars = [shannon_entropy(sd), casing['lower_ratio'],
                 casing['upper_ratio'], casing['upper_lower_ratio']]

        slot = self.received % self.window_size
        if len(self.entries) == self.window_size:
            expired = self.entries.popleft()
            assert expired['slot'] == slot
            remaining = [entry['slot'] for entry in self.entries]
            for channel, histogram in enumerate(self.histograms):
                histogram.change(self.scores[channel, slot, remaining], -1)

        new_scores = [[], [], []]
        for entry in self.entries:
            for channel in range(3):
                score = compare_digests(entry['hashes'][channel], hashes[channel])
                self.scores[channel, slot, entry['slot']] = score
                self.scores[channel, entry['slot'], slot] = score
                new_scores[channel].append(score)
                self.comparisons += 1
        for histogram, scores in zip(self.histograms, new_scores):
            histogram.change(scores, 1)

        self.entries.append({'slot': slot, 'hashes': hashes,
                             'chars': chars, 'timestamp': timestamp})
        self.received += 1
        self.stream_file = stream_file
        if len(self.entries) < self.window_size:
            return None

        result = {
            'Malicious': query['Malicious'], 'Malware': query['Malware'],
            'Main_Domain': self.main_domain, 'Window_Size': self.window_size,
            'Window_Index': self.received - self.window_size,
        }
        for field in ('Action', 'File'):
            if field in query:
                result[field] = query[field]
        char_values = np.array([entry['chars'] for entry in self.entries])
        for channel, name in enumerate(('entropy', 'lower_ratio', 'upper_ratio',
                                        'upper_lower_ratio')):
            for stat, value in compute_statistics(char_values[:, channel]).items():
                result[f'{name}_{stat}'] = value
        deltas = np.diff([entry['timestamp'] for entry in self.entries])
        for stat, value in compute_statistics(deltas).items():
            result[f'delta_t_{stat}'] = value
        for name, histogram in zip(('single', 'part1', 'part2'), self.histograms):
            for stat, value in histogram.statistics().items():
                result[f'{name}_nilsimsa_{stat}'] = value
        return result


def process_window_with_hashing(window, main_domain, start_index=0):
    window = window.copy()
    subdomains = window['Subdomain'].fillna('').astype(str)
    window['single_hashes'] = subdomains.map(compute_nilsimsa_digest)
    window['part_hashes'] = subdomains.map(
        lambda sd: [compute_nilsimsa_digest(p) for p in split_into_parts(sd, 2)]
    )
    return process_window_3_fast_2(
        (len(window), start_index, window, main_domain, 'nilsimsa', 2)
    )


def assert_feature_equivalence(reference, actual):
    if reference.keys() != actual.keys():
        raise AssertionError('Different feature schemas')
    metadata = {'Malicious', 'Malware', 'Main_Domain', 'Window_Size',
                'Window_Index', 'Action', 'File'}
    for key in reference.keys() - metadata:
        np.testing.assert_allclose(actual[key], reference[key], rtol=1e-10,
                                   atol=1e-10, err_msg=key)
    for key in reference.keys() & metadata:
        if pd.isna(reference[key]) and pd.isna(actual[key]):
            continue
        if reference[key] != actual[key]:
            raise AssertionError(f'Different metadata: {key}')


def benchmark_rolling(df, window_sizes, repeats=3, max_queries=0):
    if repeats < 1 or max_queries < 0:
        raise ValueError('repeats must be positive and max_queries nonnegative')
    if not window_sizes or any(n < 2 for n in window_sizes):
        raise ValueError('window sizes must be at least 2')
    group_columns = ['Main_Domain'] + (['File'] if 'File' in df else [])
    measurements = []
    for _, group in df.groupby(group_columns, dropna=False, sort=False):
        group = group.sort_values('Timestamp', kind='stable').reset_index(drop=True)
        if max_queries:
            group = group.iloc[:max_queries]
        domain = group['Main_Domain'].iloc[0]
        records = group.to_dict('records')
        for n in window_sizes:
            if len(group) < n:
                continue
            for repeat in range(repeats):
                rolling = RollingWindowFeatures(n, domain)
                initial_seconds = 0.0
                for i, record in enumerate(records):
                    window = group.iloc[i - n + 1:i + 1] if i >= n - 1 else None
                    def run_rolling():
                        t0 = time.perf_counter()
                        result = rolling.update(record)
                        return result, time.perf_counter() - t0

                    def run_batch():
                        t0 = time.perf_counter()
                        result = process_window_with_hashing(window, domain, i - n + 1)
                        return result, time.perf_counter() - t0

                    if window is not None and repeat % 2:
                        reference, batch_seconds = run_batch()
                        actual, rolling_seconds = run_rolling()
                    else:
                        actual, rolling_seconds = run_rolling()
                        if window is not None:
                            reference, batch_seconds = run_batch()
                    if i < n:
                        initial_seconds += rolling_seconds
                    if actual is None:
                        continue
                    assert_feature_equivalence(reference, actual)
                    initial = i == n - 1
                    for method, seconds, comparisons in (
                        ('full_recompute', batch_seconds, 3 * n * (n - 1) // 2),
                        ('rolling', initial_seconds if initial else rolling_seconds,
                         3 * n * (n - 1) // 2 if initial else 3 * (n - 1)),
                    ):
                        measurements.append({
                            'Window_Size': n, 'Phase': 'initial' if initial else 'update',
                            'Method': method, 'Repeat': repeat,
                            'Main_Domain': domain, 'File': record.get('File'),
                            'Window_Index': i - n + 1,
                            'runtime_ms': seconds * 1000, 'Comparisons': comparisons,
                        })
    if not measurements:
        raise ValueError('No complete windows; increase the stream limit or reduce window size.')
    timings = pd.DataFrame(measurements)
    summary = timings.groupby(['Window_Size', 'Phase', 'Method']).agg(
        count=('runtime_ms', 'size'), mean_ms=('runtime_ms', 'mean'),
        median_ms=('runtime_ms', 'median'), q3_ms=('runtime_ms', lambda s: s.quantile(.75)),
        p95_ms=('runtime_ms', lambda s: s.quantile(.95)),
        comparisons=('Comparisons', 'mean'),
    )
    summary['windows_per_s'] = 1000 / summary['mean_ms']
    summary['new_queries_per_s'] = summary['windows_per_s'] * np.where(
        summary.index.get_level_values('Phase') == 'initial',
        summary.index.get_level_values('Window_Size'), 1,
    )
    print('\nIdentical stride-1 windows; all feature equivalence checks passed.')
    print('Extraction includes hashing; excludes I/O, DNS splitting, sorting and RF inference.')
    print(summary.to_string(float_format=lambda x: f'{x:.3f}'))
    paired = summary['mean_ms'].unstack('Method')
    print('\nMeasured speedup (full recomputation / rolling):')
    print((paired['full_recompute'] / paired['rolling']).to_string())
    return timings, summary


def main():
    parser = argparse.ArgumentParser(description='Rolling-window vs. full-recomputation timing')
    parser.add_argument('--window-sizes', type=int, nargs='+', default=[20])
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--max-queries-per-stream', type=int, default=0)
    parser.add_argument('--legitimate-path', type=Path,
                        default=ZIZA_CSV)
    args = parser.parse_args()
    if any(n < 2 for n in args.window_sizes) or args.repeats < 1 or args.max_queries_per_stream < 0:
        parser.error('window sizes >= 2, repeats >= 1, max queries >= 0 required')

    legitimate_data = pd.read_csv(args.legitimate_path, header=None, usecols=[2, 3, 4], nrows=180000)
    legitimate_data = legitimate_data[legitimate_data[3] == False]
    legitimate_data.rename({4: 'Query_Name', 2: 'Timestamp'}, axis='columns', inplace=True)
    legitimate_data.drop(columns=[3], inplace=True)
    legitimate_data['Malicious'] = 0
    legitimate_data['Malware'] = 'None'
    legitimate_data['Action'] = 'legitimate'
    legitimate_data['File'] = args.legitimate_path.name
    legitimate_data['Timestamp'] = legitimate_data['Timestamp'] / 1000.0

    df = pd.read_csv(PROCESSED_DIR / 'training.csv')
    df.rename(columns={'DNS Query Name': 'Query_Name', 'Unnamed: 0': 'Index'}, inplace=True)
    df.drop(columns=['Index'], inplace=True)
    df = pd.concat([df, legitimate_data])
    df[['Subdomain', 'Main_Domain']] = df['Query_Name'].apply(lambda x: pd.Series(split_dns_query(x)))
    df['Subdomain'] = df['Subdomain'].str.replace('.', '', regex=False)

    benchmark_rolling(df, args.window_sizes, args.repeats, args.max_queries_per_stream)


if __name__ == "__main__":
    main()
