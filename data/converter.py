import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from scapy.layers.dns import DNS
from scapy.utils import rdpcap
from config import CONVERTER_INPUT_DIR, CONVERTER_OUTPUT_CSV
from utils import get_malware_domains, parse_dnscat_raw_packets, extract_dns_queries, is_subdomain_from
import pandas as pd

file_paths = []
directory = str(CONVERTER_INPUT_DIR)

for root, dirs, files in os.walk(directory):
    for file in files:
        file_paths.append(os.path.join(root, file))

results = []
for file_path in file_paths:
    if file_path.startswith('_') is False and (file_path.endswith('.pcapng') or file_path.endswith('.pcap')):
        file_name = file_path.split('/')[-1]
        extracted_domains = []
        try:
            if (file_name.endswith('.pcapng') or (file_name.endswith('.pcap'))):
                malware_domains = get_malware_domains(file_path)
                pcap_data = rdpcap(file_path)
                malware_type = file_path.split('/')[-2]

                #extract action
                try:
                    action = file_name.split('_')[1].split('_')[0]
                    action = action if '-' not in action else action.split('-')[0]
                    if 'download' in action:
                        action = 'download'
                    elif 'upload' in action:
                        action = 'upload'
                    elif 'handshake' in action:
                        action = 'handshake'
                    elif 'idle' in action:
                        action = 'idle'
                    else:
                        action = 'unknown'
                except:
                    action = 'unknown'

                for domain_string in malware_domains:
                    domain_string = domain_string.strip()
                    if not domain_string:
                        continue
                    # Format: "<malware_domain>" or "<malware_domain>/<replace_domain>"
                    malware_domain, _, replace_domain = domain_string.partition('/')

                    if malware_type == 'dnscat':
                        extracted_domains = parse_dnscat_raw_packets(pcap_data)
                    else:
                        pcap_data2 = []
                        for pkt in pcap_data:
                            if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt[DNS].ancount == 0 and pkt[
                                DNS].nscount == 0:
                                pcap_data2.append(pkt)
                        extracted_domains = extract_dns_queries(pcap_data2, malware_domain, replace_domain)

                    for full_domain, timestamp in extracted_domains:
                        # check if the request is a legitime on eor a malware request, only these are saved
                        if is_subdomain_from(full_domain, malware_domain if len(replace_domain) == 0 else replace_domain):
                            results.append({
                                'DNS Query Name': full_domain,
                                'Malicious': 1,
                                'Malware': malware_type,
                                'Action': action,
                                'File': file_name,
                                'Timestamp': timestamp
                            })
                print(f"Processed {file_path} with malware type {malware_type}")
        except Exception as e:
            print(f"Failed to process {file_path}: {e}")

df = pd.DataFrame(results)
CONVERTER_OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(CONVERTER_OUTPUT_CSV)
print(f"Wrote {len(df)} queries to {CONVERTER_OUTPUT_CSV}")
