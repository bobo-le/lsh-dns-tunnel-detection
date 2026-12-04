# LSH-based Detection and Identification of DNS Tunneling Malware

This repository contains the code for detecting and identifying DNS tunneling malware from passive DNS traffic. Our approach uses **Locality Sensitive Hashing (Nilsimsa)** together with lightweight lexical and timing features computed over sliding windows of DNS queries.

## Repository structure

```
.
├── config.py                 # Path configuration
├── utils.py                  # Helpers
├── requirements.txt
├── data/
│   ├── converter.py          # PCAP → CSV conversion
│   └── processed/            # Output of converter.py
└── src/
    ├── training/             # Train detection / identification / behaviour models
    ├── detection/            # Detection experiments (variants, GraphTunnel, Žiža, Parssegny)
    ├── identification/       # Malware family identification experiments
    ├── behaviour/            # Tunnel behaviour classification experiments
    ├── rolling_benchmark/    # Latency and throughput benchmarks for streaming deployment
    └── visual/               # Plots and figures
```

## Installation

We recommend Python 3.11.

```bash
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Start Jupyter from the repository root so the notebooks can find `utils.py`:

```bash
jupyter lab
```

## Datasets

The raw data (PCAPs/CSVs) is not included in this repository. You find them here:

| Dataset | Source |
| --- | --- |
| Petrov | <https://github.com/dreamingdust/domainator-dataset> |
| GraphTunnel | <https://github.com/ggyggy666/DNS-Tunnel-Datasets> |
| Žiža DNS Exfiltration | <https://doi.org/10.17632/c4n7fckkz3.3> |
| Parssegny | <https://doi.org/10.1007/978-3-032-00624-0_8> |

### Expected layout

With the default settings in `config.py`, the data is expected in this layout:

```
data/
├── petrov-train/                   # Raw PCAPs (input of converter.py)
├── petrov-validation/
├── graphtunnel-known/
├── graphtunnel-unknown/
├── parssegny/
├── ziza/
│   ├── ziza-dataset.csv            # Žiža dataset (also used as legitimate traffic)
│   └── ziza_modified_exfiltrator.csv   # Modified exfiltrator traffic
└── processed/
```

The training notebooks write the models to `src/models/`, and the plotting notebooks write the figures to `figures/`.

### Configuring paths

All paths are defined in [`config.py`](config.py). Adjust the defaults there to point to your local dataset directories, or override them with environment variables:

| Variable | Default | Content |
| --- | --- | --- |
| `LSH_DATA_DIR` | `data/` | Base data folder |
| `LSH_PROCESSED_DIR` | `data/processed/` | Pre-processed CSVs (`training.csv`, `validation.csv`, ...) |
| `LSH_ZIZA_DIR` | `data/ziza/` | Žiža dataset (`ziza-dataset.csv`, `ziza_modified_exfiltrator.csv`) |
| `LSH_MODELS_DIR` | `src/models/` | Trained models |
| `LSH_FIGURES_DIR` | `figures/` | Generated figures |

### Converting PCAPs

`data/converter.py` reads all `.pcap`/`.pcapng` files under `CONVERTER_INPUT_DIR`, recursively. It keeps only queries that belong to the known tunnel domains and writes them to `CONVERTER_OUTPUT_CSV`. The malware type is taken from the name of the parent folder and the action from the file name. Each PCAP needs a `.txt` file of the same name that lists the tunnel domains.

Convert each dataset separately. Set `CONVERTER_INPUT_DIR` and `CONVERTER_OUTPUT_CSV` in `config.py`, then run:

```bash
python data/converter.py
```

#### Tunnel domain files

Each `.txt` file lists one tunnel domain per line. Only queries for these domains (and their subdomains) are kept. A line may also take the form `<domain>/<replacement>`. The converter then rewrites the domain in each query to `<replacement>`.

All PCAPs of the same malware type use the same domains. Create one `.txt` file with these domains next to each PCAP, under the same name:

**Petrov (training + validation)**

| Malware family | Tunnel domains |
| --- | --- |
| `dnscat` | `hacker-dnscat.com` |
| `iodine` | `hacker-iodine.com` |
| `symbiote` | `caixa.cx` |
| `symbiote-dnscat` | `bancodobrasil.dev` |
| `saitama` | `uber-asia.com`, `asiaworldremit.com`, `joexpediagroup.com` |
| `roguerobin-net` | `onedrive.agency`, `0nedrive.agency`, `0ffice365.agency`, `0ffice365.services`, `0ffice365.life`, `corewindows.agency`, `skydrive.agency`, `skydrive.services`, `microsoftonline.agency`, `sharepoint.agency` |
| `roguerobin-powershell` | `windowsdefender.win`, `symanteclive.download`, `bigip.stream`, `anyconnect.stream`, `fortiweb.download`, `kaspersky.science`, `microtik.stream`, `owa365.bid` |

**GraphTunnel**

All GraphTunnel tools use the domain `www.ggy666.tk`, except OzymanDNS, which uses `sshdns.ggy666.tk`. Windows are formed per domain, so give each tool its own replacement domain (e.g. `www.ggy666.tk/dns2tcp.tk`). Otherwise, queries from different tools end up in the same window.

**Parssegny**

All recordings contain CobaltStrike. They differ only in the recording settings and use `very.bad` and `amazon.com` as tunnel domains.

## Usage

### 1. Train the models

Run `src/training/training_mul_segments.ipynb`. It writes one model, scaler and (where needed) label encoder per window size and task to `MODELS_DIR` (default `src/models/`), e.g.:

```
src/models/20_detection_rf.pkl
src/models/20_detection_rf_scaler.pkl
src/models/20_identification_rf.pkl
src/models/20_behaviour_rf.pkl
...
```

`training_mul_segments_with_charts.ipynb` does the same and also produces some figures.

### 2. Run the experiments

All evaluation notebooks in `src/detection/`, `src/identification/` and `src/behaviour/` load the trained models from `MODELS_DIR`:

| Notebook suffix | Evaluates on |
| --- | --- |
| `*_variants*` | Unseen variants from the Petrov validation set |
| `*_graph_known*` / `*_graph_unknown*` | GraphTunnel dataset (known / unknown tools) |
| `*_ziza_*` | Žiža DNS exfiltration traffic |
| `*_parssegny` | Parssegny dataset |
| `*_per_file` / `*_all` / `*_single_file` | Results per capture file vs. aggregated |


### 3. Benchmarks

These scripts measure the cost of the incremental (rolling) window computation against a full recomputation for each new query, and measure throughput with domain-based sharding across worker processes:

```bash
python src/rolling_benchmark/latency_rolling_vs_full.py --window-sizes 10 20 50 --repeats 3
python src/rolling_benchmark/throughput_sharding.py --n 20 --workers 1,2,4,8
```

## Citation

If you use this code, please cite:

```bibtex
@article{ruffing2027lsh,
  title   = {Improving the Identification of Real-world Malware's DNS Covert Channels Using Locality Sensitive Hashing},
  author  = {Ruffing, Pascal and Petrov, Denis and Zillien, Sebastian and Wendzel, Steffen},
  journal = {IEEE Transactions on Dependable and Secure Computing},
  year    = {2027},
  note    = {TODO: add volume, number, pages and doi}
}
```

## Acknowledgements

We thank the authors of the datasets listed above for making their data publicly available.

## License

This project is licensed under the [MIT License](LICENSE).
