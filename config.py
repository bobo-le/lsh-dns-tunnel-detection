"""Central path configuration.

All notebooks and scripts read their paths from here. Adjust the defaults below
to your local setup, or override them with environment variables, e.g.

    export LSH_ZIZA_DIR=/datasets/ziza
"""
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent


def _path(env_var: str, default: Path) -> Path:
    value = os.environ.get(env_var)
    return Path(value).expanduser().resolve() if value else default


# --- Input data --------------------------------------------------------------

# Base folder for project data (raw PCAPs and processed CSVs)
DATA_DIR = _path("LSH_DATA_DIR", PROJECT_ROOT / "data")

# Pre-processed CSVs
PROCESSED_DIR = _path("LSH_PROCESSED_DIR", DATA_DIR / "processed")

# Raw PCAP folders, one per dataset
PETROV_TRAIN_PCAP_DIR = DATA_DIR / "petrov-train"
PETROV_VALIDATION_PCAP_DIR = DATA_DIR / "petrov-validation"
GRAPHTUNNEL_KNOWN_PCAP_DIR = DATA_DIR / "graphtunnel-known"
GRAPHTUNNEL_UNKNOWN_PCAP_DIR = DATA_DIR / "graphtunnel-unknown"
PARSSEGNY_PCAP_DIR = DATA_DIR / "parssegny"

# Žiža DNS exfiltration dataset (also the source of legitimate traffic)
ZIZA_DIR = _path("LSH_ZIZA_DIR", DATA_DIR / "ziza")
ZIZA_CSV = ZIZA_DIR / "ziza-dataset.csv"
ZIZA_MODIFIED_CSV = ZIZA_DIR / "ziza_modified_exfiltrator.csv"

CONVERTER_INPUT_DIR = PETROV_TRAIN_PCAP_DIR
CONVERTER_OUTPUT_CSV = PROCESSED_DIR / "training.csv"

# --- Outputs -----------------------------------------------------------------

# Trained models, scalers and label encoders
MODELS_DIR = _path("LSH_MODELS_DIR", PROJECT_ROOT / "src" / "models")

# Generated figures
FIGURES_DIR = _path("LSH_FIGURES_DIR", PROJECT_ROOT / "figures")
