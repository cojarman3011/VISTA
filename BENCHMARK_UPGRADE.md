HISTORICAL DEVELOPMENT RECORD — not the authoritative V2 release description. See README.md.

# VISTA Sentinel — Benchmark Intelligence Upgrade (2026-12-15)

This release extends the December 8 Adaptive Upgrade. It preserves existing alerting, operator review, Ghidra integration and local intelligence features in that source archive. It does not merge features from other historical branches or change a live deployment.

## Installation and training
Use a separate installation directory and a new writable data directory to test first. Do not overwrite an existing running service or data directory. Python 3.11+ is required. Install requirements while connected, then the runtime and model training can operate offline using local data.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export VISTA_DATA_DIR="$HOME/vista-benchmark-data"
mkdir -p "$VISTA_DATA_DIR"
python -m unittest discover -s tests -v
```

Download the official training and testing CSV files from https://research.unsw.edu.au/projects/unsw-nb15-dataset (respect the dataset terms). Then:

```sh
python cli.py train-benchmark --dataset unsw \
  --train /path/to/UNSW_NB15_training-set.csv \
  --test /path/to/UNSW_NB15_testing-set.csv --holdout Worms
```

CSE-CIC-IDS2018: https://www.unb.ca/cic/datasets/ids-2018.html ; official AWS bucket: https://registry.opendata.aws/cse-cic-ids2018/ . Use processed CSVs with the documented CICFlowMeter headers and independently chosen capture-day partitions. The held-out family must exist in test; benign and other attack families must exist in both usable partitions. Use exact label spelling (case-insensitive). Example placeholders, not actual file names:

```sh
python cli.py train-benchmark --dataset cic2018 \
  --train /path/to/train-day.csv --test /path/to/test-day.csv \
  --holdout 'Bot'
```

For multiple files, list all training paths after `--train`, and all test paths after `--test`. Default cap is one million accepted rows per partition; command fails rather than silently truncating. Large runs require memory for parsed rows, model training and duplicate checking. Choose and document capture partitions before looking at results. Use only trusted CSVs and locally generated model artifacts; never load downloaded joblib files, which can execute code. Training one benchmark replaces the previous shadow model, so use separate data directories for separate experiments.

## Runtime and outputs

```sh
python cli.py serve
# Local dashboard at http://127.0.0.1:8766, AI learning tab
```

The new command writes `benchmark-shadow.joblib` and `benchmark-report.json` under VISTA_DATA_DIR. Per-flow benchmark predictions appear in `details.adaptive.benchmark_shadow`; the learning endpoint reports the benchmark results. Existing alerting does not use shadow predictions. Inspect shadow outputs alongside reviewed local observations before any future alert promotion. Existing legacy `train-supervised` remains unchanged and is not equivalent to the new shadow pipeline; avoid activating it for unvalidated deployment.

## Research safeguards
- Shared schema: forward/reverse packet counts, duration in seconds, TCP/UDP indicators; log-transform counts and duration. CIC duration is converted from microseconds. Byte counters are deliberately excluded because extractors use differing definitions. Flow direction and window length can still differ across sources.
- Separate source file manifests and SHA-256 digests, held-out attack family removed from training, exact feature-vector overlap excluded from test. This is conservative but does not establish session-level independence; capture-day/source partitioning is still required.
- Random Forest, Gaussian Naive Bayes, and Isolation Forest fitted to benign training flows; metrics for known-family binary classification, fused alert precision/recall/F1, false-positive rate, held-out recall, and batch inference time. RF votes are not calibrated probabilities. Fixed thresholds are exploratory and not tuned on test.
- No model or benchmark data is shipped. Automated tests use synthetic fixtures only. No real-data performance, zero-day efficacy, or live latency claim is made. The native sensor remains IPv4 TCP/UDP, first-observed direction, ten-second windows. It cannot see all switched-network traffic without an appropriate monitoring topology.
- ToN-IoT, UGRansome, NSL-KDD and the airport logistics dataset remain candidates pending provenance and feature compatibility. NSL-KDD is not assumed interchangeable with packet-flow data. No synthetic substitution for real training.
- Existing Ghidra bridge is preserved; supported executable loaders use isolated headless analysis and other formats use the existing byte workspace. No new Ghidra execution was tested here.

## Validation
See BENCHMARK_TEST_RESULTS.txt for the current 23-test run. No independent external council or live deployment was performed. Dataset fetch from the execution container failed DNS resolution.
