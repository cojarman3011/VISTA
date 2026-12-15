# VISTA Sentinel — Benchmark Intelligence V2

**When the Evidence Lies: Local Artificial Intelligence and Hybrid Threat Intelligence for Real-Time Cyber Intrusion Investigation**  
Corey Jarman · University of the District of Columbia · Computer Science and Engineering  
Research snapshot: 15 December 2026.

VISTA Sentinel is a local-first passive network IDS and forensic investigation research prototype. It combines native Linux flow capture, local supervised and unsupervised machine learning, reviewed local behavior, cached intelligence, and evidence-constrained technical-origin verification. It is not an IPS and does not automatically change firewall rules or establish human identity.

## Downloads — Windows x64

**VISTA Sentinel V2 — Windows evaluation build (15 December 2026)**

[Download the compiled Windows ZIP (84.2 MB)](https://github.com/cojarman3011/VISTA/actions/runs/49594382520/artifacts/16904889695) · [Build and verification results](https://github.com/cojarman3011/VISTA/actions/runs/49594382520) · [Windows source](https://github.com/cojarman3011/VISTA/tree/windows-v2)

1. Sign in to GitHub to download the Actions artifact and extract the entire ZIP.
2. Run `VISTA_Sentinel_V2.exe` with its accompanying `_internal` directory intact.
3. Open http://127.0.0.1:8766 in your browser. No separate Python installation is required.

The Windows x64 compilation and executable status smoke test passed. The build is unsigned and is an evaluation prototype: dashboard operation, live Npcap capture and Windows detection performance are not yet validated. Trained V2 models are not bundled; benchmark results below are from the Linux research evaluation. Install Npcap separately for authorized live capture. Offline inference requires trusted local models and cached intelligence. The default runtime directory is `%LOCALAPPDATA%\Skylinee\VISTA`; automatic intelligence refresh is disabled by default.

The Actions artifact expires on 15 March 2027. Source commit: `e90e84aed35a2deb439972215f3ccfd59723d525`. Artifact SHA-256 (GitHub-reported): `d519bc659383cafbde320599f6c4682f6a14d9b524ae47cf3c2dc85272f02513`.

For the current Linux source edition, follow the installation instructions below.

## Screenshots

![VISTA Sentinel dashboard showing evidence records, signature alerts, ML anomalies and baseline samples](screenshots/dashboard.png)

| Alerts and evidence | Zero-day intelligence | Vulnerability feeds |
| --- | --- | --- |
| ![Network flows and shadow-mode classifier scores](screenshots/alerts-and-evidence.png) | ![Fortinet advisory and research sources](screenshots/zero-day-intelligence.png) | ![Refresh status for Fortinet, NIST NVD and CISA KEV](screenshots/vulnerability-feeds.png) |

## Frozen release

This source snapshot combines the Benchmark Upgrade archive, RF Fusion Patch and Investigation Interface Patch. The benchmark decision policy and trained-model format are unchanged. Dependency constraints for NumPy, SciPy, scikit-learn and HTTPX match the corrective installation on the Ubuntu test host. The interface patch exposes available protocol/port/flow evidence and model votes, investigation recommendations, repeated-alert grouping and review actions. Browser validation of that patch is pending. Historic records may lack model scores. Superseded development documents have been removed from the current tree; the [historical source snapshot](https://github.com/cojarman3011/VISTA/tree/76955bb0b6a908f80ef3d7604ef8f24f5b0c64b4) preserves them and the original source manifest for reproducibility.

## Results (UNSW-NB15)

| Metric | V1 fusion | V2 fusion | V2 Random Forest alone |
|---|---:|---:|---:|
| Attack recall | 22.29% | 98.43% | 98.21% |
| Precision | 24.94% | 44.28% | 60.28% |
| F1 | 23.54% | 61.08% | 74.70% |
| False-positive rate | 2.57% | 4.74% | 2.48% |
| Held-out reconnaissance alert recall | 0.75% | 99.86% | 99.86% |
| Batch inference (ms/flow) | 0.01483 | 0.01501 | Not isolated |

The two runs used the same evaluation partition (335,959 observations), so V2 is an exploratory, paired comparison, not independent confirmation. V2 removes the fixed 0.75 Random Forest vote gate in benchmark fusion; a non-normal argmax or Isolation Forest anomaly becomes a shadow candidate. Gaussian Naive Bayes is recorded separately. Explicit unknown classification recall was 0% in V2. These are binary attack-detection metrics, not proof of zero-day detection or correct attack-family identification. The live sensor's 10-second windows differ from benchmark flows. Reported inference excludes acquisition, evidence storage and investigation. See [raw reports and experiment details](research/2026-12-15/README.md).

## Install locally (Linux, Python 3.12)

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
export VISTA_DATA_DIR="$HOME/vista-runtime"
mkdir -p "$VISTA_DATA_DIR" && chmod 700 "$VISTA_DATA_DIR"
VISTA_INTEL_AUTO=0 .venv/bin/python -m unittest discover -s tests -v
.venv/bin/python cli.py serve
```

Use the dashboard on loopback at `http://127.0.0.1:8766`. For remote administration, use authenticated SSH forwarding or an authenticated HTTPS reverse proxy. The app has no independent login; do not expose its backend port or live network evidence publicly. For native capture, use an administrator-authorized Linux service with CAP_NET_RAW and an approved interface; the dashboard need not run as root. See `cli.py native --help`. Current native decoder is limited to nonfragmented IPv4 TCP/UDP flows, with first-observed direction and ten-second windows; optional imports may supply other evidence. Offline inference requires local model files and cached intelligence; external feed refresh is optional. Set `VISTA_INTEL_AUTO=0` for no automatic refresh.

## Train and reproduce

Obtain UNSW-NB15 directly from its publisher: https://research.unsw.edu.au/projects/unsw-nb15-dataset . Follow the dataset terms. Run `python research/prepare_unsw.py <raw-partition.csv> <prepared.csv>` for each of partitions 1 and 2. Compare the converted-file hashes against the experiment reports; differences in line endings/formatting may change hashes. Use distinct training and testing files:

```sh
.venv/bin/python cli.py train-benchmark --dataset unsw \
  --train /path/to/unsw_train.csv --test /path/to/unsw_test.csv \
  --holdout Reconnaissance --max-rows 1000000
```

The model is saved as `benchmark-shadow.joblib` and the results as `benchmark-report.json` under VISTA_DATA_DIR. The benchmark model is experimental shadow inference, not an automatically enforced live alert policy. The local behavioral baseline and supervised adaptive model are separate components. Load only trusted joblib files (deserialization can execute code). Do not commit private captures, datasets, runtime models, databases, certificates, credentials or local network information. This repository contains synthetic fixtures and aggregate reports only. The two DDoS files collected on 15 December were not used in these results. Future work: independent capture/day evaluation, DDoS detection, false-positive reduction and open-set classification.

## Verification

The operator's Ubuntu server completed 23/23 automated tests after dependency correction, before applying the targeted RF and UI patches. The later RF patch passed targeted benchmark tests in the development environment; the interface patch passed JavaScript syntax and archive checks. The source snapshot is reconstructed from those three distributions, not copied directly from the live host. Live website and sensor operation were observed on 15 December; the local legacy baseline was not ready, and independent live detection performance and UI behavior remain unverified. No GPU/NPU acceleration or automatic upstream attribution is claimed.
