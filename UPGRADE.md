HISTORICAL DEVELOPMENT RECORD — not the authoritative V2 release description. See README.md.

# VISTA Sentinel — Adaptive research preview

This is a side-by-side upgrade, not a production release. The uploaded ZIP did not contain native capture. This build introduces a new Linux AF_PACKET IPv4 TCP/UDP flow collector, not the previously deployed collector. Keep the existing installation intact until a live comparison succeeds. Do not expose the unauthenticated dashboard publicly; use loopback with SSH or an authenticated reverse proxy with access controls. Run dashboard and training without root; grant capture process only CAP_NET_RAW.

## Dataset and training
Download the official UNSW-NB15 training and testing CSV files from https://research.unsw.edu.au/projects/unsw-nb15-dataset and store them on your SSD. They must contain `sbytes,dbytes,spkts,dpkts,dur,proto,attack_cat,label`. No dataset or pretrained model is included: download failed in the build environment. No real benchmark accuracy is claimed. Seven shared features are used, not destination port because the standard split does not contain it. Local capture uses ten-second flow windows and first-observed direction, which differ from dataset flow semantics. Validate on separately labeled local traffic before trusting predictions.

```
python cli.py train-supervised /path/UNSW_NB15_training-set.csv /path/UNSW_NB15_testing-set.csv --holdout Worms
```

This trains GaussianNB and Random Forest; a benign-only Isolation Forest and confidence rule flag unknown candidates. The named category is excluded from training, and exact feature duplicates across train/test are removed. Reports include known-attack metrics, held-out detection and benign novelty false positives. A held-out category is a proxy for novelty, not evidence of real zero-day capability. Model file is generated locally; never replace it with untrusted joblib files (deserialization can execute code). Do not train concurrently. Reviews are persisted separately; similar approved observations can suppress legacy-only anomalies but not confident known-attack or novelty candidates; rejection raises a candidate alert. This is nearest-reviewed-example adaptation, not automatic supervised model retraining. Unreviewed observations build counts only. The review queue is manual, not a modal popup; no network blocking occurs. Old evidence remains unchanged.

## Side-by-side installation (Ubuntu server)
Transfer this ZIP to `/home/corey`. Confirm the filesystem is your intended data disk (`findmnt -T /home/corey`). Existing install stays in place. Adjust paths if deployment differs.

```
cd /home/corey
mkdir -p vista-adaptive-preview
unzip VISTA_Sentinel_Adaptive_Preview.zip -d vista-adaptive-preview
cd vista-adaptive-preview/VISTA_Sentinel_Unified
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Before copying runtime, stop **all** existing VISTA writers (dashboard, capture, intelligence workers) using their actual service names. Verify they stopped. Do not guess service names. Backup and test against a copy; never run two versions against the same runtime.

```
cp -a /home/corey/vista-sentinel-data /home/corey/vista-sentinel-data-preview
export VISTA_DATA_DIR=/home/corey/vista-sentinel-data-preview
export VISTA_INTEL_AUTO=0
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python cli.py serve
```

Existing service must not occupy 8766. To run side by side use `.venv/bin/uvicorn app:app --host 127.0.0.1 --port 8767 --no-proxy-headers`. Use an SSH tunnel to that port. Do not redirect the public domain until authenticated access is verified. Capture test separately (actual NIC may differ):

```
.venv/bin/python cli.py native-discover
sudo systemd-run --unit=vista-adaptive-capture-test --uid="$(id -un)" --gid="$(id -gn)" --property=AmbientCapabilities=CAP_NET_RAW --property=CapabilityBoundingSet=CAP_NET_RAW --property=NoNewPrivileges=yes --property=WorkingDirectory="$PWD" --setenv=VISTA_DATA_DIR="$VISTA_DATA_DIR" "$PWD/.venv/bin/python" "$PWD/cli.py" native --interface enp0s25 --duration 120
journalctl -u vista-adaptive-capture-test --no-pager
```

Native capture has not been live-tested; IPv4 TCP/UDP Ethernet only, no IPv6, no complete packet viewer, may miss packets during synchronous scoring/notification. Compare against your existing capture before switching. Rollback: stop preview processes and restart the original services with original code and runtime. No destructive removal is necessary. After acceptance, archive the old release and retain backups; do not delete original runtime.

## Binary workspace
Upload any nonempty file up to 32 MiB; original bytes preserved. Offset-based hex, binary, ASCII views work for all supported uploads. Optional Ghidra static analysis for ELF, PE and Mach-O candidates only. Install Ghidra from https://github.com/NationalSecurityAgency/ghidra/releases under /opt and its required Java version, plus bubblewrap. Set `VISTA_GHIDRA_HOME=/opt/ghidra...` before starting dashboard. Button invokes a network-isolated bubblewrap process and produces bounded function/disassembly text. No sample execution. Ghidra integration not tested here; dependency and namespace restrictions can prevent it from running. No decompiler UI or automatic malware verdict. For unknown samples prefer a dedicated disposable VM; sandbox is defense-in-depth, not a guarantee. Source reference: https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md.

## Verification
19 unit tests passed (17 original, 2 new). New tests exercise persistent review feedback and supervised training pipeline on synthetic fixtures only. JS syntax and Python compilation pass. No live server, actual dataset, browser UI, Ghidra, live email, native packet capture, or performance benchmark was verified. Existing intelligence cache remains intact on copy; online refresh can be re-enabled by setting VISTA_INTEL_AUTO=1. Existing notification implementation remains synchronous. No automatic blocking or public deployment. This preview does not implement all proposed capabilities.
