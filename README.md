# VISTA Sentinel

**Fast, accurate, evidence-supported cyber intrusion investigation.**

![VISTA CI](https://github.com/cojarman3011/VISTA/actions/workflows/ci.yml/badge.svg)

VISTA Sentinel is a standalone, local-first cybersecurity research application developed for security professionals. Its objective is to reduce the elapsed time between observing suspicious network activity and reaching a reliable, evidence-supported conclusion about an intrusion and its technical origin. It is a passive IDS and investigative prototype, not an IPS or production-validated security product.

**This repository contains the original Local Administrator Edition**, the version used in the authorized live Ubuntu demonstration on December 1, 2026. The Research Upgrade Edition is not included.

## Capabilities

- Native Linux packet capture, deterministic intrusion indicators and IP-flow analysis; no external IDS required.
- Local CPU-based Isolation Forest anomaly detection using approximately 30-second flow aggregation windows; no LLM or cloud AI required.
- Wireshark-style packet and IP investigation, with native classic Ethernet PCAP import and retained imported captures for review.
- Counterfactual origin verification in controlled scenarios, with abstention when evidence is missing or inconsistent. An observed address is not proof of an attacker’s identity.
- Local vulnerability intelligence, scheduled six-hour refresh, NIST NVD, CISA KEV, Fortinet advisories, Project Zero, OSV, GitHub advisories and OWASP Top 10 guidance. Offline lookup requires an initial successful download.
- Ghidra-ready exact-byte export and static file inspection, without execution or automatic decompilation.
- Dashboard statistics, durable SMTP notification queue and administrator-configured IP suppression. Optional ingestion of existing security logs.

## Live prototype

### Operations dashboard

![VISTA operations dashboard from the live deployment](docs/operations-dashboard.png)

The dashboard shows 566 stored packet samples, 2,740 cached intelligence records and successful retrieval from 8 of 11 sources. This is partial intelligence synchronization, not confirmation of complete NVD coverage or 2,740 distinct zero-day vulnerabilities. Zero alerts and anomalies in this view do not establish detection accuracy.

### Packet investigation

![Actual VISTA packet investigation dashboard with private addresses redacted](docs/packet-inspection-redacted.png)

### Native capture and dashboard startup

![Native capture results and dashboard startup logs](docs/native-capture-and-startup.png)

The terminal records the successful two-minute capture and the subsequent local dashboard startup. The startup log includes an initial 403 response and a missing favicon (404), followed by successful page and API requests.

### Live dashboard API activity

![Repeated successful local dashboard API requests](docs/api-activity.png)

Repeated HTTP 200 responses demonstrate that the dashboard is retrieving data from its local API. They do not independently establish continuous packet capture or successful alert delivery.


| Observed metric | Initial test |
| --- | ---: |
| Captured Ethernet frames | 577 |
| Decoded IP packets | 566 |
| Kernel-reported packet drops | 0 |
| Peak sensor memory | 11.4 MiB |
| Total sensor CPU time | 1.237 s |

The decoded packet records were subsequently visible in the dashboard. These observations establish preliminary capture feasibility, not comparative detection speed, detection accuracy or attribution accuracy. The deployed AI baseline, real-provider email delivery and full intelligence synchronization still require validation.

## Installation

Use Linux with Python, adequate SSD storage, and administrator authorization for native packet capture. See [STANDALONE_START.md](STANDALONE_START.md) for the native sensor test, continuous systemd services, notification setup and secure access. Keep runtime outside the source directory to preserve evidence and settings during upgrades.

```bash
git clone https://github.com/cojarman3011/VISTA.git
cd VISTA
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export VISTA_DATA_DIR="$HOME/vista-sentinel-data"
mkdir -p -m 700 "$VISTA_DATA_DIR"
python cli.py native-discover
VISTA_INTEL_AUTO=0 python cli.py serve
```

Open `http://127.0.0.1:8766` locally, or use an authorized SSH tunnel. Starting the dashboard alone does not start the native sensor. Follow the separate least-privilege sensor instructions in the startup guide. Only inspect networks and files you are authorized to investigate. Do not expose the unauthenticated dashboard to the internet or untrusted local users.

## Research upgrade — coming next

A separate development version has been prepared but has not yet been validated on the live network:

- Configurable 1–60-second flow windows, batch inference and baseline drift reporting.
- Administrator-enabled bounded full-packet PCAP retention.
- Per-source intelligence freshness and improved packet counters.
- Model validation and inference latency measurements.
- Local listening-port exposure assessment and review recommendations.

These features are **not included in this original release**. Shorter aggregation windows are not a measured end-to-end speed advantage. Later research includes GPU/NPU acceleration, multi-sensor correlation, multi-hop traceback, an authorized network port scanner, automated installation and executable distribution.

## Testing

```bash
python -m pip install -r requirements.txt -r requirements-dev.txt
VISTA_INTEL_AUTO=0 python -m unittest discover -s tests -v
node --check static/app.js
node tests/test_dashboard.js
```

The original 50 Python tests and JavaScript syntax/DOM checks passed in the local build environment. GitHub Actions runs the suite on pushes and pull requests; consult the workflow for the actual remote result. Real browser and live network/provider validation are not replaced by automated tests. Sample data are synthetic; never import them into the live investigation database.

## Research context and documentation

*When the Evidence Lies: Accelerator-Aware Counterfactual Origin Verification for Real-Time Cyber Intrusion Investigation.* The research evaluates detection latency, traceback latency, accuracy, false attribution, resource use and resilience during network disconnection. No superiority over competing platforms is claimed.

- [Native installation guide](STANDALONE_START.md)
- [Implementation history](IMPLEMENTATION_HISTORY.md)
- [Assurance and limitations](ASSURANCE.md)
- [Synthetic demonstration](PRESENTATION.md)

Developed by Corey Jarman / Skylinee Research. Source made available for inspection; no open-source license has been selected. No live packet captures, runtime databases, or credentials are included.
