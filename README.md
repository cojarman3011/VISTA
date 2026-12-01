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

## Offline-first investigation — security without internet access

**A network outage should not end a cybersecurity investigation.** VISTA is designed for the situations in which external intelligence and cloud-based analysis may be least accessible: an intrusion disrupts connectivity, an administrator isolates a compromised network to contain an incident, or an analyst works in a restricted laboratory. Its local-first architecture is a central research distinction, not simply a caching convenience.

VISTA keeps packet acquisition, intrusion indicators, trained machine-learning inference, evidence storage, investigation and vulnerability lookups on the local system. It does not need to send captured traffic to a cloud AI provider, wait for a remote model response, or contact a vulnerability API for every investigation. With the native sensor running and local evidence available, the analyst can continue investigating through the local dashboard even when the internet is unavailable.

### What remains available offline?

| Capability | Offline behavior |
| --- | --- |
| Native network monitoring | Continues capturing traffic visible to the selected interface, provided the host and sensor remain operational. |
| AI anomaly detection | Runs the trained Isolation Forest model locally on CPU; the original release uses 30-second flow windows. |
| Packet investigation and traceback | Searches stored packet metadata and flows, reviews imported PCAP evidence, and evaluates origin hypotheses using available corroborating evidence. |
| Vulnerability identification | Searches cached advisory records by CVE or keywords, retrieves locally mirrored NVD records, and associates explicit CVE references in evidence with stored intelligence. |
| OWASP Top 10:2025 | Bundled reference guidance remains accessible without downloading anything at investigation time. |
| Digital forensics | Inspects uploaded files, computes SHA-256 fingerprints, extracts strings and prepares exact-byte exports for Ghidra without execution. |
| Notifications | Keeps configured, eligible alerts in a durable local queue if delivery fails; the notification worker retries when connectivity returns. Remote email or webhook delivery itself requires a reachable relay or endpoint. |

### Offline file investigation and threat identification

Cybersecurity professionals can upload suspicious files directly to VISTA's local digital forensics workspace even when the internet is disconnected. The original prototype identifies supported file formats from their bytes, computes a SHA-256 fingerprint, measures entropy over the first 2 MiB, extracts printable strings, displays a hexadecimal preview, preserves the original bytes and prepares an exact-byte export for Ghidra. These operations run locally; the file is not executed or submitted to an external analysis service.

The local vulnerability repository is also available during file investigation. Analysts can use CVE identifiers, product names or other relevant keywords discovered during inspection to search cached advisories and locally mirrored NVD records, then review available vulnerability descriptions, severity and references. Bundled OWASP Top 10 guidance provides additional context. The original release supports these as separate local workflows; it does not automatically identify malware from a file hash or establish that a file exploits a particular CVE.

**Planned upgrade: automatic offline file-to-intelligence correlation.** The proposed workflow will extract defensible identifiers from uploaded artifacts, search the local intelligence repository, display matching vulnerability descriptions and source evidence, and explain why a match is relevant. A separately populated local malware hash/signature catalog could support exact known-malware identification without sending the artifact online. Results will distinguish confirmed exact matches, possible associations and insufficient evidence, with intelligence freshness and source provenance visible to the analyst. A CVE reference or a suspicious string alone will not establish maliciousness, and an absent match will not establish safety.

This feature is intended to reduce the number of manual investigative steps when external forensic services are inaccessible, while keeping sensitive evidence on the administrator's system. Automatic file correlation and a dedicated malware catalog are future development, not functionality validated in the published original prototype.

### Dedicated local threat intelligence repository

The SQLite intelligence database persists on administrator-selected storage outside the application directory. VISTA supports an initial historical NIST NVD mirror (annual feeds from 2002 onward, including earlier records contained in those feeds), followed by incremental modified-feed synchronization. NVD feed contents are checked against the published SHA-256 checksum before import. The application also caches available records from Fortinet PSIRT, Outbreak Alerts, Threat Signals and CSAF advisories, CISA KEV, Google Project Zero, OSV, the GitHub Advisory Database and Zero Day Initiative. These sources have different scopes; not every record is a zero-day and not every source is a complete historical mirror.

When automatic intelligence updates are enabled, VISTA attempts synchronization every six hours. Failed updates retain previously downloaded records. The dashboard exposes source success/error status, historical NVD coverage and mirror freshness; the original version flags the NVD modified-feed mirror as stale after 12 hours without a successful refresh. If an extended outage exceeds the modified feed's rolling coverage, the synchronization process rechecks historical annual feeds.

This enables rapid local reference searches and evidence correlation without a live internet round trip. It also avoids equating a missing database match with a safe system: a genuinely unknown exploit may not appear in any advisory, and AI anomalies are investigative leads rather than proof of exploitation.

### Preparing for a disconnected incident

After installing dependencies and configuring the same persistent `VISTA_DATA_DIR` used by the dashboard and sensor, initialize the intelligence cache while connected:

```bash
python cli.py sync-intel
python cli.py intel-status
```

Check the reported mirror coverage, successful sources and errors before relying on the database. To deliberately pause external intelligence synchronization, use the dashboard's offline setting or start the dashboard with:

```bash
VISTA_OFFLINE=1 python cli.py serve
```

Start the native sensor and notification worker separately as described in [STANDALONE_START.md](STANDALONE_START.md). Offline mode pauses intelligence synchronization; it is not a system-wide network isolation control. Internet access is needed for initial dependency installation, intelligence downloads and subsequent updates unless these have been provisioned separately.

### Research significance and current evidence

The design objective is to preserve both investigative speed and evidentiary accuracy during network isolation. Local inference and intelligence retrieval are intended to reduce external-service dependencies and lookup latency, while counterfactual origin verification helps avoid unsupported attribution when evidence is incomplete. Other self-hosted security platforms can also operate offline; VISTA's proposed distinction is the combination of local native sensing, AI prioritization, locally available intelligence, forensic workflows and conservative origin verification around this joint research objective.

The initial live dashboard showed **2,740 cached intelligence records and successful retrieval from 8 of 11 configured sources**. This establishes partial synchronization, not a complete historical mirror. Full disconnected-network validation, end-to-end latency and accuracy comparisons remain future experimental work. New intelligence published during an outage cannot be retrieved until connectivity is restored, and unavailable sensors or evidence cannot be reconstructed by AI.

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
- Further planned work: automatic offline file-to-intelligence correlation and a locally populated malware fingerprint catalog (not included in the prepared upgrade).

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
