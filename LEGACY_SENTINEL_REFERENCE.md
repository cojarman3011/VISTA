HISTORICAL DEVELOPMENT RECORD — not the authoritative V2 release description. See README.md.

> Historical reference for the supplied Sentinel prototype; README.md supersedes launch, integration and validation details. Old blue-theme screenshots are intentionally omitted.

# VISTA Sentinel — ML attack detection, IP evidence reporting & Ghidra staging

**Project:** When the Evidence Lies: Accelerator-Aware Counterfactual Origin Verification for Real-Time Cyber Intrusion Investigation  
**Revision:** No LLM. Actual scikit-learn machine learning, Suricata/TShark evidence, source-IP reporting, and static uploaded-file preparation.  
**Project date:** December 2026

## What works in this version

| Feature | Implemented | Important limitation |
|---|---|---|
| Web dashboard / IP search | Yes, via local FastAPI | Searches **recorded evidence**, not the public Internet or remote devices |
| Suricata signature alerts | Yes, EVE JSON ingest and local live-log follower | Requires a properly configured Suricata sensor to make meaningful real-world detections |
| ML network anomalies | Yes, scikit-learn Isolation Forest trained from explicitly designated EVE flow baseline | Anomalous does not mean malicious; no measured sensitivity/specificity yet |
| TShark packet inspection | Yes, offline `.pcap`/`.pcapng` import using `tshark -r` | Requires separate TShark executable, not tested against a TShark installation in build environment |
| Simple packet heuristic | Yes, TCP SYN to ≥8 distinct ports to a given destination within 120 seconds of the examined capture | Not a confirmed intrusion and not a complete IDS |
| Observed source IP alert | Yes, within dashboard and optional HTTPS webhook / SMTP-over-TLS email | Does not assert true upstream originating host or identify a human |
| IP connection viewer | Yes, immediate web app connection peer | Behind a proxy, peer may be the proxy; forwarded headers deliberately ignored |
| Ghidra staging | Yes, safe upload, exact `.bin` byte copy, SHA-256, header classification, strings, entropy, hex preview, download | Does **not** turn PDF/JPEG/data into an executable, nor invoke Ghidra or decompile uploaded files |
| Basic regression tests | Yes, `unittest` suite | Offline/mock tests are **not** validation of a real attack, live deployment, or efficacy |
| Adaptive NPU acceleration / complete COV proof | No | These are distinct research milestones; no Hailo or LLM used in this version |

## Security expectations

Run locally in an **isolated lab** or via an SSH tunnel. By default `cli.py serve` binds only to `127.0.0.1:8766`; it has **no authentication or user-permission model**. Never expose this directly to the public Internet. There is no active probing, IP geolocation request, sample execution, firewall modification, credential collection, or automatic response. Attachments are stored verbatim and treated as untrusted bytes. Do not inspect unknown executable samples on production infrastructure or in a shared public environment. Uploaded content could contain proprietary or personal data; keep the SSD data directory access-controlled.

**Network origin caveat:** `src_ip` in an EVE packet/flow is an observed sensor address; a reverse proxy, NAT, VPN, spoofing or visibility limitations can hide the upstream system. Neither ML nor IP lookup can bypass that. Document evidence from an approved gateway and endpoint before attempting stronger provenance conclusions.

## Install on the Raspberry Pi — all application data on SSD

**Do not unpack the ZIP, create the venv, download sample data, or store network captures on the Pi OS SD card.** First identify a verified mounted SSD path:

```bash
lsblk -f
findmnt -t ext4,btrfs,xfs
```

In the examples, substitute a **real, writable SSD mount**. Do **not** type the literal placeholder. Your existing Hailo / Ollama / Hermes / Skylinee services do not need modification.

```bash
# After copying the extracted VISTA_Sentinel_ML_Ghidra folder onto your SSD:
export VISTA_HOME="/YOUR/VERIFIED/SSD/VISTA_Sentinel_ML_Ghidra"
export VISTA_DATA_DIR="/YOUR/VERIFIED/SSD/vista-sentinel-runtime"
mkdir -p "$VISTA_DATA_DIR"
chmod 700 "$VISTA_DATA_DIR"
cd "$VISTA_HOME"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python cli.py demo
python cli.py serve
```

Open `http://127.0.0.1:8766` on the Pi itself, or use a **local SSH tunnel** to display the web dashboard on your desktop:

```bash
ssh -L 8766:127.0.0.1:8766 <your-pi-username>@<your-pi-lan-address>
```

Point your desktop browser at `http://127.0.0.1:8766` while that tunnel is connected. Do not alter your current Apache/Nextcloud/OpenWebUI ports or configure a public reverse proxy for this prototype.

### Optional: Wireshark's TShark tool for offline PCAPs

Install the supported OS package (package files belong to OS; **PCAP data remains on SSD**):

```bash
sudo apt update
sudo apt install tshark
tshark --version
```

You can answer **No** to the prompt permitting unprivileged live capture because VISTA only needs offline `tshark -r`. This is not a promise that a Pi capture reveals all traffic on an unmapped network: use authorized SPAN/mirror or firewall capture when appropriate. To import a stored capture:

```bash
python cli.py import-pcap samples/port_sweep_synthetic.pcap
```

The command processes at most 4,000 packets per capture and has a bounded parser timeout. Other formats supported by TShark may be usable even if the browser file picker only suggests `.pcap` / `.pcapng` / `.cap`.

### Suricata live events

VISTA can follow an **existing** local, authorized Suricata `eve.json` file. It does not start Suricata or change its configuration:

```bash
python cli.py monitor /path/to/authorized/eve.json --interval 2
```

Open a second terminal for `python cli.py serve`. The monitor follows the file, tolerates truncation/rotation and deduplicates identical event lines in the SQLite store. Monitor messages and ML-generated alerts appear in the dashboard. For an imported EVE file:

```bash
python cli.py import-eve samples/incident_synthetic_eve.jsonl
```

### Train AI from an operator-reviewed baseline

Use known benign flow records from an environment comparable to your test data:

```bash
python cli.py train-baseline samples/baseline_benign_synthetic.jsonl
python cli.py import-eve samples/incident_synthetic_eve.jsonl
```

This **really fits** scikit-learn's Isolation Forest and computes anomaly scores for new EVE `flow` records. Do not use the synthetic baseline for production conclusions. If the baseline is not trained, signatures still work and flow anomaly status is explicitly unavailable. The model is reconstructed from SSD-backed baseline records on restart; it doesn't load untrusted serialized model files.

### Automatically send observed source-IP alerts

Alerting is **disabled until configured**. You can enable an HTTPS webhook to receive a JSON payload on `signature`, `ml-anomaly` or `heuristic` events:

```bash
export VISTA_WEBHOOK_URL='https://your-approved-collector.example/vista-alerts'
export VISTA_WEBHOOK_TOKEN='YOUR_SECRET_TOKEN'
```

Alternatively, send alert summaries by authenticated SMTP over TLS on port 465:

```bash
export VISTA_EMAIL_TO='you@example.com'
export VISTA_EMAIL_FROM='your-smtp-sender@example.com'
export VISTA_SMTP_HOST='smtp.example.com'
export VISTA_SMTP_PORT='465'
export VISTA_SMTP_USER='your-smtp-sender@example.com'
export VISTA_SMTP_PASS='YOUR_APP_PASSWORD_OR_SMTP_SECRET'
```

Use a properly configured provider-specific SMTP endpoint and credentials. Do not store those secrets in source code or your public shell history. VISTA stores delivery statuses, not SMTP passwords. Every outgoing message labels the IP as **observed source; upstream origin not verified**. Demo traffic can trigger alerts if delivery is enabled; use a nonproduction test recipient first.

### Ghidra import workflow

1. Open the **Ghidra file workspace** tab. Upload an **authorized** sample ≤32 MiB.
2. VISTA stores its bytes without modification as `sample.bin` on the SSD; the dashboard exposes the file's hash, recognized format, initial strings, entropy, and hex preview.
3. Download the staged bytes or copy them from your local SSD runtime (path `binaries/<id>/sample.bin`).
4. Within Ghidra, create a project and select **File → Import File**. Choose the staged binary. Ghidra can parse supported formats such as PE/ELF/Mach-O; raw bytes require manual architecture, endianness and base address settings.
5. Only after importing, use Ghidra's non-execution analysis tools as appropriate. A ZIP/PDF/PNG cannot be converted into machine-code instructions by changing the extension.

**Ghidra itself is not bundled or launched by VISTA.** This avoids silently installing Ghidra, Java or running suspicious files on your Pi.

## CLI quick reference

```
python cli.py serve
python cli.py demo
python cli.py status
python cli.py train-baseline FILE.jsonl
python cli.py import-eve FILE.jsonl
python cli.py monitor /local/suricata/eve.json --interval 2
python cli.py import-pcap FILE.pcap
python -m unittest discover -s tests -v
```

## Files

- `vista_core.py` — SQLite, Suricata parser, ML, TShark adapter, IP reporting, alert delivery, file staging
- `app.py` — local FastAPI app and streaming upload limits
- `cli.py` — demo, monitoring, baseline training and server
- `static/` — standalone dashboard without external CDN dependencies
- `samples/` — synthetic EVE, PCAP, ELF-like **non-executable** sample, and generator script
- `tests/` — offline regression tests
- `PRESENTATION.md` — reproducible presentation script
- `ASSURANCE.md` — feature audit, security boundaries, and next research phases

## Documentation references

- Wireshark TShark manual: https://www.wireshark.org/docs/man-pages/tshark.html
- Suricata EVE JSON format: https://docs.suricata.io/en/suricata-8.0.0/output/eve/eve-json-format.html
- Ghidra supported import formats: https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/Base/src/main/help/help/topics/ImporterPlugin/importer.htm
- scikit-learn Isolation Forest: https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html

This is a standalone prototype, not a validated or certified intrusion detection product. It is not evidence that the paper's H1–H4 claims are true. For a publishable result, use independent labeled traffic, adversarial proxy scenarios, actual sensor provenance, robust splits, false-positive measurements, and real hardware latency measurements.
