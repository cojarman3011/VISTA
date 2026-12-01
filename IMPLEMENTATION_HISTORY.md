# Local administrator edition — access model

No VISTA username, password, registration or account provisioning is needed. The Linux deployment administrator is responsible for installation and authorization. Use `sudo` only for service setup, not for running the dashboard. The dashboard binds to `127.0.0.1:8766` and accepts only loopback clients and the exact local Host values (`127.0.0.1:8766`, `localhost:8766`). Cross-origin browser requests are rejected. This is not per-user authentication: other local users/processes and anyone permitted to forward to the port can access the dashboard. Use only on a trusted administrator workstation or server with appropriately restricted SSH forwarding. Do not publish the port, proxy it or expose it to a shared/untrusted host. Runtime directory must have private permissions (`chmod 700` after verifying the intended directory); CLI and systemd use umask 077. Native sensor receives CAP_NET_RAW only via an administrator-authorized service. No automatic escalation or firewall changes.

For a fresh deployment follow STANDALONE_START.md. For an upgrade, stop VISTA services, back up the application and runtime, extract this edition into a clean directory and retain the same private runtime and environment settings. Do not overwrite existing evidence. No login migration is needed; prior account database files, if any, are not used. Update service paths if needed. Do not remove your existing external security services.

# VISTA Sentinel — Standalone Native IDS Edition

**Start here: [STANDALONE_START.md](STANDALONE_START.md).** Native Linux monitoring is the default recommended deployment. The older external-sensor instructions below are optional compatibility workflows, not requirements. The native sensor is a passive IDS prototype, not a full signature engine or IPS.

**When the Evidence Lies: Accelerator-Aware Counterfactual Origin Verification for Real-Time Cyber Intrusion Investigation**

One FastAPI dashboard combines the supplied Sentinel ML/Ghidra prototype and the original COV evidence-verification prototype. Warm ivory, forest/charcoal, orange and gold palette. No LLM required. CPU-based Isolation Forest is retained; Hailo acceleration is not implemented or claimed.

## Start on Linux / Raspberry Pi

Unzip on the SSD. Verify its mount before proceeding (`lsblk -f`, `findmnt -T /path/to/ssd`). Replace `/YOUR/VERIFIED/SSD` below with the existing SSD mount path; do not create a missing mount on the SD card.

```sh
cd /YOUR/VERIFIED/SSD/VISTA_Sentinel_Unified
export VISTA_DATA_DIR=/YOUR/VERIFIED/SSD/vista-sentinel-runtime
mkdir -p "$VISTA_DATA_DIR"
chmod 700 "$VISTA_DATA_DIR"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python cli.py serve
```

Open http://127.0.0.1:8766 on the host. From your Windows machine use an authorized SSH tunnel: `ssh -L 8766:127.0.0.1:8766 USER@PI_ADDRESS` and open the same URL locally. Replace USER and PI_ADDRESS with your actual values. Do not expose this unauthenticated research interface publicly. Start the service as a non-root user. It does not modify firewall configuration. All runtime databases and samples are kept in VISTA_DATA_DIR; install dependencies and keep the project itself on the SSD as well. The CLI requires VISTA_DATA_DIR but cannot independently prove that it is an SSD mount.

## Presentation walkthrough

1. Click **Load synthetic presentation demo**. This loads labeled synthetic Sentinel data and the controlled COV scenarios, not real incidents.
2. Review **Alerts & evidence**, then **Investigate an IP** (example: 198.51.100.23). Source IP is a sensor observation, not verified attacker identity. Recursive graph links are evidence associations only.
3. Choose **Origin verification**, review the corroborated controlled-lab case and compare it against missing/conflicting evidence. Imported CSV incidents remain open-world and cannot establish upstream origin by assertion. CSV schema example: `samples/demo_evidence.csv`. Synthetic benchmark data are isolated from user imports.
4. Choose **Ghidra file workspace**, upload `samples/sample_elf_header.bin`, inspect the hash/format/strings/hex and download the exact binary bytes. This fixture is a header sample, not a complete executable. Ghidra itself is separate. Exporting file bytes does not compile or decrypt a document. Never execute untrusted samples.
5. Choose **Zero-day intelligence**. Each source shows last success, last attempt/error and record count. Sync now requests a refresh; it does not guarantee success. Use a CVE identifier to search the local records. On a first offline startup OWASP guidance is available immediately but live vulnerability data is empty until the initial sync. No mock records are presented as real intelligence. The recent-records button refreshes the list.

## Intelligence sources and limitations

| Source | Mode | Meaning |
|---|---|---|
| Fortinet PSIRT | RSS | Vendor advisories |
| Fortinet Outbreak Alerts / Threat Signals / CSAF | RSS and structured CSAF | Public threat reports and vendor advisories |
| NIST NVD | Historical annual JSON + modified JSON, SHA-256 verified | Full CVE records, including available CVSS, CPE, CWE and references |
| CISA KEV | JSON | Known exploited vulnerabilities, not necessarily zero-days |
| Google Project Zero | Published RCA HTML table | Documented in-the-wild zero-day analyses, not exhaustive |
| OWASP Top 10:2025 | Bundled analyst reference | All ten categories with local review and mitigation summaries |
| OSV / GitHub Advisory Database | Incremental structured updates | Public dependency advisory records (initial recent window, not full history) |
| Google Project Zero CSV | Structured tracking dataset | Documented zero-day records |
| Zero Day Initiative | RSS | Published advisories, not necessarily exploited |

Official URLs are displayed in the dashboard and defined in `intelligence.py`. Project Zero RCA index: https://googleprojectzero.github.io/0days-in-the-wild/rca.html. Fortinet public feed documented at https://community.fortinet.com/fortigate-3/technical-tip-fortinet-product-vulnerabilities-news-feeds-143896. All external data is untrusted; no remote content is executed. No active page-fingerprint monitors remain. No FortiGuard subscription API credentials are required for these public sources. Paid FortiGuard databases are not connected. ThreatFox and MalwareBazaar reputation APIs are not part of this build; API key/access and live validation would be needed. Binary analysis is local metadata/byte staging, not a malware verdict.

The worker performs an immediate refresh when the server starts, then waits six hours between cycles. It only runs while the server is running. `VISTA_INTEL_AUTO=0` disables automatic refresh (manual refresh remains available). Source failures preserve previous records. An exact CVE lookup uses cached SQLite records. If a Suricata alert contains an explicit CVE identifier, its record is matched against the current cache whenever displayed, including older alerts. A CVE match is not proof of exploitation; absence of a match is not evidence of safety. AI anomalies flag unfamiliar flow patterns, not confirmed zero-days. Source entries from NVD and KEV do not automatically receive a zero-day label.

```sh
python cli.py sync-intel
python cli.py intel-status
python cli.py monitor /path/to/authorized/eve.json --interval 2
```

Run the monitor in another terminal with the same SSD runtime directory. TShark is optional (`sudo apt install tshark`) for offline PCAP import. Existing SMTP/webhook alert configuration is documented in LEGACY_SENTINEL_REFERENCE.md; alerts report observed IPs, not human attribution. See the Operations & notifications edition section below for the current durable asynchronous delivery path.

## Tests and status

```sh
VISTA_INTEL_AUTO=0 python -m unittest discover -s tests -v
```

29 automated tests passed in the build environment. Feed parsers, cache-failure handling and CVE retrospective enrichment were tested with fixtures. DNS/network restrictions prevented live feed retrieval, and browser navigation was administratively blocked. JavaScript syntax passed. TShark was unavailable; packet processing is tested with mocked output, not a real TShark run. No changes were made to your actual server or Raspberry Pi. This is a research prototype, not production-validated security or attribution software. See TEST_RESULTS.txt and the previous assurance/presentation references for baseline features.

## Offline-first mode

1. While connected to a trusted internet connection, run `python cli.py sync-intel` or use the dashboard Sync now button. The initial NVD mirror processes annual 2.0 feeds from 2002 (including earlier CVEs) through the current year, plus the modified feed. Feed metadata SHA-256 is checked on expanded bytes before atomic import. Full CVE JSON remains on the SSD in `intelligence.sqlite`. Incremental sync runs every six hours; a gap over seven days triggers annual feed reconciliation. Interrupted feeds resume by comparing metadata. Streaming `ijson` is required for feeds over 20 MB; keep the project dependencies installed before disconnecting. Allow substantial SSD space for the SQLite mirror, WAL, and temporary compressed and expanded files; size depends on the actual feeds.
2. Check the mirror status and last verified delta. The coverage panel distinguishes complete historical baseline from partial downloads and marks the NVD delta stale after 12 hours. A complete baseline does not imply all current vulnerabilities are known. Other sources retain their own status and downloaded advisory summaries; they are not complete historical replicas.
3. Select Enable offline mode, or set `VISTA_OFFLINE=1` before starting. This disables new intelligence downloads, including manual sync. An already-running individual fetch may finish; physical network isolation is still required for incident containment. All local analysis and search remain available. Resume online updates when safe; click Sync now to request an immediate refresh.
4. Search by CVE or description keywords and inspect full local NVD JSON (exact CVE searches). Open the bundled OWASP Top 10:2025 reference without internet access. These are original VISTA summaries, not a full reproduction of the OWASP publication, and do not automatically prove a category from traffic.
5. To prepare a separate isolated machine, stop VISTA on both hosts and copy the complete runtime directory (including all SQLite files and any WAL/SHM files) and the project directory to verified SSD storage. Install dependencies before isolation. Never copy a live SQLite database without a consistent backup.

Live initial download was blocked in the build environment by DNS restrictions. The package contains no complete pre-downloaded NVD database. Tests use synthetic records and mocked network failures. The large-feed ijson path must be exercised on the deployment; the installed environment only had the bounded standard-library fallback. OWASP reference: https://top10.owasp.org/2025/ ; NVD feed specification: https://nvd.nist.gov/vuln/data-feeds . This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Operations & notifications edition (replaces the synchronous delivery path)

VISTA is a passive investigation/IDS companion, not an IPS. Suricata must be installed and configured to collect authorized traffic; VISTA consumes its EVE JSON. Fail2Ban is optional and VISTA follows its existing log; it never changes firewall rules. Snort is not directly ingested in this release. Alerts are collected independently of the browser. Start the dashboard, log monitors, and notification worker as distinct services using the **same** SSD runtime path. The first monitor launch starts at the current end of the log to avoid emailing historical records. Use `--from-start` explicitly to replay historical logs (can send alerts). Checkpoints survive restart; rotations are detected but records written to an old file between polls can be missed. Monitor processes refresh their ML baseline every 30 seconds when its count changes.

### Configure delivery

1. Extract on SSD; create `.venv` there and install requirements. Copy `deployment/vista.env.example` to a private file on the SSD (`chmod 600`). Edit the actual paths and mail provider settings. For manual shell use, source a trusted file with `set -a; . /actual/ssd/path/vista.env; set +a` (shell quote values containing special characters). For systemd use its EnvironmentFile syntax. Do not paste passwords into the dashboard or chat. Configure the same file for the dashboard and all workers.
2. For Gmail SMTP use `smtp.gmail.com`, port 465, `ssl`, or port 587 and `starttls`; the sender account must permit SMTP authentication, typically with an app password if its account policy supports one. Other providers may require an authenticated relay, OAuth, or a provider-specific app password. This edition supports SMTP username/password and unauthenticated TLS relays; it does not implement OAuth. Do not disable TLS certificate checks. No Himalaya or Hermes changes are required. VISTA uses Python's SMTP client directly.
3. Launch `python cli.py serve` and `python cli.py notify-worker` in separate terminals sharing the environment. Open the local dashboard, go to Notifications, enter one or more destination emails, optionally enter IPs/CIDRs to suppress, and save. Remove an address to stop new and pending delivery to that recipient. Click **Send test email**. Verify the worker reports accepted by relay and actually check the recipient inbox. Acceptance does not guarantee inbox delivery. The queue retries failures with exponential backoff (up to one hour) and persists across restarts; delivery is at least once, so duplicates are possible after a crash. Only synthetic demo events are excluded automatically; manually importing historical logs may send alerts. Failed-login filter matches are recorded but not individually emailed to avoid flooding; bans, signatures, ML anomalies and packet heuristic alerts are emailed. Suppression affects outbound delivery only; the evidence and dashboard are unchanged.
4. For background monitoring run `python cli.py monitor /var/log/suricata/eve.json` and optionally `python cli.py monitor-fail2ban /var/log/fail2ban.log` with read permission. Ensure each log is accessible to the chosen service user; do not make sensitive logs world-readable. Dashboard will show heartbeat and delivery state. Keep application access local, via SSH tunnel for a remote server (`ssh -L 8766:127.0.0.1:8766 user@server`); there is no production authentication or RBAC. Do not expose it directly to the public internet.
5. To start after reboot, edit `deployment/vista@.service` to match your SSD paths, Linux user and group, and private environment file. Install with `sudo install -m 644 deployment/vista@.service /etc/systemd/system/vista@.service`, then `sudo systemctl daemon-reload` and `sudo systemctl enable --now vista@dashboard vista@notifications vista@suricata` (optionally `vista@fail2ban`). Verify using `systemctl status vista@notifications vista@suricata` and `journalctl -u vista@notifications`. The template does not install or start Suricata/Fail2Ban themselves. It is not installed or tested against the user's server from this environment.

### Evidence statistics and Wireshark review

The Operations panel refreshes every five seconds and shows observed counts, per-IP Suricata alerts, ML anomalies, Fail2Ban Found filter matches and Ban/Unban actions. Counts are retained evidence, not global lifetime sensor counters or active firewall bans. Clicking an IP opens stored event details including time, ports, transport, signature ID, action, available flow fields, packet frame number, length, protocol stack, hop limit/TTL and flags. Imported captures are retained by hash and can be downloaded for Wireshark review. Log-only events do not contain complete packet captures; detailed packet dissection requires a matching PCAP. PCAP imports are capped at the first 4,000 packets and 32 MiB through the dashboard. Storage retention requires operator management. Notifications remain pending while disconnected; local evidence and cached intelligence remain available. Dashboard offline mode pauses intelligence synchronization only, not SMTP notification delivery attempts.

## Dashboard redesign edition

The default interface is now a responsive, light multicolor operations dashboard with a fixed desktop navigation rail and all seven functional workspaces on one scrolling page. No external fonts, scripts, chart libraries, images or CDN requests are necessary. Charts are generated locally from the existing API: the activity timeline uses the latest 100 records in the selected evidence filter and excludes records whose timestamps cannot be unambiguously interpreted; the distribution chart uses six all-time event-category counts, not unique attacks. A source IP button navigates to the existing investigation workspace, which now also renders an explicit packet-frame table with links to retained capture files when available. The existing storage schema, notification configuration, service templates, and backend code are unchanged.

For an existing deployment, back up the application and runtime directory, stop the dashboard service, and replace `static/index.html`, `static/style.css`, and `static/app.js` together from this edition. Keep the existing SSD-backed `VISTA_DATA_DIR`, environment and credentials. Restart the dashboard service and hard-refresh the browser. For a fresh installation, use the setup instructions above. Do not expose the unauthenticated dashboard directly to the public internet. If installing from scratch, complete the intelligence backfill and verify email delivery before relying on monitoring.

Validation: 37 Python regression tests passed, Node syntax and DOM-test-double checks passed (`node tests/test_dashboard.js` from project root), and original UI IDs / backend integrity checks passed. A real Chromium navigation test was attempted but blocked by the execution environment's browser policy; visual rendering and full browser interaction still need confirmation on the deployed server. Live sensors, SMTP delivery to the user's provider, and upstream intelligence downloads were not retested by this UI-only release.
