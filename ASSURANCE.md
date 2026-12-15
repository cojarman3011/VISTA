HISTORICAL DEVELOPMENT RECORD — not the authoritative V2 release description. See README.md.

> Historical reference for the supplied Sentinel prototype; README.md supersedes launch, integration and validation details. Old blue-theme screenshots are intentionally omitted.

# Scope, assurance and development test log

## Completed versus proposed

| Requirement | Status | Validation type |
|---|---|---|
| Standalone browser interface | Implemented | FastAPI TestClient endpoints; browser screenshot/interactive check where environment supports it |
| Suricata EVE parsing | Implemented | Synthetic EVE input, duplicate protection tests |
| Known-pattern alerting | Implemented via **Suricata signatures** | Ingests signed alert event metadata; detection power depends on actual rules and sensor setup |
| ML network anomaly detection | Implemented | scikit-learn Isolation Forest really fitted on generated baseline, anomaly test included |
| Source-IP reporting | Implemented as **observed network source** | Test with reserved example address; no upstream actor verification |
| Alert delivery | Implemented, optional | HTTPS webhook and SMTP over TLS code; actual remote delivery requires a configured provider |
| TShark offline import | Implemented adapter | Parser command mocked in tests; hardware and installed TShark are pending real integration |
| Local live-log following | Implemented CLI | Not benchmarked for sustained production telemetry or adversarial floods |
| Ghidra staging | Implemented | Byte-for-byte integrity via SHA256 and actual download route test |
| Ghidra binary analysis | **Not implemented** | Ghidra GUI must be opened separately; no decompilation claimed |
| Authenticated cloud deployment | **Not implemented** | Bind to 127.0.0.1 only; do not expose publicly |
| Reliable upstream attribution behind VPN/proxy/NAT | **Not implemented** | Requires independent verified telemetry of intermediary or host |
| Hailo/GPU acceleration, adaptive scheduling | **Not implemented** | No LLM required; future ML inference optimization needs benchmarking |
| Scientifically measured IDS performance | **Not implemented** | Must test with held-out labeled traces and known-origin controlled laboratory cases |

## Safety and privacy controls

- No active network scanning, exploits, payload delivery, credentials collection, or automatic blocking.
- Uploaded unknown files are never executed; no archive auto-extraction, emulation or network intelligence lookups.
- No shell interpolations when invoking TShark; arguments are passed as a fixed executable argument list.
- Upload limit: 32 MiB. TShark: 4,000 packets, 45-second process limit. Baseline/EVE ingest: 30,000 lines per upload.
- Storage on user-selected SSD-backed runtime. Runtime directory should be protected by OS permissions and backup strategy.
- Optional alert delivery is outbound and user-configured by environment variables; no arbitrary destination URL accepted from dashboard.
- Browser serves local scripts/styles with restrictive CSP and ignores forwarded headers in IP observation.

## What the upcoming experiment should measure

1. True-positive/false-positive rates for Suricata rules and ML anomaly triage using held-out, labeled traffic.
2. Whether calibrated anomaly detection adds value over Suricata and simple packet heuristics at matched false-alert budget.
3. Ability to distinguish observed proxy endpoints from independently corroborated upstream hosts using controlled gateway + endpoint records.
4. Missed source attribution rates and correct abstention when records are absent or contradictory.
5. CPU baseline vs accelerator-compatible inference (if a suitable model/runtime becomes available); use **real measured end-to-end throughput**, not advertised TOPS.
6. Safety under malformed captures, oversized samples, event-log rotation, and untrusted uploads.

## Known engineering gaps

- The sensor data has no cryptographically authenticated provenance. A compromised Suricata sensor or forged upload can mislead the application.
- Source `src_ip` may not be the attacking system in every flow direction; the alert definition matters.
- ML is not trained on an independently validated deployment-specific baseline in this package. The synthetic baseline only proves the pipeline runs.
- Pcaps can contain sensitive information and may trigger parser vulnerabilities. Use a maintained TShark build in an isolated lab.
- Ghidra import of a raw binary may require architecture, endian and base-address selection; the tool cannot infer this reliably from arbitrary data.
- The app has no user authentication. Do not bind to public interfaces; use a local SSH tunnel if needed.
- The webhook/email notification code is not an enterprise message queue; slow/unreachable endpoints can delay alert insertion and require operational hardening.
- No claim is made that the entire original research proposal is complete or that its hypotheses have been demonstrated.
