# VISTA Sentinel

**Fast, accurate, evidence-supported cyber intrusion investigation.**

VISTA Sentinel is a standalone, local-first cybersecurity research application developed for security professionals. Its research objective is to reduce the time between observing suspicious network activity and reaching a reliable, evidence-supported conclusion about an intrusion and its technical origin.

## Original prototype (Local Administrator Edition)

The original prototype is the version deployed in the authorized Ubuntu laboratory on December 1, 2026. It combines:

- Native Linux packet acquisition and passive IDS indicators, without requiring Snort, Suricata or Fail2Ban.
- Local Isolation Forest anomaly detection using approximately 30-second flow windows, without an LLM or cloud AI dependency.
- Wireshark-style packet metadata and IP investigation, plus PCAP import and review.
- Counterfactual origin verification that abstains when the evidence cannot establish an upstream source.
- Offline-first vulnerability intelligence, six-hour refresh scheduling, Fortinet advisories, NIST NVD, CISA KEV, Project Zero, OSV, GitHub advisories and OWASP Top 10 guidance.
- Static file analysis and exact-byte export for Ghidra, without executing uploaded files.
- A local dashboard and persistent administrator notification queue with optional SMTP delivery and IP suppression.

## Initial live deployment

| Metric | Observed result |
| --- | ---: |
| Captured Ethernet frames | 577 |
| Decoded IP packets | 566 |
| Kernel-reported packet drops | 0 |
| Peak sensor memory | 11.4 MiB |
| Total sensor CPU time | 1.237 s |

Packet metadata was subsequently visible in the dashboard. These are preliminary capture observations, not detection-accuracy, comparative speed or attribution results. The original application is a passive IDS prototype, not an IPS or a production-validated security platform. Monitor only networks you own or are authorized to administer. Keep the unauthenticated dashboard on loopback and restrict local/SSH access to trusted administrators.

## Research upgrade — coming next

A separate development version adds configurable 1–60-second flow windows, batch inference, baseline drift reporting, opt-in bounded full-packet PCAP recording, source-specific intelligence freshness, model validation metrics, improved live counters and local listening-port exposure review. These improvements have not yet been validated on the live network and are **not part of the original version**. They will be evaluated for speed and accuracy before release. Further work includes multi-sensor traceback, hardware-accelerated inference, automated installation and executable distribution.

## Research

*When the Evidence Lies: Accelerator-Aware Counterfactual Origin Verification for Real-Time Cyber Intrusion Investigation.* The project studies detection latency, traceback latency, accuracy, false attribution, resource cost and resilience during network disconnection. No superiority over existing platforms is claimed.

## Repository status

The project introduction and roadmap are published. The original source tree and automated test workflow are prepared separately for upload; GitHub Actions results are not yet available. No live packet captures, private runtime databases or credentials will be published.

Developed by Corey Jarman / Skylinee Research.
