HISTORICAL DEVELOPMENT RECORD — not the authoritative V2 release description. See README.md.

> Historical reference for the supplied Sentinel prototype; README.md supersedes launch, integration and validation details. Old blue-theme screenshots are intentionally omitted.

# VISTA Sentinel — six-minute classroom demonstration

**Slide 1: The problem (45 seconds).**

Packet records and IDS alerts show network source and destination addresses, but a source address is not always the true originating host. A VPN, proxy, NAT device, or intentionally manipulated evidence may obscure origin. We should not conclude actor identity from a packet or an AI result.

**Slide 2: The architecture (60 seconds).**

Show the dashboard. Point out the independent methods: Suricata signature alert ingestion, deterministic Wireshark packet extraction, SQLite provenance retention, and an Isolation Forest model trained from a designated baseline. Explain that no language model participates.

**Slide 3: Evidence from synthetic test data (60 seconds).**

1. Press **Load synthetic presentation demo**. It trains on 120 synthetic baseline flows and adds a synthetic Suricata alert plus an unusually extreme flow.
2. Go to **Alerts & evidence**. Show the signature record, its source IP, its destination IP, and the ML anomaly score if flagged.
3. Say explicitly: the `198.51.100.23` address is **reserved test documentation space**, not a real attacker's location.

**Slide 4: IP investigation (45 seconds).**

Enter `198.51.100.23` under **Investigate an IP**. Show the evidence linked to that IP. Point to the assessment line stating that the upstream origin and actor are unresolved. Stress that not inventing an upstream attribution is an important system behavior.

**Slide 5: Raw packet evidence (60 seconds).**

If `tshark` is installed, upload `samples/port_sweep_synthetic.pcap` through **Capture & train**. The parser records the packet-frame evidence and applies the clearly labeled **possible SYN port sweep** heuristic. Without TShark installed, do not claim this step ran: use the already imported synthetic EVE flow/signature examples.

**Slide 6: Ghidra workspace (45 seconds).**

Upload `samples/sample_elf_header.bin` under **Ghidra file workspace**. Show the SHA-256 hash, ELF-like signature, extracted bytes and downloadable `.bin`. Emphasize that this is safe static staging, not malware execution or an already completed Ghidra decompilation. Upload a PDF only if you want to show that the software correctly warns it is not a native executable.

**Research conclusion (45 seconds).**

The prototype shows an integrated workflow for observed-IP alerts, anomaly detection and evidence staging. It **does not yet prove** origin verification, strong evidence authenticity, hardware acceleration, or improved detection accuracy. Next experiments must compare known-origin lab incidents and report detection rates, false positives, missed detections, and end-to-end latency.
