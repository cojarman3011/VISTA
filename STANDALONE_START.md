# VISTA Sentinel — Local Administrator edition

This supersedes the external-sensor deployment instructions in README.md. Snort, Suricata, Fail2Ban, TShark, tcpdump and Ghidra are **not prerequisites** for native passive IDS operation. Ghidra itself is optional for external decompilation. SMTP requires a configured mail relay and reachable network for delivery. Dependencies: Linux with AF_PACKET, Python 3, packages in requirements.txt, and CAP_NET_RAW on the sensor process alone. No firewall changes or installation of a third-party IDS are performed.

## Initial controlled Ubuntu test

Extract as your regular Linux user. In the extracted VISTA_Sentinel_Unified directory, with sufficient free disk space (verify with `df -h .`):

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export VISTA_DATA_DIR="$PWD/runtime"
mkdir -p -m 700 "$VISTA_DATA_DIR"
python cli.py native-discover
```

Start a two-minute transient service as your regular user, with packet-capture permission confined to the sensor. Use the actual physical interface from discovery; the example interface is enp0s25. Only monitor networks you administer. No promiscuous mode is enabled by this code.

```sh
sudo systemd-run --unit=vista-native-test --uid="$(id -un)" --gid="$(id -gn)" \
  --property=AmbientCapabilities=CAP_NET_RAW \
  --property=CapabilityBoundingSet=CAP_NET_RAW \
  --property=NoNewPrivileges=yes \
  --property=WorkingDirectory="$PWD" \
  --setenv=VISTA_DATA_DIR="$VISTA_DATA_DIR" \
  "$PWD/.venv/bin/python" "$PWD/cli.py" native --interface enp0s25 --duration 120
sudo journalctl -u vista-native-test -n 30 --no-pager
```

Open another terminal in the same directory (or run this in the original shell after systemd-run returns). To start dashboard without immediately initiating a full historical intelligence download during the packet test:

```sh
VISTA_INTEL_AUTO=0 .venv/bin/python cli.py serve
```

Dashboard opens without an application login at http://127.0.0.1:8766. From a trusted administrator PC, open a separate terminal and use `ssh -N -L 127.0.0.1:8766:127.0.0.1:8766 user@server`, then visit the same local URL. SSH authenticates the connection; VISTA does not verify the identity of local clients or SSH forwarding users. Restrict local accounts and SSH forwarding to trusted administrators. Do not expose the dashboard via a public listener, reverse proxy or shared/untrusted host. If the runtime directory is not private, verify its location and ownership and use `chmod 700 "$VISTA_DATA_DIR"`. The application rejects a group- or world-accessible runtime directory.

Normal traffic should produce stored packet metadata and flow records. Native sensor status reports session packet counts, decoded IP frames, kernel drops and tracking-limit skips. A healthy sensor does not imply malicious events are present. It monitors traffic visible to the selected interface, not every device on a switched LAN. Test with normal authorized traffic; don't trigger production bans deliberately. At expiry, the test service stops; the dashboard retains recorded evidence.

## Continuous service

Edit the user/group and paths in deployment/vista-native.service and deployment/vista@.service. Use the same regular account and private SSD-backed VISTA_DATA_DIR for all services. Create the environment file from deployment/vista.env.example with permissions 0600. Set VISTA_INTERFACE if necessary. Install the edited service units into /etc/systemd/system/ and enable vista-native.service, vista@dashboard.service, vista@notifications.service. Do not enable legacy Suricata/Fail2Ban units unless desired. Service templates must be configured before use. SMTP settings in environment file; recipient list and suppression in dashboard. Test email from dashboard and verify inbox acceptance.

Optional explicit OpenSSH failures can be ingested directly from the OS text auth log: `python cli.py monitor-auth /var/log/auth.log`. The process requires read access and an existing text log with OpenSSH failure messages. Optional systemd instance vista@auth.service. This is not dependent on Fail2Ban; journald-only hosts need a separate adapter. Failed authentication counts are explicit log events, not deductions from encrypted packets. No native ban/unban functionality. Avoid combining overlapping sources when interpreting totals.

## Detection and limitations

* Native Ethernet IPv4/IPv6 TCP, UDP and ICMP header decoding; VLAN and limited IPv6 extensions. Fixed 60-second windows (not sliding); at least eight distinct destination ports or 100 SYN packets from one observed source to one destination produces heuristic alerts. Thresholds may miss attacks, and authorized scans and retransmissions may trigger. This is not a comprehensive signature or exploit detection engine; CVE intelligence remains contextual. No automated IPS blocking.
* Native bidirectional flow windows of approximately 30 seconds; initial direction means first observed endpoint, not necessarily client. Rule alerts and ML anomalies feed existing durable notification queue. CPU-only Isolation Forest must be trained on reviewed benign flows. Collect representative traffic, review it, then run `python cli.py train-native-baseline` to explicitly approve the latest up to 2,000 native flows; at least 40 needed. Do not use synthetic demo data in the production database. The command adds to any existing approved baseline; use fresh runtime for an uncontaminated native experiment. Running sensor refreshes baseline periodically.
* Live packet data is sampled (100 decoded packets per five-second batch, with additional flushes for alerts), metadata only; no payload capture or live raw PCAP export. Stored native packet and ordinary flow records are capped at about 50,000 each; alert history and other database data are not capped. Monitor disk usage. Captures are not full network surveillance; no TCP reassembly, decrypted application content, full signature engine, or verified actor identity. Native classic Ethernet PCAP import works without TShark; PCAPNG and additional formats use optional TShark. Imported capture originals are retained and can be opened in Wireshark. Live packet details are available via IP drill-down but are sampled. Rule windows/flow state are in memory and reset after process restart.
* Six-hour intelligence update, offline cache, Ghidra staging and notifications remain as in prior edition. Initialize cache online using `python cli.py sync-intel` before expecting offline CVE coverage. No live internet provider tests in this environment.
* Automated interface discovery is available; full first-run installer and production validation are not yet complete.
