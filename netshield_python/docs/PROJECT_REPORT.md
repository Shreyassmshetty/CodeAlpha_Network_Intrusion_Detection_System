# Project Report: NetShield – Network Intrusion Detection System (NIDS)

**Program:** CodeAlpha Cyber Security Internship  
**Project Title:** NetShield – Network Intrusion Detection System (NIDS)  
**Technology Stack:** Suricata, Python 3, Flask, SQLite, HTML5, CSS3, JavaScript  

---

## 1. Executive Summary

Modern local and enterprise networks face continuous reconnaissance, credential stuffing, unauthorized lateral movement, and web exploitation attempts. **NetShield** is a passive Network Intrusion Detection System (NIDS) engineered to monitor authorized network interfaces using **Suricata**, parse structured **EVE JSON** telemetry in Python, persist alert triage states in SQLite, and present actionable incident intelligence inside a dark SOC-style web dashboard.

By design, NetShield strictly separates passive detection from automated disruption: it alerts administrators, records forensic context, and provides verified manual containment commands rather than automatically blocking IP addresses.

---

## 2. What Is a Network Intrusion Detection System (NIDS)?

A **Network Intrusion Detection System (NIDS)** is a passive security sensor positioned at a strategic network chokepoint (such as a switch SPAN/mirror port, network TAP, or host interface in promiscuous mode). Unlike a Host-based IDS (HIDS) that inspects local OS files and process logs, a NIDS inspects raw network packets in transit across the wire to detect:

- **Signature-based threats:** Known malicious byte sequences, scanner headers, exploit URIs, and malware test strings.
- **Threshold & behavioral indicators:** Rapid TCP SYN port sweeps, repeated SSH authentication bursts, SMB lateral probing, and unusually large ICMP payloads.
- **Protocol anomalies:** Malformed packet headers, cleartext use of deprecated protocols (e.g., Telnet), or abnormally long DNS queries indicative of tunneling.

Because a NIDS operates out-of-band (passively), it adds zero latency to production packets and cannot accidentally cause a denial-of-service outage through false-positive blocking.

---

## 3. How Suricata Works

**Suricata** is an open-source, multi-threaded network threat detection engine developed by the Open Information Security Foundation (OISF). Its packet processing pipeline follows five stages:

1. **Packet Acquisition (`af-packet` / `pcap`):** Captures frames from an authorized interface (`eth0`, `enp0s3`) or offline `.pcap` file using zero-copy ring buffers.
2. **Decoding & Defragmentation:** Decodes Layer 2–4 headers (Ethernet, IPv4/IPv6, TCP, UDP, ICMP) and reassembles fragmented IP packets.
3. **Stream Reassembly & App-Layer Parsing:** Reconstructs bidirectional TCP streams and automatically identifies Layer 7 protocols (`HTTP`, `DNS`, `TLS`, `SSH`, `SMB`) regardless of port number.
4. **Detection Engine:** Evaluates packets and parsed application buffers concurrently against loaded signature rules (`netshield.rules`), applying stateful flow checks and rate thresholds (`threshold: type both, track by_src`).
5. **EVE JSON Output:** Emits every matched alert alongside rich network telemetry (`flow`, `http`, `dns`, `tls`, `stats`) as newline-delimited JSON (NDJSON) into `/var/log/suricata/eve.json`.

---

## 4. How Detection Rules Work

Every Suricata rule consists of a **Rule Header** and **Rule Options**:

```text
alert tcp any any -> $HOME_NET 22 (msg:"NETSHIELD Suspicious Connection - Repeated SSH Brute-Force Attempts"; flags:S; flow:to_server; threshold:type both, track by_src, count 6, seconds 30; classtype:attempted-admin; priority:1; sid:9000004; rev:1;)
```

- **Action (`alert`):** Passive IDS mode — generates an EVE JSON alert without dropping traffic.
- **Protocol (`tcp`, `icmp`, `http`, `dns`):** Specifies the transport or parsed application protocol.
- **Direction & Endpoints (`any any -> $HOME_NET 22`):** Matches traffic from any source IP/port heading to port 22 on the monitored `HOME_NET`.
- **Content & PCRE Modifiers:** Inspects normalized protocol fields (`http.user_agent`, `http.uri`, `dns.query`) to prevent evasion.
- **Thresholding:** Prevents alert fatigue by firing only when an event crosses a defined rate (e.g., 15 SYN packets within 10 seconds from the same source).
- **Metadata (`classtype`, `priority`, `sid`, `rev`):** Assigns a unique Signature ID (`9000001`–`9000012`) and severity classification.

---

## 5. How Network Traffic Is Monitored & How Alerts Are Generated

1. Suricata attaches to the configured authorized interface in non-blocking mode and writes JSON events line-by-line into `eve.json`.
2. NetShield's `suricata_monitor.py` verifies whether the Suricata binary is installed and whether `eve.json` exists and is readable.
3. `eve_parser.py` parses each NDJSON line safely, extracting both general network activity (`flow`, `dns`, `http`, `tls`) and `event_type == "alert"` records.
4. Each alert is assigned a deterministic `Alert ID` (`NS-XXXXXXXXXX`), mapped from Suricata's numeric severity (`1`–`4`) into four SOC severity levels (`Critical`, `High`, `Medium`, `Low`), and tagged with strict provenance (`REAL_SURICATA` vs `TEST_DATA`).
5. `alert_manager.py` joins parsed alerts with SQLite review states and serves them through Flask REST endpoints (`/api/stats`, `/api/alerts`, `/api/events`, `/api/alerts/export`) to the browser dashboard, which refreshes automatically.

---

## 6. How Administrators Investigate Suspicious Activity

When NetShield raises an alert, a SOC analyst follows a disciplined four-step triage workflow:

1. **Verify Provenance & Scope:** Confirm the alert originates from `REAL_SURICATA`, inspect the timestamp, source/destination IP pair, protocol, and Signature ID.
2. **Correlate Context:** Filter the Network Activity table by the source IP to see preceding reconnaissance (e.g., a TCP SYN scan followed by an HTTP scanner and SQLi URI attempt) and inspect the raw EVE JSON payload.
3. **Validate on the Target Host:** Use the read-only host commands provided in NetShield's Response Playbook (`ss -tunap`, `/var/log/auth.log`, web server access logs) to distinguish false positives from true incidents.
4. **Notify, Document, and Manually Contain:** Record an Administrator Notification in NetShield, save investigation notes, mark the alert as reviewed, export CSV evidence for incident reporting, and—only after administrator confirmation—apply manual firewall containment (`ufw` / `iptables`) or isolate the lab host.

---

## 7. Security Engineering Safeguards

- **Passive-Only Operation:** Zero automatic IP blocking or firewall manipulation, preventing self-inflicted DoS.
- **Parameterized SQL Queries:** All SQLite review and notification operations use `?` placeholders.
- **Safe Subprocess Handling:** Suricata version checks use argument arrays with `shell=False`.
- **CSV Formula Neutralization:** Exported CSV fields sanitize leading `=`, `+`, `-`, and `@` characters.
- **No Fabricated Detections:** Missing Suricata installations are surfaced honestly rather than masked with simulated live alerts.

---

## 8. Conclusion

NetShield demonstrates an end-to-end, real-world NIDS architecture suitable for SOC education and authorized lab deployments. By combining Suricata's high-performance packet inspection with modular Python log processing, SQLite triage persistence, and an intuitive dark SOC dashboard, the project fulfills all functional, analytical, and operational goals of the CodeAlpha Cyber Security Internship.
