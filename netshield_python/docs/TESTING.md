# NetShield NIDS – Safe Local Lab Testing Guide

> **Safety Rule:** Execute these tests **only** between virtual machines inside an isolated, authorized lab subnet (e.g., VirtualBox Host-Only Network `192.168.56.0/24`). Never target external hosts or production infrastructure.

---

## Method A: Offline Testing with Sample EVE JSON (No Root Required)

1. Start NetShield (`python run.py`).
2. Click **Load Test EVE Data** in the dashboard header.
3. Verify all alerts display the `TEST_DATA` provenance tag.
4. Test severity filtering, IP search (`198.51.100.24`), alert review notes, administrator notification logging, and CSV export.

---

## Method B: Live Suricata Verification in a 2-VM Local Lab

Assume:
- **Target / Sensor VM (running Suricata + NetShield):** `10.10.0.10`
- **Authorized Lab Tester VM:** `10.10.0.50`

### 1. Test Port Scan Rule (`SID 9000001` – Rapid TCP SYN Sweep)
```bash
sudo nmap -sS -p 1-100 --max-rate 50 10.10.0.10
```
Expected Alert: `NETSHIELD Port Scan Indicator - Rapid TCP SYN Sweep` (Medium/High).

### 2. Test Unusual ICMP Rules (`SID 9000007` & `SID 9000008`)
```bash
# Oversized ICMP payload (>512 bytes)
ping -c 3 -s 600 10.10.0.10

# Rapid ICMP echo sweep
ping -c 25 -i 0.2 10.10.0.10
```
Expected Alerts: `Oversized ICMP Payload (>512 bytes)` and `Rapid ICMP Echo Sweep`.

### 3. Test Known Scanner & SQLi URI Rules (`SID 9000010` & `SID 9000011`)
Start a temporary local Python HTTP server on the target VM (`python3 -m http.server 8080`), then run from the tester VM:
```bash
curl -A "Nikto/2.5.0" "http://10.10.0.10:8080/"
curl "http://10.10.0.10:8080/test?q=1%20UNION%20SELECT%201"
```
Expected Alerts: `Automated Web Recon User-Agent` and `Potential SQL Injection URI Pattern`.

### 4. Test Industry-Standard EICAR Malware Signature (`SID 9000009`)
Send the harmless EICAR test string over local HTTP inside your lab:
```bash
curl -X POST -d 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' http://10.10.0.10:8080/
```
Expected Alert: `NETSHIELD Malware Signature - EICAR Standard Test String Detected` (Critical).

---

## Method C: Replaying a Local PCAP File Through Suricata

You can also test Suricata offline against a captured `.pcap` file without live interface sniffing:

```bash
suricata -c config/suricata.yaml -r lab_capture.pcap -l ./pcap_logs
export SURICATA_EVE_LOG="./pcap_logs/eve.json"
python run.py
```
