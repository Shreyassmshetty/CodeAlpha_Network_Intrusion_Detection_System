# NetShield NIDS – Installation Instructions

> **Authorized Lab Notice:** Only install and run Suricata on networks, virtual machines, or host interfaces that you own or have explicit written authorization to monitor.

---

## Prerequisites

- **Operating System:** Ubuntu 22.04/24.04 LTS, Debian 12, or Kali Linux (bare metal or VirtualBox/VMware local lab VM)
- **Python:** Python 3.10 or newer with `venv` and `pip`
- **Privileges:** `sudo` access to install Suricata and attach packet capture to an authorized interface

---

## Step 1: Install Suricata

On Ubuntu / Debian / Kali Linux:

```bash
sudo apt update
sudo apt install -y software-properties-common
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt update
sudo apt install -y suricata jq
```

Verify the installation:

```bash
suricata -V
```

Expected output resembles: `This is Suricata version 7.0.x RELEASE`.

---

## Step 2: Deploy NetShield Rules & Configuration

Copy the custom NetShield rules into Suricata's rule directory:

```bash
sudo mkdir -p /etc/suricata/rules /var/log/suricata
sudo cp rules/netshield.rules /etc/suricata/rules/netshield.rules
sudo cp config/suricata.yaml /etc/suricata/netshield-suricata.yaml
```

Grant your lab user read permissions on `/var/log/suricata/eve.json` (or add your user to the `suricata` / `adm` group):

```bash
sudo usermod -aG adm "$USER"
```

---

## Step 3: Set Up the Python Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

---

## Step 4: Handling Missing Suricata Installations

If Suricata is not yet installed (for example, while reviewing the dashboard on a workstation without root capture rights), NetShield will **not** crash or fabricate fake detections:

1. `/api/status` explicitly reports `engine_state: "suricata_not_installed"`.
2. Live Suricata alert counts remain `0`.
3. You may click **Load Test EVE Data** to inspect `data/sample_eve_test.json` (every record is explicitly tagged `TEST_DATA`), or upload an `eve.json` file captured from another lab VM.
