# NetShield NIDS – Configuration Instructions

## 1. Identify Your Authorized Network Interface

List active network interfaces on your lab machine:

```bash
ip -br link show
```

Common lab interfaces include `eth0`, `enp0s3`, `ens33`, or a VirtualBox host-only adapter (`vboxnet0`).

---

## 2. Update `HOME_NET` and Interface in `suricata.yaml`

Open `config/suricata.yaml` and adjust:

1. **`vars.address-groups.HOME_NET`**: Set to your authorized lab CIDR subnet (e.g., `"[192.168.56.0/24]"` or `"[10.10.0.0/24]"`).
2. **`af-packet[0].interface`**: Replace `eth0` with your verified interface name.
3. **`outputs.eve-log`**: Ensure `enabled: yes` and `filename: eve.json` remain active so Suricata emits structured JSON lines.

---

## 3. Validate Configuration Before Running

Always run Suricata's built-in syntax validator (`-T`) before starting live capture:

```bash
sudo suricata -T -c /etc/suricata/netshield-suricata.yaml -v
```

Look for:
`Notice: suricata: Configuration provided was successfully loaded. Exiting.`

---

## 4. Start Suricata in Passive IDS Mode

Run Suricata attached to your authorized interface (replace `enp0s3` with your interface):

```bash
sudo suricata -c /etc/suricata/netshield-suricata.yaml -i enp0s3
```

Confirm EVE JSON records are being written:

```bash
tail -f /var/log/suricata/eve.json | jq '{time: .timestamp, type: .event_type, src: .src_ip, sig: .alert.signature}'
```

---

## 5. Configure NetShield Flask Backend Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SURICATA_EVE_LOG` | `/var/log/suricata/eve.json` | Path to real Suricata EVE JSON log |
| `NETSHIELD_INTERFACE` | `eth0` | Display label for monitored interface |
| `NETSHIELD_DB_PATH` | `data/netshield_state.db` | SQLite database for alert reviews & audit logs |
| `NETSHIELD_HOST` | `127.0.0.1` | Local bind address for Flask |
| `NETSHIELD_PORT` | `5000` | Port for Flask SOC dashboard |

Start the dashboard:

```bash
export SURICATA_EVE_LOG="/var/log/suricata/eve.json"
export NETSHIELD_INTERFACE="enp0s3"
python run.py
```
