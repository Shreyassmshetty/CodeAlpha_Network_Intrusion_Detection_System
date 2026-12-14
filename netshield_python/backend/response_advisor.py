"""
NetShield NIDS - Safe Response Playbook Advisor
Generates non-destructive investigation checklists and manual containment guidance.
NetShield NEVER automatically blocks IPs or modifies firewall state.
"""

from __future__ import annotations

from typing import Any, Dict, List


def build_response_guidance(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Return structured, safe response guidance tailored to an alert."""
    msg = (alert.get("message") or "").lower()
    cat = (alert.get("category") or "").lower()
    src_ip = alert.get("src_ip", "<SOURCE_IP>")
    dest_ip = alert.get("dest_ip", "<DEST_IP>")
    dest_port = alert.get("dest_port") or "any"

    if "port scan" in msg or "recon" in cat:
        classification = "Network Reconnaissance / Port Scanning"
        investigation_steps: List[str] = [
            f"Verify whether {src_ip} belongs to an authorized vulnerability scanner or internal asset.",
            f"Review firewall and host logs on {dest_ip} to check if any targeted ports responded with SYN-ACK.",
            "Correlate subsequent connection attempts from the same source IP across HTTP, SSH, and SMB logs.",
            "Confirm no unauthorized services are exposed on the targeted host.",
        ]
        manual_guidance = [
            f"# Verify active connections from source IP on target host:\nss -tunap | grep {src_ip}",
            f"# Optional manual containment ONLY after administrator approval:\nsudo ufw insert 1 deny from {src_ip} to any",
        ]
    elif "ssh" in msg or "brute" in msg:
        classification = "Authentication Abuse / SSH Brute-Force"
        investigation_steps = [
            f"Inspect /var/log/auth.log on {dest_ip} for repeated Failed password entries from {src_ip}.",
            "Verify whether any login succeeded during or after the alert window.",
            "Confirm password authentication is disabled in favor of SSH key pairs and rate-limiting is configured.",
            "Notify the system owner and record the source host in the incident register.",
        ]
        manual_guidance = [
            f"# Inspect recent SSH authentication failures on target host:\nsudo grep '{src_ip}' /var/log/auth.log | tail -n 25",
            f"# Optional manual containment ONLY after administrator approval:\nsudo ufw insert 1 deny from {src_ip} to any port 22 proto tcp",
        ]
    elif "icmp" in msg:
        classification = "Anomalous ICMP / Potential Tunneling or Sweep"
        investigation_steps = [
            f"Check whether {src_ip} is performing routine monitoring or an unauthorized host discovery sweep.",
            "Inspect packet payload sizes in Suricata pcap/EVE metadata for embedded ASCII or encoded data.",
            f"Verify ICMP rate limits on internal routers serving {dest_ip}.",
        ]
        manual_guidance = [
            f"# Inspect recent ICMP traffic in lab capture (read-only):\nsudo tcpdump -nn -c 20 icmp and host {src_ip}",
            "# Review kernel ICMP rate limit settings:\nsysctl net.ipv4.icmp_ratelimit",
        ]
    elif "malware" in msg or "eicar" in msg or "trojan" in cat:
        classification = "Malicious Payload / Known Signature Match"
        investigation_steps = [
            f"Immediately verify whether this event originated from an authorized EICAR test or live endpoint {dest_ip}.",
            "Capture volatile artifacts and run an endpoint antivirus/EDR scan on the destination host.",
            "Trace the HTTP/DNS session associated with the alert to identify the downloaded file or URI.",
            "Escalate to the SOC lead before isolating the host.",
        ]
        manual_guidance = [
            f"# Search Suricata EVE log for related flows involving {dest_ip}:\ngrep '{dest_ip}' /var/log/suricata/eve.json | tail -n 20",
            "# Manual containment: disconnect the affected lab VM interface via hypervisor or switch port shutdown.",
        ]
    elif "sql injection" in msg or "web" in cat or "scanner" in msg:
        classification = "Web Application Probing / Injection Attempt"
        investigation_steps = [
            f"Review web server access logs on {dest_ip}:{dest_port} for the matching URI and HTTP status code.",
            "Confirm the web application uses parameterized SQL queries and returned HTTP 400/403 rather than 500/200.",
            f"Check for additional automated scanner requests from {src_ip}.",
        ]
        manual_guidance = [
            f"# Check web server logs for source IP activity (read-only):\ngrep '{src_ip}' /var/log/nginx/access.log | tail -n 30",
            f"# Optional manual containment ONLY after verification:\nsudo iptables -I INPUT -s {src_ip} -p tcp --dport {dest_port} -j DROP",
        ]
    else:
        classification = "Suspicious Network Activity"
        investigation_steps = [
            f"Correlate source {src_ip} and destination {dest_ip} against the lab asset inventory.",
            "Inspect surrounding Suricata flow, DNS, and TLS records within +/- 5 minutes of the timestamp.",
            "Document findings in the analyst review note and notify the network administrator.",
        ]
        manual_guidance = [
            f"# Inspect active sockets involving {src_ip} (read-only):\nss -tunap | grep {src_ip}",
            "# Document incident details before applying any manual firewall policy change.",
        ]

    return {
        "classification": classification,
        "policy_notice": (
            "Passive IDS Policy: NetShield records events and guides manual investigation. "
            "It never automatically blocks IP addresses or disrupts network connectivity."
        ),
        "recommended_actions": [
            "Notify the system/network administrator via the Audit Notification log",
            "Record suspicious event metadata and analyst findings",
            "Execute the verification checklist below on the target host",
            "Apply manual containment only after human confirmation",
        ],
        "investigation_steps": investigation_steps,
        "manual_containment_commands": manual_guidance,
    }
