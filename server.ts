import crypto from 'crypto';
import { execFile } from 'child_process';
import dotenv from 'dotenv';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import type {
  ActiveMode,
  AdminNotification,
  DashboardAnalytics,
  DataSourceTag,
  DeliverableFile,
  NetworkEvent,
  ResponseGuidance,
  SecurityAlert,
  SeverityLevel,
  SuricataRule,
  SuricataStatus,
} from './src/types/nids.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const PYTHON_PROJECT_DIR = path.resolve(__dirname, 'netshield_python');
const SAMPLE_EVE_PATH = path.resolve(PYTHON_PROJECT_DIR, 'data', 'sample_eve_test.json');
const RULES_PATH = path.resolve(PYTHON_PROJECT_DIR, 'rules', 'netshield.rules');
const SURICATA_EVE_LOG = process.env.SURICATA_EVE_LOG || '/var/log/suricata/eve.json';
const NETSHIELD_INTERFACE = process.env.NETSHIELD_INTERFACE || 'eth0';
const MAX_EVE_LINES = 5000;

interface ReviewRecord {
  reviewed: boolean;
  analystNote: string;
  reviewedAt: string | null;
}

const reviewStore = new Map<string, ReviewRecord>();
const notificationLog: AdminNotification[] = [];

let activeMode: ActiveMode = 'test';
let uploadedLines: string[] = [];
let uploadedFilename: string | null = null;

function probeSuricataBinary(): Promise<{ installed: boolean; version: string | null }> {
  return new Promise((resolve) => {
    // Safe execFile with fixed arguments and no shell interpolation
    execFile('suricata', ['-V'], { timeout: 2000 }, (err, stdout, stderr) => {
      if (err) {
        resolve({ installed: false, version: null });
        return;
      }
      const line = (stdout || stderr || '').trim().split('\n')[0] || 'Suricata installed';
      resolve({ installed: true, version: line });
    });
  });
}

async function getSuricataStatus(): Promise<SuricataStatus> {
  const probe = await probeSuricataBinary();
  let eveExists = false;
  let eveSize = 0;
  let eveModified: string | null = null;

  try {
    const stat = fs.statSync(SURICATA_EVE_LOG);
    if (stat.isFile()) {
      eveExists = true;
      eveSize = stat.size;
      eveModified = stat.mtime.toISOString();
    }
  } catch {
    eveExists = false;
  }

  let engineState: SuricataStatus['engineState'] = 'suricata_not_installed';
  let statusMessage =
    'Suricata binary is not installed in this runtime container. Switch to a local Linux lab host with Suricata to monitor live traffic, upload an eve.json capture, or inspect the clearly labeled Test Lab EVE JSON dataset.';

  if (probe.installed && eveExists) {
    engineState = 'monitoring_ready';
    statusMessage = `Suricata detected (${probe.version}). Real EVE JSON log available at ${SURICATA_EVE_LOG}.`;
  } else if (probe.installed && !eveExists) {
    engineState = 'installed_awaiting_log';
    statusMessage = `Suricata detected (${probe.version}), awaiting EVE JSON output at ${SURICATA_EVE_LOG}.`;
  }

  return {
    suricataInstalled: probe.installed,
    suricataVersion: probe.version,
    interfaceName: NETSHIELD_INTERFACE,
    eveLogPath: SURICATA_EVE_LOG,
    eveLogExists: eveExists,
    eveLogSizeBytes: eveSize,
    eveLogLastModified: eveModified,
    engineState,
    statusMessage,
    passiveIdsOnly: true,
    activeMode,
    uploadedFilename,
    checkedAt: new Date().toISOString(),
  };
}

function mapSeverity(
  suricataSeverity: number | null,
  category: string,
  signature: string
): SeverityLevel {
  const catLower = category.toLowerCase();
  const sigLower = signature.toLowerCase();

  if (suricataSeverity === 1) {
    const criticalTerms = [
      'trojan',
      'malware',
      'eicar',
      'sql injection',
      'exploit',
      'brute-force',
      'attempted-admin',
      'administrator privilege',
    ];
    if (criticalTerms.some((term) => catLower.includes(term) || sigLower.includes(term))) {
      return 'Critical';
    }
    return 'High';
  }
  if (suricataSeverity === 2) {
    return catLower.includes('attack') || sigLower.includes('brute') ? 'High' : 'Medium';
  }
  if (suricataSeverity === 3) {
    return 'Low';
  }
  return 'Low';
}

function buildAlertId(record: Record<string, unknown>, lineIndex: number): string {
  const alertObj = (record.alert as Record<string, unknown>) || {};
  const fingerprint = [
    record.timestamp ?? '',
    record.src_ip ?? '',
    record.src_port ?? '',
    record.dest_ip ?? '',
    record.dest_port ?? '',
    alertObj.signature_id ?? '',
    lineIndex,
  ].join('|');
  const hash = crypto.createHash('sha256').update(fingerprint).digest('hex').slice(0, 10).toUpperCase();
  return `NS-${hash}`;
}

function buildResponseGuidance(alert: {
  message: string;
  category: string;
  srcIp: string;
  destIp: string;
  destPort: number | null;
}): ResponseGuidance {
  const msg = alert.message.toLowerCase();
  const cat = alert.category.toLowerCase();
  const srcIp = alert.srcIp;
  const destIp = alert.destIp;
  const destPort = alert.destPort ?? 'any';

  if (msg.includes('port scan') || cat.includes('recon') || cat.includes('information leak')) {
    return {
      classification: 'Network Reconnaissance / Port Scanning',
      policyNotice:
        'Passive IDS Policy: NetShield notifies administrators and documents manual containment guidance. It never automatically blocks IP addresses or disrupts network connections.',
      recommendedActions: [
        'Notify the network administrator and record the reconnaissance sweep',
        'Verify whether the source IP belongs to an authorized lab scanner',
        'Inspect target host sockets for unintended exposed services',
        'Apply manual firewall containment only after human review',
      ],
      investigationSteps: [
        `Confirm whether ${srcIp} is an authorized internal host or external lab test node.`,
        `Check active listeners and firewall rules on ${destIp} to confirm whether scanned ports replied.`,
        'Correlate follow-up alerts from the same source IP across HTTP, SSH, and SMB telemetry.',
        'Document findings in the analyst review note before closing the incident.',
      ],
      manualContainmentCommands: [
        `# Inspect active sockets involving source host (read-only)\nss -tunap | grep '${srcIp}'`,
        `# Manual containment ONLY after administrator approval\nsudo ufw insert 1 deny from ${srcIp} to any`,
      ],
    };
  }

  if (msg.includes('ssh') || msg.includes('brute')) {
    return {
      classification: 'Authentication Abuse / SSH Brute-Force',
      policyNotice:
        'Passive IDS Policy: NetShield notifies administrators and documents manual containment guidance. It never automatically blocks IP addresses or disrupts network connections.',
      recommendedActions: [
        'Notify the system administrator immediately',
        'Audit /var/log/auth.log on the destination host for successful logins',
        'Enforce SSH key authentication and disable root password logins',
        'Apply manual rate-limiting or firewall rules if abuse persists',
      ],
      investigationSteps: [
        `Inspect /var/log/auth.log on ${destIp} for repeated Failed password records from ${srcIp}.`,
        'Verify whether any session returned Accepted publickey or Accepted password.',
        'Check /etc/ssh/sshd_config for PasswordAuthentication no and MaxAuthTries limits.',
        'Log the incident in the SOC register and mark reviewed once verified.',
      ],
      manualContainmentCommands: [
        `# Review recent SSH authentication attempts on target host (read-only)\nsudo grep '${srcIp}' /var/log/auth.log | tail -n 25`,
        `# Manual containment ONLY after administrator approval\nsudo ufw insert 1 deny from ${srcIp} to any port 22 proto tcp`,
      ],
    };
  }

  if (msg.includes('icmp')) {
    return {
      classification: 'Anomalous ICMP / Sweep or Oversized Payload',
      policyNotice:
        'Passive IDS Policy: NetShield notifies administrators and documents manual containment guidance. It never automatically blocks IP addresses or disrupts network connections.',
      recommendedActions: [
        'Record the anomalous ICMP traffic pattern in the incident log',
        'Verify whether ping monitoring tools are running from the source host',
        'Inspect packet payload lengths for possible covert channel data',
        'Review router/host ICMP rate limits manually',
      ],
      investigationSteps: [
        `Determine whether ${srcIp} is conducting routine reachability checks or an unauthorized sweep.`,
        'Inspect Suricata packet metadata and payload sizes (>512 bytes) for encoded strings.',
        `Confirm ICMP echo rate-limiting policy on ${destIp}.`,
      ],
      manualContainmentCommands: [
        `# Capture 20 ICMP frames for read-only inspection\nsudo tcpdump -nn -c 20 icmp and host ${srcIp}`,
        `# Check kernel ICMP rate limit setting (read-only)\nsysctl net.ipv4.icmp_ratelimit`,
      ],
    };
  }

  if (msg.includes('malware') || msg.includes('eicar') || cat.includes('trojan')) {
    return {
      classification: 'Malicious Payload / Signature Match',
      policyNotice:
        'Passive IDS Policy: NetShield notifies administrators and documents manual containment guidance. It never automatically blocks IP addresses or disrupts network connections.',
      recommendedActions: [
        'Escalate immediately to the SOC administrator',
        'Verify whether the trigger was an authorized EICAR lab test or real payload',
        'Run an offline endpoint antimalware scan on the destination host',
        'Manually isolate the lab VM via hypervisor/switch only after confirmation',
      ],
      investigationSteps: [
        `Check whether ${destIp} intentionally retrieved the EICAR test string during a lab validation test.`,
        'Inspect the full HTTP transaction URL, user-agent, and response status in EVE logs.',
        'Search all flows involving the destination IP for lateral SMB or DNS anomalies.',
      ],
      manualContainmentCommands: [
        `# Search Suricata EVE log for related host activity (read-only)\ngrep '${destIp}' /var/log/suricata/eve.json | tail -n 20`,
        '# Manual containment: detach the lab VM NIC in VirtualBox/VMware or disable the switch port',
      ],
    };
  }

  if (msg.includes('sql injection') || msg.includes('scanner') || cat.includes('web')) {
    return {
      classification: 'Web Application Probing / Injection Attempt',
      policyNotice:
        'Passive IDS Policy: NetShield notifies administrators and documents manual containment guidance. It never automatically blocks IP addresses or disrupts network connections.',
      recommendedActions: [
        'Notify the web application owner and SOC administrator',
        'Inspect web server access and error logs for HTTP 200/500 responses',
        'Verify parameterized SQL queries and input validation on the endpoint',
        'Consider manual reverse-proxy/WAF rule updates after verification',
      ],
      investigationSteps: [
        `Inspect web access logs on ${destIp}:${destPort} for requests from ${srcIp}.`,
        'Check HTTP response codes to verify the SQL pattern did not leak data or trigger database errors.',
        'Correlate automated scanner user-agents (Nikto/SQLMap) with preceding port scans.',
      ],
      manualContainmentCommands: [
        `# Inspect web server logs for source IP activity (read-only)\ngrep '${srcIp}' /var/log/nginx/access.log | tail -n 30`,
        `# Manual containment ONLY after administrator approval\nsudo iptables -I INPUT -s ${srcIp} -p tcp --dport ${destPort} -j DROP`,
      ],
    };
  }

  return {
    classification: 'Suspicious Network Activity',
    policyNotice:
      'Passive IDS Policy: NetShield notifies administrators and documents manual containment guidance. It never automatically blocks IP addresses or disrupts network connections.',
    recommendedActions: [
      'Notify the network administrator',
      'Record the suspicious event and correlate nearby flows',
      'Investigate the source and destination hosts manually',
      'Document verification results in NetShield',
    ],
    investigationSteps: [
      `Verify asset ownership for ${srcIp} and ${destIp}.`,
      'Inspect DNS, TLS, and TCP flow events within 5 minutes of the alert timestamp.',
      'Confirm whether the protocol or port is permitted by lab security policy.',
    ],
    manualContainmentCommands: [
      `# Inspect active network connections for ${srcIp} (read-only)\nss -tunap | grep '${srcIp}'`,
      '# Coordinate any manual firewall or ACL adjustment with the network administrator',
    ],
  };
}

function summarizeEvent(record: Record<string, unknown>, eventType: string): string {
  if (eventType === 'alert') {
    const alertObj = record.alert as Record<string, unknown> | undefined;
    return String(alertObj?.signature || 'Suricata security alert');
  }
  if (eventType === 'dns') {
    const dns = record.dns as Record<string, unknown> | undefined;
    return `DNS ${dns?.type || 'query'}: ${dns?.rrname || 'unknown'} (${dns?.rrtype || 'A'})`;
  }
  if (eventType === 'http') {
    const http = record.http as Record<string, unknown> | undefined;
    return `HTTP ${http?.http_method || 'GET'} ${http?.hostname || ''}${http?.url || '/'}`;
  }
  if (eventType === 'tls') {
    const tls = record.tls as Record<string, unknown> | undefined;
    return `TLS handshake · SNI ${tls?.sni || 'unknown'} (${tls?.version || 'TLS'})`;
  }
  if (eventType === 'flow') {
    const flow = record.flow as Record<string, unknown> | undefined;
    return `Flow ${flow?.state || 'established'} · ${flow?.bytes_toserver ?? 0}B → / ${flow?.bytes_toclient ?? 0}B ←`;
  }
  return `Suricata ${eventType} event`;
}

function parseEveLines(
  lines: string[],
  defaultSource: DataSourceTag
): { alerts: SecurityAlert[]; events: NetworkEvent[]; skipped: number } {
  const alerts: SecurityAlert[] = [];
  const events: NetworkEvent[] = [];
  let skipped = 0;

  const limit = Math.min(lines.length, MAX_EVE_LINES);
  for (let idx = 0; idx < limit; idx++) {
    const trimmed = lines[idx].trim();
    if (!trimmed) continue;

    let record: Record<string, unknown>;
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        skipped++;
        continue;
      }
      record = parsed as Record<string, unknown>;
    } catch {
      skipped++;
      continue;
    }

    const dataSource: DataSourceTag =
      record.netshield_source === 'TEST_DATA' || defaultSource === 'TEST_DATA'
        ? 'TEST_DATA'
        : defaultSource;

    const eventType = String(record.event_type || 'unknown').toLowerCase();
    const timestamp = String(record.timestamp || '');
    const srcIp = String(record.src_ip || '0.0.0.0');
    const destIp = String(record.dest_ip || '0.0.0.0');
    const srcPort = typeof record.src_port === 'number' ? record.src_port : null;
    const destPort = typeof record.dest_port === 'number' ? record.dest_port : null;
    const rawAppProto = typeof record.app_proto === 'string' && record.app_proto !== 'failed' ? record.app_proto : null;
    const protocol = String(rawAppProto || record.proto || 'UNKNOWN').toUpperCase();
    const interfaceName = String(record.in_iface || NETSHIELD_INTERFACE);

    events.push({
      id: `EVT-${String(idx + 1).padStart(5, '0')}`,
      timestamp,
      eventType,
      srcIp,
      srcPort,
      destIp,
      destPort,
      protocol,
      interfaceName,
      dataSource,
      summary: summarizeEvent(record, eventType),
    });

    if (eventType === 'alert' && record.alert && typeof record.alert === 'object') {
      const alertObj = record.alert as Record<string, unknown>;
      const category = String(alertObj.category || 'Uncategorized Alert');
      const message = String(alertObj.signature || 'Suricata Detection Alert');
      const suricataSeverity = typeof alertObj.severity === 'number' ? alertObj.severity : null;
      const severity = mapSeverity(suricataSeverity, category, message);
      const alertId = buildAlertId(record, idx);
      const review = reviewStore.get(alertId);
      const adminNotified = notificationLog.some((n) => n.alertId === alertId);

      alerts.push({
        alertId,
        timestamp,
        srcIp,
        srcPort,
        destIp,
        destPort,
        protocol,
        category,
        severity,
        suricataSeverity,
        signatureId: typeof alertObj.signature_id === 'number' ? alertObj.signature_id : null,
        message,
        action: String(alertObj.action || 'allowed'),
        interfaceName,
        dataSource,
        reviewed: review?.reviewed ?? false,
        analystNote: review?.analystNote ?? '',
        reviewedAt: review?.reviewedAt ?? null,
        adminNotified,
        rawEvent: record,
        responseGuidance: buildResponseGuidance({ message, category, srcIp, destIp, destPort }),
      });
    }
  }

  alerts.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
  events.sort((a, b) => b.timestamp.localeCompare(a.timestamp));

  return { alerts, events, skipped };
}

function loadActiveDataset(): { alerts: SecurityAlert[]; events: NetworkEvent[]; skipped: number } {
  if (activeMode === 'test') {
    if (!fs.existsSync(SAMPLE_EVE_PATH)) return { alerts: [], events: [], skipped: 0 };
    const lines = fs.readFileSync(SAMPLE_EVE_PATH, 'utf-8').split(/\r?\n/);
    return parseEveLines(lines, 'TEST_DATA');
  }
  if (activeMode === 'uploaded') {
    return parseEveLines(uploadedLines, 'UPLOADED_EVE');
  }
  if (!fs.existsSync(SURICATA_EVE_LOG)) {
    return { alerts: [], events: [], skipped: 0 };
  }
  try {
    const lines = fs.readFileSync(SURICATA_EVE_LOG, 'utf-8').split(/\r?\n/);
    return parseEveLines(lines, 'REAL_SURICATA');
  } catch {
    return { alerts: [], events: [], skipped: 0 };
  }
}

function computeAnalytics(alerts: SecurityAlert[], events: NetworkEvent[], skipped: number): DashboardAnalytics {
  const sevCounts: Record<SeverityLevel, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const protoCounts = new Map<string, number>();
  const srcCounts = new Map<string, number>();
  const destCounts = new Map<string, number>();
  const timeBuckets = new Map<
    string,
    { time: string; total: number; critical: number; high: number; medium: number; low: number }
  >();

  let reviewedCount = 0;

  for (const event of events) {
    protoCounts.set(event.protocol, (protoCounts.get(event.protocol) ?? 0) + 1);
  }

  for (const alert of alerts) {
    sevCounts[alert.severity]++;
    if (alert.reviewed) reviewedCount++;
    srcCounts.set(alert.srcIp, (srcCounts.get(alert.srcIp) ?? 0) + 1);
    destCounts.set(alert.destIp, (destCounts.get(alert.destIp) ?? 0) + 1);

    const bucketKey = alert.timestamp.length >= 16 ? alert.timestamp.slice(11, 16) : '00:00';
    const existing = timeBuckets.get(bucketKey) ?? {
      time: bucketKey,
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    existing.total++;
    if (alert.severity === 'Critical') existing.critical++;
    if (alert.severity === 'High') existing.high++;
    if (alert.severity === 'Medium') existing.medium++;
    if (alert.severity === 'Low') existing.low++;
    timeBuckets.set(bucketKey, existing);
  }

  return {
    summary: {
      totalAlerts: alerts.length,
      criticalAlerts: sevCounts.Critical,
      highAlerts: sevCounts.High,
      mediumAlerts: sevCounts.Medium,
      lowAlerts: sevCounts.Low,
      totalMonitoredEvents: events.length,
      reviewedCount,
      unreviewedCount: alerts.length - reviewedCount,
    },
    alertsOverTime: Array.from(timeBuckets.values()).sort((a, b) => a.time.localeCompare(b.time)),
    severityDistribution: (['Critical', 'High', 'Medium', 'Low'] as SeverityLevel[]).map((name) => ({
      name,
      count: sevCounts[name],
    })),
    protocolDistribution: Array.from(protoCounts.entries())
      .map(([protocol, count]) => ({ protocol, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8),
    topSourceIps: Array.from(srcCounts.entries())
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8),
    topDestinationIps: Array.from(destCounts.entries())
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8),
    activeMode,
    skippedLines: skipped,
  };
}

function parseSuricataRules(): SuricataRule[] {
  if (!fs.existsSync(RULES_PATH)) return [];
  const text = fs.readFileSync(RULES_PATH, 'utf-8');
  const rules: SuricataRule[] = [];

  const testCommandsBySid: Record<string, string> = {
    '9000001': 'sudo nmap -sS -p 1-100 --max-rate 50 <LAB_TARGET_IP>',
    '9000002': 'sudo nmap -sN -p 80,443 <LAB_TARGET_IP>',
    '9000003': 'sudo nmap -sX -p 80,8080 <LAB_TARGET_IP>',
    '9000004': 'for i in {1..7}; do ssh -o BatchMode=yes -o ConnectTimeout=1 test@<LAB_TARGET_IP>; done',
    '9000005': 'nc -zv <LAB_TARGET_IP> 23',
    '9000006': 'for i in {1..6}; do nc -zv -w 1 <LAB_TARGET_IP> 445; done',
    '9000007': 'ping -c 25 -i 0.2 <LAB_TARGET_IP>',
    '9000008': 'ping -c 3 -s 600 <LAB_TARGET_IP>',
    '9000009': "curl -X POST -d 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' http://<LAB_TARGET_IP>:8080/",
    '9000010': 'curl -A "Nikto/2.5.0" http://<LAB_TARGET_IP>:8080/',
    '9000011': 'curl "http://<LAB_TARGET_IP>:8080/search?q=1%20UNION%20SELECT%201"',
    '9000012': 'dig @<LAB_DNS_IP> aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test.lab TXT',
  };

  let currentGroup = 'General Detection';
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('# 1.')) currentGroup = 'Port Scanning Indicators';
    else if (line.startsWith('# 2.')) currentGroup = 'Suspicious & Repeated Connections';
    else if (line.startsWith('# 3.')) currentGroup = 'Unusual ICMP Traffic';
    else if (line.startsWith('# 4.')) currentGroup = 'Known Malicious Signatures';
    else if (line.startsWith('# 5.')) currentGroup = 'Suspicious Network Activity';

    if (!line || line.startsWith('#')) continue;

    const headerMatch = line.match(/^(\w+)\s+(\w+)\s+(\S+\s+\S+)\s+->\s+(\S+\s+\S+)\s+\(/);
    const msgMatch = line.match(/msg:"([^"]+)"/);
    const sidMatch = line.match(/sid:(\d+);/);
    const prioMatch = line.match(/priority:(\d+);/);
    const clsMatch = line.match(/classtype:([^;]+);/);
    const sid = sidMatch?.[1] ?? 'N/A';

    rules.push({
      sid,
      action: headerMatch?.[1] ?? 'alert',
      protocol: (headerMatch?.[2] ?? 'ANY').toUpperCase(),
      source: headerMatch?.[3] ?? 'any any',
      destination: headerMatch?.[4] ?? '$HOME_NET any',
      message: msgMatch?.[1] ?? line.slice(0, 80),
      classtype: clsMatch?.[1] ?? 'misc-activity',
      priority: prioMatch?.[1] ?? '3',
      categoryGroup: currentGroup,
      safeTestCommand: testCommandsBySid[sid] ?? 'Replay sample_eve_test.json or authorized lab traffic',
      raw: line,
    });
  }

  return rules;
}

function collectDeliverables(): DeliverableFile[] {
  const results: DeliverableFile[] = [];

  function walk(currentDir: string) {
    if (!fs.existsSync(currentDir)) return;
    for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
      if (entry.name === '__pycache__' || entry.name.endsWith('.pyc') || entry.name.endsWith('.db')) {
        continue;
      }
      const fullPath = path.resolve(currentDir, entry.name);
      // Enforce strict directory confinement
      if (!fullPath.startsWith(PYTHON_PROJECT_DIR + path.sep)) continue;
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const relPath = path.relative(PYTHON_PROJECT_DIR, fullPath).split(path.sep).join('/');
        const ext = path.extname(entry.name).toLowerCase();
        const content = fs.readFileSync(fullPath, 'utf-8');

        let category: DeliverableFile['category'] = 'Documentation';
        if (relPath.startsWith('backend/') || relPath === 'run.py' || relPath === 'requirements.txt') {
          category = 'Python Backend';
        } else if (relPath.startsWith('config/') || relPath.startsWith('rules/')) {
          category = 'Suricata Config & Rules';
        } else if (relPath.startsWith('frontend/')) {
          category = 'Flask Frontend';
        } else if (relPath.startsWith('data/')) {
          category = 'Test Data';
        }

        const langMap: Record<string, string> = {
          '.py': 'python',
          '.yaml': 'yaml',
          '.rules': 'suricata',
          '.html': 'html',
          '.css': 'css',
          '.js': 'javascript',
          '.json': 'json',
          '.md': 'markdown',
          '.txt': 'text',
        };

        results.push({
          path: relPath,
          name: entry.name,
          category,
          language: langMap[ext] ?? 'text',
          sizeBytes: Buffer.byteLength(content, 'utf-8'),
          content,
        });
      }
    }
  }

  walk(PYTHON_PROJECT_DIR);
  return results.sort((a, b) => a.path.localeCompare(b.path));
}

function escapeCsvCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

async function startServer() {
  // Check real Suricata on boot; if live EVE JSON exists, default to real mode automatically
  const bootStatus = await getSuricataStatus();
  if (bootStatus.suricataInstalled && bootStatus.eveLogExists) {
    activeMode = 'real';
  }

  const app = express();
  app.use(express.json({ limit: '5mb' }));

  // 1. Monitoring status endpoint
  app.get('/api/status', async (_req, res) => {
    const status = await getSuricataStatus();
    res.json(status);
  });

  // 2. Dashboard KPIs & chart series
  app.get('/api/stats', (_req, res) => {
    const { alerts, events, skipped } = loadActiveDataset();
    res.json(computeAnalytics(alerts, events, skipped));
  });

  // 3. Alerts list with filtering
  app.get('/api/alerts', (req, res) => {
    const { alerts } = loadActiveDataset();
    const severity = String(req.query.severity || 'all').toLowerCase();
    const ip = String(req.query.ip || '').trim().toLowerCase();
    const reviewed = String(req.query.reviewed || 'all').toLowerCase();
    const source = String(req.query.source || 'all').toUpperCase();

    const filtered = alerts.filter((alert) => {
      if (severity !== 'all' && alert.severity.toLowerCase() !== severity) return false;
      if (source !== 'ALL' && alert.dataSource !== source) return false;
      if (reviewed === 'reviewed' && !alert.reviewed) return false;
      if (reviewed === 'unreviewed' && alert.reviewed) return false;
      if (ip) {
        const haystack = `${alert.srcIp} ${alert.destIp} ${alert.message} ${alert.alertId} ${alert.category}`.toLowerCase();
        if (!haystack.includes(ip)) return false;
      }
      return true;
    });

    res.json({
      alerts: filtered,
      total: filtered.length,
      activeMode,
      notifications: notificationLog.slice(0, 50),
    });
  });

  // 4. Mark alert as reviewed / update analyst note
  app.post('/api/alerts/:alertId/review', (req, res) => {
    const { alertId } = req.params;
    if (!/^NS-[A-F0-9]{10}$/.test(alertId)) {
      res.status(400).json({ error: 'Invalid alert ID format.' });
      return;
    }
    const reviewed = Boolean(req.body?.reviewed ?? true);
    const analystNote = String(req.body?.analystNote ?? '').trim().slice(0, 1000);
    const reviewedAt = reviewed ? new Date().toISOString() : null;

    reviewStore.set(alertId, { reviewed, analystNote, reviewedAt });
    res.json({ alertId, reviewed, analystNote, reviewedAt });
  });

  // 5. Log safe Administrator Notification (non-destructive)
  app.post('/api/alerts/:alertId/notify', (req, res) => {
    const { alertId } = req.params;
    const { alerts } = loadActiveDataset();
    const alert = alerts.find((a) => a.alertId === alertId);
    if (!alert) {
      res.status(404).json({ error: 'Alert not found in active dataset.' });
      return;
    }
    const entry: AdminNotification = {
      id: `NTF-${Date.now().toString(36).toUpperCase()}`,
      alertId: alert.alertId,
      severity: alert.severity,
      srcIp: alert.srcIp,
      destIp: alert.destIp,
      summary: alert.message,
      notifiedAt: new Date().toISOString(),
    };
    notificationLog.unshift(entry);
    if (notificationLog.length > 200) notificationLog.length = 200;
    res.json(entry);
  });

  // 6. Export alerts as formula-safe CSV
  app.get('/api/alerts/export.csv', (req, res) => {
    const { alerts } = loadActiveDataset();
    const severity = String(req.query.severity || 'all').toLowerCase();
    const ip = String(req.query.ip || '').trim().toLowerCase();

    const filtered = alerts.filter((alert) => {
      if (severity !== 'all' && alert.severity.toLowerCase() !== severity) return false;
      if (ip) {
        const haystack = `${alert.srcIp} ${alert.destIp} ${alert.message}`.toLowerCase();
        if (!haystack.includes(ip)) return false;
      }
      return true;
    });

    const headers = [
      'Alert ID',
      'Timestamp',
      'Severity',
      'Category',
      'Source IP',
      'Source Port',
      'Destination IP',
      'Destination Port',
      'Protocol',
      'Signature ID',
      'Detection Message',
      'Data Source',
      'Reviewed',
      'Analyst Note',
    ];

    const rows = filtered.map((a) =>
      [
        a.alertId,
        a.timestamp,
        a.severity,
        a.category,
        a.srcIp,
        a.srcPort ?? '',
        a.destIp,
        a.destPort ?? '',
        a.protocol,
        a.signatureId ?? '',
        a.message,
        a.dataSource,
        a.reviewed ? 'Yes' : 'No',
        a.analystNote,
      ]
        .map(escapeCsvCell)
        .join(',')
    );

    const csv = [headers.join(','), ...rows].join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="netshield_alerts.csv"');
    res.send(csv);
  });

  // 7. Network activity stream (all EVE event types)
  app.get('/api/events', (req, res) => {
    const { events } = loadActiveDataset();
    const eventType = String(req.query.type || 'all').toLowerCase();
    const query = String(req.query.q || '').trim().toLowerCase();

    const filtered = events.filter((e) => {
      if (eventType !== 'all' && e.eventType !== eventType) return false;
      if (query) {
        const hay = `${e.srcIp} ${e.destIp} ${e.protocol} ${e.summary} ${e.eventType}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    res.json({ events: filtered.slice(0, 300), total: filtered.length, activeMode });
  });

  // 8. Switch data source mode (real vs explicitly labeled test dataset)
  app.post('/api/mode', (req, res) => {
    const requested = req.body?.mode;
    if (requested !== 'real' && requested !== 'test' && requested !== 'uploaded') {
      res.status(400).json({ error: "Mode must be 'real', 'test', or 'uploaded'." });
      return;
    }
    if (requested === 'uploaded' && uploadedLines.length === 0) {
      res.status(400).json({ error: 'No uploaded EVE JSON dataset available yet.' });
      return;
    }
    activeMode = requested;
    res.json({ activeMode });
  });

  // 9. Upload or paste real Suricata EVE JSON NDJSON
  app.post('/api/eve/upload', (req, res) => {
    const content: string = typeof req.body?.content === 'string' ? req.body.content : '';
    const filename: string = typeof req.body?.filename === 'string' ? req.body.filename.slice(0, 120) : 'uploaded_eve.json';

    const lines: string[] = content
      .split(/\r?\n/)
      .map((l: string) => l.trim())
      .filter(Boolean);

    if (lines.length === 0) {
      res.status(400).json({ error: 'EVE JSON payload is empty.' });
      return;
    }

    const parsed = parseEveLines(lines.slice(0, MAX_EVE_LINES), 'UPLOADED_EVE');
    if (parsed.events.length === 0) {
      res.status(400).json({
        error: 'No valid Suricata EVE JSON records were parsed. Ensure one JSON object per line (NDJSON).',
      });
      return;
    }

    uploadedLines = lines.slice(0, MAX_EVE_LINES);
    uploadedFilename = filename;
    activeMode = 'uploaded';

    res.json({
      activeMode,
      filename,
      parsedAlerts: parsed.alerts.length,
      parsedEvents: parsed.events.length,
      skippedLines: parsed.skipped,
    });
  });

  // 10. Suricata rules & config endpoint
  app.get('/api/rules', (_req, res) => {
    const rules = parseSuricataRules();
    const yamlPath = path.resolve(PYTHON_PROJECT_DIR, 'config', 'suricata.yaml');
    const suricataYaml = fs.existsSync(yamlPath) ? fs.readFileSync(yamlPath, 'utf-8') : '';
    res.json({ rules, suricataYaml });
  });

  // 11. Complete Python + Suricata + Flask deliverables
  app.get('/api/deliverables', (_req, res) => {
    const files = collectDeliverables();
    res.json({ files });
  });

  // Mount Vite middleware in dev, or serve dist in production
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[NetShield NIDS] Full-stack SOC server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
