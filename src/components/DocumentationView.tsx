import React, { useState } from 'react';
import { Download } from 'lucide-react';
import type { DeliverableFile } from '../types/nids';

interface DocumentationViewProps {
  deliverables: DeliverableFile[];
}

const GUIDE_SECTIONS = [
  {
    id: 'concepts',
    label: 'NIDS Architecture & Concepts',
  },
  {
    id: 'install',
    label: 'Installation & Setup',
  },
  {
    id: 'testing',
    label: 'Safe Lab Testing',
  },
  {
    id: 'report',
    label: 'Full Project Report',
  },
] as const;

export const DocumentationView: React.FC<DocumentationViewProps> = ({ deliverables }) => {
  const [activeSection, setActiveSection] = useState<(typeof GUIDE_SECTIONS)[number]['id']>('concepts');

  const reportFile = deliverables.find((f) => f.path === 'docs/PROJECT_REPORT.md');
  const installFile = deliverables.find((f) => f.path === 'docs/INSTALLATION.md');
  const configFile = deliverables.find((f) => f.path === 'docs/CONFIGURATION.md');
  const testingFile = deliverables.find((f) => f.path === 'docs/TESTING.md');

  const handleDownloadReport = () => {
    if (!reportFile) return;
    const blob = new Blob([reportFile.content], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'NetShield_NIDS_Project_Report.md';
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <section className="bg-[#111927] border border-slate-800 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1.5">
          {GUIDE_SECTIONS.map((sec) => (
            <button
              key={sec.id}
              type="button"
              onClick={() => setActiveSection(sec.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                activeSection === sec.id
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
              }`}
            >
              {sec.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={handleDownloadReport}
          className="px-3.5 py-2 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 text-white transition-colors inline-flex items-center gap-1.5 self-start lg:self-auto whitespace-nowrap cursor-pointer"
        >
          <Download className="w-3.5 h-3.5" />
          Download Project Report (.md)
        </button>
      </section>

      {activeSection === 'concepts' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <article className="bg-[#111927] border border-slate-800 rounded-lg p-6 space-y-2.5">
            <h2 className="text-base font-semibold text-slate-100">
              01. What Is a Network Intrusion Detection System (NIDS)?
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              A Network Intrusion Detection System passively monitors network traffic crossing an authorized
              interface, switch mirror (SPAN) port, or network TAP. By inspecting packet headers and
              reassembled application streams without modifying or dropping frames, a NIDS detects
              reconnaissance sweeps, brute-force attempts, protocol anomalies, and known attack signatures
              while introducing zero inline latency or outage risk.
            </p>
          </article>

          <article className="bg-[#111927] border border-slate-800 rounded-lg p-6 space-y-2.5">
            <h2 className="text-base font-semibold text-slate-100">02. How Suricata Works</h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Suricata is a multi-threaded open-source IDS engine built by the OISF. It captures raw packets
              via <span className="font-mono text-slate-200">af-packet</span> or{' '}
              <span className="font-mono text-slate-200">pcap</span>, decodes Ethernet/IP/TCP/UDP/ICMP headers,
              reassembles TCP streams, automatically identifies Layer 7 protocols (HTTP, DNS, TLS, SSH, SMB),
              evaluates rules in parallel, and writes structured telemetry to{' '}
              <span className="font-mono text-slate-200">/var/log/suricata/eve.json</span>.
            </p>
          </article>

          <article className="bg-[#111927] border border-slate-800 rounded-lg p-6 space-y-2.5">
            <h2 className="text-base font-semibold text-slate-100">
              03. How Detection Rules Work
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Each rule pairs a <strong>Header</strong> (action, protocol, source/destination IP &amp; port,
              direction) with <strong>Options</strong> (message, TCP flags, protocol buffers like{' '}
              <span className="font-mono text-slate-200">http.uri</span>, regex{' '}
              <span className="font-mono text-slate-200">pcre</span>, rate thresholds,{' '}
              <span className="font-mono text-slate-200">classtype</span>, and unique{' '}
              <span className="font-mono text-slate-200">sid</span>). Threshold rules such as{' '}
              <span className="font-mono text-slate-200">count 15, seconds 10</span> detect scanning bursts
              without flooding analysts with single-packet noise.
            </p>
          </article>

          <article className="bg-[#111927] border border-slate-800 rounded-lg p-6 space-y-2.5">
            <h2 className="text-base font-semibold text-slate-100">
              04. How Network Traffic Is Monitored
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              In an authorized lab VM or subnet, Suricata binds to a designated interface (such as{' '}
              <span className="font-mono text-slate-200">eth0</span> or{' '}
              <span className="font-mono text-slate-200">enp0s3</span>) defined in{' '}
              <span className="font-mono text-slate-200">suricata.yaml</span>. Every connection flow, DNS
              query, HTTP request, TLS handshake, and matched alert is appended as one JSON object per line
              (NDJSON), allowing Python to tail and parse records continuously without blocking Suricata.
            </p>
          </article>

          <article className="bg-[#111927] border border-slate-800 rounded-lg p-6 space-y-2.5">
            <h2 className="text-base font-semibold text-slate-100">
              05. How Alerts Are Generated &amp; Integrated with Python
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              When traffic matches a signature in <span className="font-mono text-slate-200">netshield.rules</span>,
              Suricata writes an <span className="font-mono text-slate-200">event_type: &quot;alert&quot;</span> record
              to <span className="font-mono text-slate-200">eve.json</span>. NetShield&apos;s Python parser
              (<span className="font-mono text-slate-200">backend/eve_parser.py</span>) normalizes the record into
              an Alert ID, UTC timestamp, endpoints, protocol, severity tier, and explicit data provenance tag
              (<span className="font-mono text-slate-200">REAL_SURICATA</span> vs{' '}
              <span className="font-mono text-slate-200">TEST_DATA</span>) before Flask serves it to the SOC dashboard.
            </p>
          </article>

          <article className="bg-[#111927] border border-slate-800 rounded-lg p-6 space-y-2.5">
            <h2 className="text-base font-semibold text-slate-100">
              06. How Administrators Investigate Suspicious Activity
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Analysts filter alerts by severity or IP, verify data provenance, correlate surrounding DNS/HTTP/flow
              events, and inspect the raw EVE JSON payload. Using read-only host checks (such as{' '}
              <span className="font-mono text-slate-200">ss -tunap</span> or{' '}
              <span className="font-mono text-slate-200">/var/log/auth.log</span>), the administrator validates
              the incident, logs a notification and review note, exports CSV evidence, and applies manual firewall
              containment only after human verification.
            </p>
          </article>
        </div>
      )}

      {activeSection === 'install' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 text-xs font-mono text-slate-300">
              docs/INSTALLATION.md
            </div>
            <pre className="p-5 text-xs font-mono text-slate-300 whitespace-pre-wrap leading-relaxed">
              {installFile?.content ?? 'Loading installation instructions...'}
            </pre>
          </section>

          <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 text-xs font-mono text-slate-300">
              docs/CONFIGURATION.md
            </div>
            <pre className="p-5 text-xs font-mono text-slate-300 whitespace-pre-wrap leading-relaxed">
              {configFile?.content ?? 'Loading configuration instructions...'}
            </pre>
          </section>
        </div>
      )}

      {activeSection === 'testing' && (
        <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 text-xs font-mono text-slate-300">
            docs/TESTING.md — Safe Authorized Lab Verification
          </div>
          <pre className="p-5 text-xs font-mono text-slate-300 whitespace-pre-wrap leading-relaxed">
            {testingFile?.content ?? 'Loading testing instructions...'}
          </pre>
        </section>
      )}

      {activeSection === 'report' && (
        <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 text-xs font-mono text-slate-300">
            docs/PROJECT_REPORT.md — CodeAlpha Cyber Security Internship Deliverable
          </div>
          <pre className="p-5 text-xs font-mono text-slate-300 whitespace-pre-wrap leading-relaxed">
            {reportFile?.content ?? 'Loading project report...'}
          </pre>
        </section>
      )}
    </div>
  );
};
