import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowUpRight, Database, ShieldAlert, Upload } from 'lucide-react';
import type {
  ActiveMode,
  DashboardAnalytics,
  SecurityAlert,
  SeverityLevel,
  SuricataStatus,
} from '../types/nids';

interface OverviewViewProps {
  status: SuricataStatus | null;
  analytics: DashboardAnalytics | null;
  recentAlerts: SecurityAlert[];
  loading: boolean;
  onSwitchMode: (mode: ActiveMode) => void;
  onSelectAlert: (alert: SecurityAlert) => void;
  onFilterByIp: (ip: string) => void;
  onOpenUpload: () => void;
  onOpenDocs: () => void;
}

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
};

const SEVERITY_TEXT_CLASS: Record<SeverityLevel, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
};

function formatTime(iso: string): string {
  if (!iso || iso.length < 19) return iso || '—';
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  status,
  analytics,
  recentAlerts,
  loading,
  onSwitchMode,
  onSelectAlert,
  onFilterByIp,
  onOpenUpload,
  onOpenDocs,
}) => {
  const summary = analytics?.summary ?? {
    totalAlerts: 0,
    criticalAlerts: 0,
    highAlerts: 0,
    mediumAlerts: 0,
    lowAlerts: 0,
    totalMonitoredEvents: 0,
    reviewedCount: 0,
    unreviewedCount: 0,
  };

  const kpis = [
    { label: 'Total Alerts', value: summary.totalAlerts, tone: 'text-slate-100' },
    { label: 'Critical', value: summary.criticalAlerts, tone: 'text-red-400' },
    { label: 'High Severity', value: summary.highAlerts, tone: 'text-orange-400' },
    { label: 'Medium Severity', value: summary.mediumAlerts, tone: 'text-amber-400' },
    { label: 'Low Severity', value: summary.lowAlerts, tone: 'text-sky-400' },
    { label: 'Monitored Events', value: summary.totalMonitoredEvents, tone: 'text-emerald-400' },
  ];

  const isRealModeEmpty = status?.activeMode === 'real' && summary.totalMonitoredEvents === 0;

  return (
    <div className="space-y-6">
      {/* Real Suricata Monitoring & Data Provenance Strip */}
      <section className="bg-[#111927] border border-slate-800 rounded-lg p-5">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono text-slate-400">
              <span
                className={
                  status?.engineState === 'monitoring_ready'
                    ? 'text-emerald-400 font-medium'
                    : 'text-amber-400 font-medium'
                }
              >
                {status?.engineState === 'monitoring_ready'
                  ? 'Suricata Engine Active'
                  : status?.engineState === 'installed_awaiting_log'
                    ? 'Suricata Installed · Awaiting EVE Log'
                    : 'Suricata Not Installed on This Host'}
              </span>
              <span aria-hidden="true">·</span>
              <span>Interface: {status?.interfaceName ?? 'eth0'}</span>
              <span aria-hidden="true">·</span>
              <span>Passive IDS Mode (Non-Blocking)</span>
            </div>
            <p className="text-sm text-slate-300 leading-relaxed max-w-4xl">
              {status?.activeMode === 'test'
                ? 'Active Source: Sample Test Lab EVE JSON (TEST_DATA). All displayed records originate from data/sample_eve_test.json using RFC 5737 test IP addresses and are explicitly separated from live detections.'
                : status?.activeMode === 'uploaded'
                  ? `Active Source: Uploaded EVE JSON (${status.uploadedFilename ?? 'eve.json'}). Showing parsed events from your uploaded Suricata capture.`
                  : status?.statusMessage ?? 'Inspecting Suricata installation and EVE JSON log path...'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div
              className="inline-flex items-center p-1 bg-[#0B111A] border border-slate-800 rounded-lg"
              role="group"
              aria-label="Data source mode"
            >
              <button
                type="button"
                onClick={() => onSwitchMode('real')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  status?.activeMode === 'real'
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Live Suricata
              </button>
              <button
                type="button"
                onClick={() => onSwitchMode('test')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  status?.activeMode === 'test'
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Test Lab Dataset
              </button>
              {status?.uploadedFilename && (
                <button
                  type="button"
                  onClick={() => onSwitchMode('uploaded')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    status?.activeMode === 'uploaded'
                      ? 'bg-slate-800 text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Uploaded EVE
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* 6-Column KPI Grid */}
      <section className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpis.map((item) => (
          <div
            key={item.label}
            className="bg-[#111927] border border-slate-800 rounded-lg px-4 py-4 flex flex-col justify-between"
          >
            <span className="text-xs text-slate-400 font-medium">{item.label}</span>
            <div className={`mt-2.5 text-2xl font-mono font-semibold tabular-nums ${item.tone}`}>
              {loading ? '—' : item.value.toLocaleString()}
            </div>
          </div>
        ))}
      </section>

      {isRealModeEmpty ? (
        <section className="bg-[#111927] border border-slate-800 rounded-lg p-8 text-center">
          <div className="mx-auto w-10 h-10 rounded-lg bg-slate-800/80 flex items-center justify-center text-amber-400 mb-4">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <h2 className="text-lg font-semibold text-slate-100">
            No Live Suricata EVE JSON Events Detected
          </h2>
          <p className="mt-2 text-sm text-slate-400 max-w-xl mx-auto leading-relaxed">
            NetShield never generates fake live alerts. Suricata is either not installed on this host or{' '}
            <span className="font-mono text-slate-300">{status?.eveLogPath}</span> does not contain events yet.
            Install Suricata on your local lab VM, upload a captured <span className="font-mono text-slate-300">eve.json</span>,
            or inspect the explicitly labeled test dataset.
          </p>
          <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => onSwitchMode('test')}
              className="px-4 py-2 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 text-white transition-colors inline-flex items-center gap-2 whitespace-nowrap cursor-pointer"
            >
              <Database className="w-3.5 h-3.5" />
              Load Labeled Test Dataset
            </button>
            <button
              type="button"
              onClick={onOpenUpload}
              className="px-4 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors inline-flex items-center gap-2 whitespace-nowrap cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Upload Suricata EVE JSON
            </button>
            <button
              type="button"
              onClick={onOpenDocs}
              className="px-4 py-2 text-xs font-medium rounded-md text-slate-300 hover:text-white border border-slate-800 hover:border-slate-700 transition-colors whitespace-nowrap cursor-pointer"
            >
              View Installation Guide
            </button>
          </div>
        </section>
      ) : (
        <>
          {/* Primary Charts Row: Alerts Over Time + Severity Distribution */}
          <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="lg:col-span-2 bg-[#111927] border border-slate-800 rounded-lg p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">Alerts Over Time</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Chronological volume of Suricata rule matches grouped by minute bucket (UTC)
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-400 tabular-nums">
                  {analytics?.alertsOverTime.length ?? 0} intervals
                </span>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={analytics?.alertsOverTime ?? []}
                    margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient id="alertAreaFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
                    <XAxis
                      dataKey="time"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0b111a',
                        borderColor: '#334155',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#e2e8f0',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="total"
                      name="Alerts"
                      stroke="#0ea5e9"
                      strokeWidth={2}
                      fill="url(#alertAreaFill)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#111927] border border-slate-800 rounded-lg p-5">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-100">Alert Distribution by Severity</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Mapped from Suricata signature priority &amp; classification
                </p>
              </div>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={analytics?.severityDistribution ?? []}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 4, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" horizontal={false} />
                    <XAxis
                      type="number"
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={64}
                      stroke="#64748b"
                      tick={{ fill: '#cbd5e1', fontSize: 12 }}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                      contentStyle={{
                        backgroundColor: '#0b111a',
                        borderColor: '#334155',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#e2e8f0',
                      }}
                    />
                    <Bar dataKey="count" name="Alerts" radius={[0, 4, 4, 0]} barSize={22}>
                      {(analytics?.severityDistribution ?? []).map((entry) => (
                        <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </section>

          {/* Secondary Charts Row: Protocol Distribution, Top Source IPs, Top Destination IPs */}
          <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="bg-[#111927] border border-slate-800 rounded-lg p-5">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-100">Protocol Distribution</h2>
                <p className="text-xs text-slate-400 mt-0.5">All monitored EVE JSON events by protocol</p>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={analytics?.protocolDistribution ?? []}
                    margin={{ top: 4, right: 8, left: -18, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
                    <XAxis
                      dataKey="protocol"
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                      contentStyle={{
                        backgroundColor: '#0b111a',
                        borderColor: '#334155',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#e2e8f0',
                      }}
                    />
                    <Bar dataKey="count" name="Events" fill="#38bdf8" radius={[4, 4, 0, 0]} barSize={26} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#111927] border border-slate-800 rounded-lg p-5">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-100">Top Source IP Addresses</h2>
                <p className="text-xs text-slate-400 mt-0.5">Click an IP to filter the alert queue</p>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={analytics?.topSourceIps ?? []}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 6, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" horizontal={false} />
                    <XAxis
                      type="number"
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="ip"
                      width={112}
                      stroke="#64748b"
                      tick={{ fill: '#cbd5e1', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                      contentStyle={{
                        backgroundColor: '#0b111a',
                        borderColor: '#334155',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#e2e8f0',
                      }}
                    />
                    <Bar
                      dataKey="count"
                      name="Alerts"
                      fill="#f97316"
                      radius={[0, 4, 4, 0]}
                      barSize={18}
                      className="cursor-pointer"
                      onClick={(data) => {
                        const ip = (data?.payload as { ip?: string } | undefined)?.ip;
                        if (typeof ip === 'string') {
                          onFilterByIp(ip);
                        }
                      }}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#111927] border border-slate-800 rounded-lg p-5">
              <div className="mb-4">
                <h2 className="text-sm font-semibold text-slate-100">Top Destination IP Addresses</h2>
                <p className="text-xs text-slate-400 mt-0.5">Most frequently targeted monitored hosts</p>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={analytics?.topDestinationIps ?? []}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 6, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" horizontal={false} />
                    <XAxis
                      type="number"
                      allowDecimals={false}
                      stroke="#64748b"
                      tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="ip"
                      width={102}
                      stroke="#64748b"
                      tick={{ fill: '#cbd5e1', fontSize: 11, fontFamily: 'JetBrains Mono' }}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                      contentStyle={{
                        backgroundColor: '#0b111a',
                        borderColor: '#334155',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#e2e8f0',
                      }}
                    />
                    <Bar
                      dataKey="count"
                      name="Alerts"
                      fill="#6366f1"
                      radius={[0, 4, 4, 0]}
                      barSize={18}
                      className="cursor-pointer"
                      onClick={(data) => {
                        const ip = (data?.payload as { ip?: string } | undefined)?.ip;
                        if (typeof ip === 'string') {
                          onFilterByIp(ip);
                        }
                      }}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </section>

          {/* Recent Security Incidents Table */}
          <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">Recent Security Incidents</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Latest alerts detected from active EVE JSON stream · Click any row for investigation guidance
                </p>
              </div>
              <span className="text-xs font-mono text-slate-400 tabular-nums whitespace-nowrap">
                {summary.reviewedCount} reviewed · {summary.unreviewedCount} open
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-medium">
                    <th className="py-3 px-4 whitespace-nowrap">Alert ID</th>
                    <th className="py-3 px-4 whitespace-nowrap">Timestamp (UTC)</th>
                    <th className="py-3 px-4 whitespace-nowrap">Severity</th>
                    <th className="py-3 px-4 whitespace-nowrap">Source IP</th>
                    <th className="py-3 px-4 whitespace-nowrap">Destination IP</th>
                    <th className="py-3 px-4 whitespace-nowrap">Protocol</th>
                    <th className="py-3 px-4">Detection Message</th>
                    <th className="py-3 px-4 whitespace-nowrap">Origin</th>
                    <th className="py-3 px-4 text-right whitespace-nowrap">Triage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {recentAlerts.slice(0, 8).map((alert) => (
                    <tr
                      key={alert.alertId}
                      onClick={() => onSelectAlert(alert)}
                      className="hover:bg-slate-800/40 transition-colors cursor-pointer"
                    >
                      <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap tabular-nums">
                        {alert.alertId}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                        {formatTime(alert.timestamp)}
                      </td>
                      <td className={`py-3 px-4 font-medium whitespace-nowrap ${SEVERITY_TEXT_CLASS[alert.severity]}`}>
                        {alert.severity}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap tabular-nums">
                        {alert.srcIp}
                        {alert.srcPort ? `:${alert.srcPort}` : ''}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap tabular-nums">
                        {alert.destIp}
                        {alert.destPort ? `:${alert.destPort}` : ''}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                        {alert.protocol}
                      </td>
                      <td className="py-3 px-4 text-slate-200 max-w-sm truncate" title={alert.message}>
                        {alert.message}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {alert.dataSource === 'TEST_DATA' ? 'Test Data' : alert.dataSource === 'UPLOADED_EVE' ? 'Uploaded' : 'Live'}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <span className={alert.reviewed ? 'text-emerald-400' : 'text-slate-400'}>
                          {alert.reviewed ? 'Reviewed' : 'Open'}
                        </span>
                        <ArrowUpRight className="w-3.5 h-3.5 inline-block ml-1.5 text-slate-500" />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
};
