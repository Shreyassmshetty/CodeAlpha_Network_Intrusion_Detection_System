import React, { useEffect, useState } from 'react';
import {
  Bell,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Search,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type { AdminNotification, SecurityAlert, SeverityLevel } from '../types/nids';

interface AlertsViewProps {
  alerts: SecurityAlert[];
  notifications: AdminNotification[];
  selectedAlert: SecurityAlert | null;
  severityFilter: string;
  reviewedFilter: string;
  ipSearch: string;
  onSeverityChange: (val: string) => void;
  onReviewedChange: (val: string) => void;
  onIpSearchChange: (val: string) => void;
  onSelectAlert: (alert: SecurityAlert | null) => void;
  onSaveReview: (alertId: string, reviewed: boolean, note: string) => Promise<void>;
  onNotifyAdmin: (alertId: string) => Promise<void>;
  onExportCsv: () => void;
}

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

export const AlertsView: React.FC<AlertsViewProps> = ({
  alerts,
  notifications,
  selectedAlert,
  severityFilter,
  reviewedFilter,
  ipSearch,
  onSeverityChange,
  onReviewedChange,
  onIpSearchChange,
  onSelectAlert,
  onSaveReview,
  onNotifyAdmin,
  onExportCsv,
}) => {
  const [noteDraft, setNoteDraft] = useState('');
  const [saving, setSaving] = useState(false);
  const [notifying, setNotifying] = useState(false);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [showRawJson, setShowRawJson] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  useEffect(() => {
    if (selectedAlert) {
      setNoteDraft(selectedAlert.analystNote || '');
      setShowRawJson(false);
      setFeedback(null);
    }
  }, [selectedAlert?.alertId]);

  const handleReviewSubmit = async (nextReviewed: boolean) => {
    if (!selectedAlert) return;
    setSaving(true);
    try {
      await onSaveReview(selectedAlert.alertId, nextReviewed, noteDraft);
      setFeedback(nextReviewed ? 'Alert marked as reviewed and note saved.' : 'Alert reopened for triage.');
    } finally {
      setSaving(false);
    }
  };

  const handleNotify = async () => {
    if (!selectedAlert) return;
    setNotifying(true);
    try {
      await onNotifyAdmin(selectedAlert.alertId);
      setFeedback('Administrator notification recorded in the incident audit log.');
    } finally {
      setNotifying(false);
    }
  };

  const handleCopyCommand = async (cmd: string, idx: number) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedIdx(idx);
      setTimeout(() => setCopiedIdx(null), 1600);
    } catch {
      // Clipboard blocked in restricted context
    }
  };

  return (
    <div className="space-y-5">
      {/* Filter Toolbar */}
      <section className="bg-[#111927] border border-slate-800 rounded-lg p-4 flex flex-col lg:flex-row lg:items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={ipSearch}
            onChange={(e) => onIpSearchChange(e.target.value)}
            placeholder="Search by source/destination IP, Alert ID, or detection message..."
            className="w-full bg-[#0B111A] border border-slate-800 rounded-md pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center p-1 bg-[#0B111A] border border-slate-800 rounded-md">
            {['all', 'critical', 'high', 'medium', 'low'].map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => onSeverityChange(sev)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors capitalize whitespace-nowrap cursor-pointer ${
                  severityFilter === sev
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev === 'all' ? 'All Severities' : sev}
              </button>
            ))}
          </div>

          <select
            value={reviewedFilter}
            onChange={(e) => onReviewedChange(e.target.value)}
            aria-label="Filter by review status"
            className="bg-[#0B111A] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
          >
            <option value="all">All Triage States</option>
            <option value="unreviewed">Unreviewed Only</option>
            <option value="reviewed">Reviewed Only</option>
          </select>

          <button
            type="button"
            onClick={onExportCsv}
            className="px-3.5 py-2 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 text-white transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      </section>

      {/* Main Split Workspace: Alert Queue + Investigation Drawer */}
      <div className={`grid grid-cols-1 ${selectedAlert ? 'xl:grid-cols-12' : ''} gap-5 items-start`}>
        <section
          className={`${
            selectedAlert ? 'xl:col-span-7' : 'w-full'
          } bg-[#111927] border border-slate-800 rounded-lg overflow-hidden`}
        >
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span className="font-medium text-slate-200">
              Security Alerts ({alerts.length.toLocaleString()})
            </span>
            <span>Select an alert to view details and safe containment guidance</span>
          </div>

          {alerts.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              No security alerts match the current filter criteria.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-medium">
                    <th className="py-3 px-4 whitespace-nowrap">Alert ID</th>
                    <th className="py-3 px-4 whitespace-nowrap">Timestamp</th>
                    <th className="py-3 px-4 whitespace-nowrap">Severity</th>
                    <th className="py-3 px-4 whitespace-nowrap">Source → Destination</th>
                    <th className="py-3 px-4 whitespace-nowrap">Proto</th>
                    <th className="py-3 px-4">Detection Message</th>
                    <th className="py-3 px-4 whitespace-nowrap">Origin</th>
                    <th className="py-3 px-4 text-right whitespace-nowrap">Review</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {alerts.map((alert) => {
                    const isSelected = selectedAlert?.alertId === alert.alertId;
                    return (
                      <tr
                        key={alert.alertId}
                        onClick={() => onSelectAlert(alert)}
                        className={`transition-colors cursor-pointer ${
                          isSelected ? 'bg-sky-950/35' : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap tabular-nums">
                          {alert.alertId}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                          {formatTime(alert.timestamp)}
                        </td>
                        <td
                          className={`py-3 px-4 font-semibold whitespace-nowrap ${SEVERITY_TEXT_CLASS[alert.severity]}`}
                        >
                          {alert.severity}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-200 whitespace-nowrap tabular-nums">
                          {alert.srcIp} <span className="text-slate-500">→</span> {alert.destIp}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                          {alert.protocol}
                        </td>
                        <td className="py-3 px-4 text-slate-200 max-w-xs truncate" title={alert.message}>
                          {alert.message}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                          {alert.dataSource === 'TEST_DATA'
                            ? 'TEST_DATA'
                            : alert.dataSource === 'UPLOADED_EVE'
                              ? 'UPLOADED'
                              : 'LIVE'}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <span className={alert.reviewed ? 'text-emerald-400 font-medium' : 'text-slate-400'}>
                            {alert.reviewed ? 'Reviewed' : 'Open'}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Detailed Alert Investigation & Safe Response Panel */}
        {selectedAlert && (
          <aside className="xl:col-span-5 bg-[#111927] border border-slate-800 rounded-lg p-5 space-y-5">
            <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs font-mono text-slate-400">
                  <span className="text-slate-200">{selectedAlert.alertId}</span>
                  <span aria-hidden="true">·</span>
                  <span className={`font-semibold ${SEVERITY_TEXT_CLASS[selectedAlert.severity]}`}>
                    {selectedAlert.severity} Severity
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>SID {selectedAlert.signatureId ?? 'N/A'}</span>
                  <span aria-hidden="true">·</span>
                  <span className={selectedAlert.dataSource === 'TEST_DATA' ? 'text-amber-400' : 'text-emerald-400'}>
                    {selectedAlert.dataSource}
                  </span>
                </div>
                <h2 className="mt-1.5 text-base font-semibold text-slate-100 leading-snug">
                  {selectedAlert.message}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => onSelectAlert(null)}
                aria-label="Close alert detail"
                className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Structured Metadata Grid */}
            <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs border-b border-slate-800 pb-4">
              <div>
                <dt className="text-slate-400">Timestamp (UTC)</dt>
                <dd className="mt-0.5 font-mono text-slate-200 tabular-nums">
                  {formatTime(selectedAlert.timestamp)}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Category</dt>
                <dd className="mt-0.5 text-slate-200">{selectedAlert.category}</dd>
              </div>
              <div>
                <dt className="text-slate-400">Source Endpoint</dt>
                <dd className="mt-0.5 font-mono text-slate-200 tabular-nums">
                  {selectedAlert.srcIp}
                  {selectedAlert.srcPort ? `:${selectedAlert.srcPort}` : ''}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Destination Endpoint</dt>
                <dd className="mt-0.5 font-mono text-slate-200 tabular-nums">
                  {selectedAlert.destIp}
                  {selectedAlert.destPort ? `:${selectedAlert.destPort}` : ''}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Protocol / Interface</dt>
                <dd className="mt-0.5 font-mono text-slate-200">
                  {selectedAlert.protocol} · {selectedAlert.interfaceName}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Suricata Action</dt>
                <dd className="mt-0.5 font-mono text-slate-200">
                  {selectedAlert.action} (Passive IDS)
                </dd>
              </div>
            </dl>

            {/* Safe Response Actions */}
            <div className="space-y-3 border-b border-slate-800 pb-4">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-slate-200">
                  Incident Triage &amp; Safe Notification
                </h3>
                <span className="text-xs text-slate-400">
                  {selectedAlert.adminNotified ? 'Admin notified' : 'No notification logged'}
                </span>
              </div>

              <label className="block text-xs text-slate-400">
                Analyst Investigation Note
                <textarea
                  rows={2}
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                  placeholder="Record verification results, host owner confirmation, or ticket reference..."
                  className="mt-1.5 w-full bg-[#0B111A] border border-slate-800 rounded-md p-2.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
                />
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => handleReviewSubmit(!selectedAlert.reviewed)}
                  className="px-3.5 py-2 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  {selectedAlert.reviewed ? 'Reopen Alert' : 'Mark as Reviewed'}
                </button>
                <button
                  type="button"
                  disabled={notifying}
                  onClick={handleNotify}
                  className="px-3.5 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 disabled:opacity-60 text-slate-100 border border-slate-700 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <Bell className="w-3.5 h-3.5" />
                  Notify Administrator
                </button>
                <button
                  type="button"
                  onClick={() => setShowRawJson((v) => !v)}
                  className="px-3 py-2 text-xs font-medium rounded-md text-slate-300 hover:text-white border border-slate-800 hover:border-slate-700 transition-colors whitespace-nowrap cursor-pointer"
                >
                  {showRawJson ? 'Hide Raw EVE' : 'Raw EVE JSON'}
                </button>
              </div>

              {feedback && (
                <p className="text-xs text-emerald-400 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  {feedback}
                </p>
              )}
            </div>

            {showRawJson && (
              <div className="bg-[#0B111A] border border-slate-800 rounded-md p-3 overflow-x-auto">
                <pre className="text-[11px] font-mono text-slate-300 leading-relaxed">
                  {JSON.stringify(selectedAlert.rawEvent, null, 2)}
                </pre>
              </div>
            )}

            {/* Safe Response Playbook */}
            <div className="space-y-3">
              <div>
                <h3 className="text-xs font-semibold text-slate-100">
                  Response Guidance · {selectedAlert.responseGuidance.classification}
                </h3>
                <p className="mt-1 text-xs text-slate-400 leading-relaxed">
                  {selectedAlert.responseGuidance.policyNotice}
                </p>
              </div>

              <div>
                <h4 className="text-xs font-medium text-slate-300 mb-1.5">
                  Investigation Checklist
                </h4>
                <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-300 leading-relaxed">
                  {selectedAlert.responseGuidance.investigationSteps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              <div>
                <h4 className="text-xs font-medium text-slate-300 mb-1.5 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-slate-400" />
                  Manual Containment &amp; Verification Commands (Read-Only Reference)
                </h4>
                <div className="space-y-2">
                  {selectedAlert.responseGuidance.manualContainmentCommands.map((cmd, idx) => (
                    <div
                      key={idx}
                      className="bg-[#0B111A] border border-slate-800 rounded-md p-2.5 flex items-start justify-between gap-2"
                    >
                      <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all leading-relaxed">
                        {cmd}
                      </pre>
                      <button
                        type="button"
                        onClick={() => handleCopyCommand(cmd, idx)}
                        aria-label="Copy command"
                        className="p-1.5 rounded text-slate-400 hover:text-slate-100 hover:bg-slate-800 shrink-0 cursor-pointer"
                      >
                        {copiedIdx === idx ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </aside>
        )}
      </div>

      {/* Administrator Notification Audit Log */}
      {notifications.length > 0 && (
        <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between text-xs">
            <h3 className="font-semibold text-slate-100">Administrator Notification Log</h3>
            <span className="font-mono text-slate-400 tabular-nums">
              {notifications.length} recorded
            </span>
          </div>
          <div className="divide-y divide-slate-800/70">
            {notifications.slice(0, 8).map((n) => (
              <div
                key={n.id}
                className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <span className="font-mono text-slate-400">{n.id}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="font-mono text-slate-200">{n.alertId}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className={SEVERITY_TEXT_CLASS[n.severity]}>{n.severity}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="text-slate-300">{n.summary}</span>
                </div>
                <span className="font-mono text-slate-400 tabular-nums">
                  {formatTime(n.notifiedAt)}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};
