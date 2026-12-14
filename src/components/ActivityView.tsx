import React, { useRef, useState } from 'react';
import { RefreshCw, Search, Upload } from 'lucide-react';
import type { NetworkEvent, SuricataStatus } from '../types/nids';

interface ActivityViewProps {
  events: NetworkEvent[];
  status: SuricataStatus | null;
  autoRefresh: boolean;
  onToggleAutoRefresh: () => void;
  onManualRefresh: () => void;
  onUploadEve: (content: string, filename: string) => Promise<{
    parsedAlerts: number;
    parsedEvents: number;
    skippedLines: number;
  }>;
}

function formatTime(iso: string): string {
  if (!iso || iso.length < 19) return iso || '—';
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;
}

const EVENT_TYPE_COLORS: Record<string, string> = {
  alert: 'text-red-400 font-medium',
  dns: 'text-sky-400',
  http: 'text-emerald-400',
  tls: 'text-indigo-400',
  flow: 'text-slate-300',
};

export const ActivityView: React.FC<ActivityViewProps> = ({
  events,
  status,
  autoRefresh,
  onToggleAutoRefresh,
  onManualRefresh,
  onUploadEve,
}) => {
  const [typeFilter, setTypeFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [pasteMode, setPasteMode] = useState(false);
  const [pasteContent, setPasteContent] = useState('');
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const filteredEvents = events.filter((e) => {
    if (typeFilter !== 'all' && e.eventType !== typeFilter) return false;
    if (query.trim()) {
      const q = query.trim().toLowerCase();
      const hay = `${e.srcIp} ${e.destIp} ${e.protocol} ${e.summary} ${e.eventType}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadError(null);
    setUploadStatus(null);
    setUploading(true);
    try {
      const text = await file.text();
      const result = await onUploadEve(text, file.name);
      setUploadStatus(
        `Ingested ${result.parsedEvents} events (${result.parsedAlerts} alerts, ${result.skippedLines} skipped lines) from ${file.name}.`
      );
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Failed to parse EVE JSON file.');
    } finally {
      setUploading(false);
      e.target.value = '';
    }
  };

  const handlePasteIngest = async () => {
    if (!pasteContent.trim()) return;
    setUploadError(null);
    setUploadStatus(null);
    setUploading(true);
    try {
      const result = await onUploadEve(pasteContent, 'pasted_eve.json');
      setUploadStatus(
        `Ingested ${result.parsedEvents} events (${result.parsedAlerts} alerts, ${result.skippedLines} skipped lines) from pasted EVE JSON.`
      );
      setPasteMode(false);
      setPasteContent('');
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Invalid EVE JSON lines.');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Real Suricata EVE JSON Upload & Paste Ingestor */}
      <section className="bg-[#111927] border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Suricata EVE JSON Ingestion
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Upload a real <span className="font-mono text-slate-300">eve.json</span> capture from your Suricata sensor
              (newline-delimited JSON) to analyze real detections and network telemetry.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.ndjson,.log,.txt"
              onChange={handleFileChange}
              className="hidden"
            />
            <button
              type="button"
              disabled={uploading}
              onClick={() => fileInputRef.current?.click()}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              {uploading ? 'Parsing...' : 'Upload eve.json'}
            </button>
            <button
              type="button"
              onClick={() => setPasteMode((v) => !v)}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap cursor-pointer"
            >
              {pasteMode ? 'Close Paste Box' : 'Paste NDJSON Lines'}
            </button>
          </div>
        </div>

        {pasteMode && (
          <div className="space-y-2.5 pt-2 border-t border-slate-800">
            <textarea
              rows={5}
              value={pasteContent}
              onChange={(e) => setPasteContent(e.target.value)}
              placeholder='{"timestamp":"2026-12-14T09:00:00.000000+0000","event_type":"alert","src_ip":"10.10.0.50","dest_ip":"10.10.0.10","proto":"TCP","alert":{"signature_id":9000001,"signature":"NETSHIELD Port Scan Indicator","category":"Attempted Information Leak","severity":2}}'
              className="w-full bg-[#0B111A] border border-slate-800 rounded-md p-3 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
            />
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={handlePasteIngest}
                disabled={uploading || !pasteContent.trim()}
                className="px-4 py-2 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white cursor-pointer"
              >
                Parse &amp; Load Events
              </button>
            </div>
          </div>
        )}

        {uploadStatus && <p className="text-xs text-emerald-400">{uploadStatus}</p>}
        {uploadError && <p className="text-xs text-red-400">{uploadError}</p>}
      </section>

      {/* Network Activity Table Controls */}
      <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center gap-3">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter network activity by IP, protocol, domain, or summary..."
              className="w-full bg-[#0B111A] border border-slate-800 rounded-md pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center p-1 bg-[#0B111A] border border-slate-800 rounded-md">
              {['all', 'alert', 'flow', 'http', 'dns', 'tls'].map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setTypeFilter(t)}
                  className={`px-2.5 py-1 text-xs font-medium rounded uppercase transition-colors whitespace-nowrap cursor-pointer ${
                    typeFilter === t
                      ? 'bg-slate-800 text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={onToggleAutoRefresh}
              className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                autoRefresh
                  ? 'bg-emerald-950/50 border-emerald-800 text-emerald-300'
                  : 'bg-[#0B111A] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Auto-Poll (5s): {autoRefresh ? 'On' : 'Off'}
            </button>

            <button
              type="button"
              onClick={onManualRefresh}
              aria-label="Refresh EVE events"
              className="p-2 rounded-md bg-[#0B111A] border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="px-4 py-2.5 border-b border-slate-800/80 text-xs text-slate-400 flex flex-wrap items-center justify-between gap-2">
          <span>
            Showing <span className="font-mono text-slate-200 tabular-nums">{filteredEvents.length}</span> of{' '}
            <span className="font-mono text-slate-200 tabular-nums">{events.length}</span> monitored EVE events
          </span>
          <span className="font-mono">
            Mode: {status?.activeMode?.toUpperCase() ?? 'REAL'} · Interface: {status?.interfaceName ?? 'eth0'}
          </span>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            No network telemetry events available in this view.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-medium">
                  <th className="py-3 px-4 whitespace-nowrap">Timestamp (UTC)</th>
                  <th className="py-3 px-4 whitespace-nowrap">Event Type</th>
                  <th className="py-3 px-4 whitespace-nowrap">Source</th>
                  <th className="py-3 px-4 whitespace-nowrap">Destination</th>
                  <th className="py-3 px-4 whitespace-nowrap">Protocol</th>
                  <th className="py-3 px-4">Telemetry Summary</th>
                  <th className="py-3 px-4 whitespace-nowrap text-right">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredEvents.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/35 transition-colors">
                    <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                      {formatTime(ev.timestamp)}
                    </td>
                    <td
                      className={`py-2.5 px-4 font-mono uppercase whitespace-nowrap ${
                        EVENT_TYPE_COLORS[ev.eventType] ?? 'text-slate-300'
                      }`}
                    >
                      {ev.eventType}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-200 whitespace-nowrap tabular-nums">
                      {ev.srcIp}
                      {ev.srcPort ? `:${ev.srcPort}` : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-200 whitespace-nowrap tabular-nums">
                      {ev.destIp}
                      {ev.destPort ? `:${ev.destPort}` : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                      {ev.protocol}
                    </td>
                    <td className="py-2.5 px-4 text-slate-300 max-w-md truncate" title={ev.summary}>
                      {ev.summary}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap text-right">
                      {ev.dataSource}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
