import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookOpen,
  Download,
  FolderCode,
  LayoutDashboard,
  Menu,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { ActivityView } from './components/ActivityView';
import { AlertsView } from './components/AlertsView';
import { DeliverablesView } from './components/DeliverablesView';
import { DocumentationView } from './components/DocumentationView';
import { OverviewView } from './components/OverviewView';
import { RulesView } from './components/RulesView';
import type {
  ActiveMode,
  AdminNotification,
  DashboardAnalytics,
  DeliverableFile,
  NetworkEvent,
  SecurityAlert,
  SuricataRule,
  SuricataStatus,
} from './types/nids';

type NavTab = 'overview' | 'alerts' | 'activity' | 'rules' | 'docs' | 'deliverables';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Security Overview', icon: LayoutDashboard },
  { id: 'alerts', label: 'Alerts & Triage', icon: ShieldAlert },
  { id: 'activity', label: 'Network Activity', icon: Activity },
  { id: 'rules', label: 'Detection Rules', icon: SlidersHorizontal },
  { id: 'docs', label: 'NIDS Documentation', icon: BookOpen },
  { id: 'deliverables', label: 'Python & Suricata Kit', icon: FolderCode },
];

const VIEW_BREADCRUMBS: Record<NavTab, string> = {
  overview: 'SOC Workspace / Security Overview',
  alerts: 'SOC Workspace / Alerts & Triage',
  activity: 'SOC Workspace / Network Activity & EVE Ingestion',
  rules: 'SOC Workspace / Suricata Rules & Config',
  docs: 'SOC Workspace / Documentation & Project Report',
  deliverables: 'SOC Workspace / Python & Flask Deliverables',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [status, setStatus] = useState<SuricataStatus | null>(null);
  const [analytics, setAnalytics] = useState<DashboardAnalytics | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [notifications, setNotifications] = useState<AdminNotification[]>([]);
  const [events, setEvents] = useState<NetworkEvent[]>([]);
  const [rules, setRules] = useState<SuricataRule[]>([]);
  const [suricataYaml, setSuricataYaml] = useState('');
  const [deliverables, setDeliverables] = useState<DeliverableFile[]>([]);

  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [severityFilter, setSeverityFilter] = useState('all');
  const [reviewedFilter, setReviewedFilter] = useState('all');
  const [ipSearch, setIpSearch] = useState('');
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);

  const selectedAlert = alerts.find((a) => a.alertId === selectedAlertId) ?? null;

  const fetchTelemetry = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (severityFilter !== 'all') params.set('severity', severityFilter);
      if (reviewedFilter !== 'all') params.set('reviewed', reviewedFilter);
      if (ipSearch.trim()) params.set('ip', ipSearch.trim());

      const [statusRes, statsRes, alertsRes, eventsRes] = await Promise.all([
        fetch('/api/status'),
        fetch('/api/stats'),
        fetch(`/api/alerts?${params.toString()}`),
        fetch('/api/events'),
      ]);

      if (statusRes.ok) setStatus(await statusRes.json());
      if (statsRes.ok) setAnalytics(await statsRes.json());
      if (alertsRes.ok) {
        const data = await alertsRes.json();
        setAlerts(data.alerts ?? []);
        setNotifications(data.notifications ?? []);
      }
      if (eventsRes.ok) {
        const data = await eventsRes.json();
        setEvents(data.events ?? []);
      }
    } finally {
      setLoading(false);
    }
  }, [severityFilter, reviewedFilter, ipSearch]);

  const fetchStaticArtifacts = useCallback(async () => {
    const [rulesRes, delivRes] = await Promise.all([
      fetch('/api/rules'),
      fetch('/api/deliverables'),
    ]);
    if (rulesRes.ok) {
      const data = await rulesRes.json();
      setRules(data.rules ?? []);
      setSuricataYaml(data.suricataYaml ?? '');
    }
    if (delivRes.ok) {
      const data = await delivRes.json();
      setDeliverables(data.files ?? []);
    }
  }, []);

  useEffect(() => {
    fetchStaticArtifacts();
  }, [fetchStaticArtifacts]);

  useEffect(() => {
    fetchTelemetry();
  }, [fetchTelemetry]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      fetchTelemetry();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, fetchTelemetry]);

  const handleSwitchMode = async (mode: ActiveMode) => {
    const res = await fetch('/api/mode', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode }),
    });
    if (res.ok) {
      setSelectedAlertId(null);
      await fetchTelemetry();
    }
  };

  const handleSaveReview = async (alertId: string, reviewed: boolean, analystNote: string) => {
    const res = await fetch(`/api/alerts/${encodeURIComponent(alertId)}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reviewed, analystNote }),
    });
    if (res.ok) {
      await fetchTelemetry();
    }
  };

  const handleNotifyAdmin = async (alertId: string) => {
    const res = await fetch(`/api/alerts/${encodeURIComponent(alertId)}/notify`, {
      method: 'POST',
    });
    if (res.ok) {
      await fetchTelemetry();
    }
  };

  const handleUploadEve = async (content: string, filename: string) => {
    const res = await fetch('/api/eve/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content, filename }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Failed to parse EVE JSON.');
    }
    await fetchTelemetry();
    return data;
  };

  const handleExportCsv = () => {
    const params = new URLSearchParams();
    if (severityFilter !== 'all') params.set('severity', severityFilter);
    if (ipSearch.trim()) params.set('ip', ipSearch.trim());
    window.location.href = `/api/alerts/export.csv?${params.toString()}`;
  };

  const openAlertDetail = (alert: SecurityAlert) => {
    setSelectedAlertId(alert.alertId);
    setActiveTab('alerts');
  };

  const filterByIp = (ip: string) => {
    setIpSearch(ip);
    setActiveTab('alerts');
  };

  return (
    <div className="min-h-screen bg-[#0B111A] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col w-64 shrink-0 bg-[#0F1724] border-r border-slate-800/90 sticky top-0 h-screen">
        <div className="h-16 px-5 border-b border-slate-800/90 flex items-center gap-2.5">
          <Shield className="w-5 h-5 text-sky-400 shrink-0" />
          <span className="font-display font-bold text-base tracking-tight text-slate-100 whitespace-nowrap">
            NetShield NIDS
          </span>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  isActive
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.id === 'alerts' && (analytics?.summary.unreviewedCount ?? 0) > 0 && (
                  <span className="font-mono text-[11px] text-amber-400 tabular-nums">
                    {analytics?.summary.unreviewedCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Real Monitoring Status Summary */}
        <div className="p-4 border-t border-slate-800/90 space-y-1.5 text-xs">
          <div className="text-slate-200 font-medium">Monitoring Status</div>
          <div
            className={`font-mono text-[11px] ${
              status?.engineState === 'monitoring_ready' ? 'text-emerald-400' : 'text-amber-400'
            }`}
          >
            {status?.engineState === 'monitoring_ready'
              ? 'Suricata Connected'
              : 'Suricata Not Installed'}
          </div>
          <div className="font-mono text-[11px] text-slate-400 truncate">
            Source: {status?.activeMode === 'test' ? 'TEST_DATA' : status?.activeMode === 'uploaded' ? 'UPLOADED_EVE' : 'LIVE_EVE'}
          </div>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 max-w-[80vw] bg-[#0F1724] border-r border-slate-800 flex flex-col h-full">
            <div className="h-14 px-4 border-b border-slate-800 flex items-center justify-between">
              <span className="font-display font-bold text-base text-slate-100">NetShield NIDS</span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation"
                className="p-1.5 text-slate-400 hover:text-slate-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-md text-xs font-medium cursor-pointer ${
                      activeTab === item.id
                        ? 'bg-slate-800 text-slate-100'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Contextual Top Bar */}
        <header className="h-16 px-4 sm:px-6 lg:px-8 border-b border-slate-800/90 bg-[#0B111A] sticky top-0 z-30 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 rounded-md border border-slate-800 text-slate-300 hover:text-white cursor-pointer"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="text-xs font-medium text-slate-300 truncate">
              {VIEW_BREADCRUMBS[activeTab]}
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleExportCsv}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export CSV
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('deliverables')}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Python Kit
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {activeTab === 'overview' && (
            <OverviewView
              status={status}
              analytics={analytics}
              recentAlerts={alerts}
              loading={loading}
              onSwitchMode={handleSwitchMode}
              onSelectAlert={openAlertDetail}
              onFilterByIp={filterByIp}
              onOpenUpload={() => setActiveTab('activity')}
              onOpenDocs={() => setActiveTab('docs')}
            />
          )}

          {activeTab === 'alerts' && (
            <AlertsView
              alerts={alerts}
              notifications={notifications}
              selectedAlert={selectedAlert}
              severityFilter={severityFilter}
              reviewedFilter={reviewedFilter}
              ipSearch={ipSearch}
              onSeverityChange={setSeverityFilter}
              onReviewedChange={setReviewedFilter}
              onIpSearchChange={setIpSearch}
              onSelectAlert={(a) => setSelectedAlertId(a ? a.alertId : null)}
              onSaveReview={handleSaveReview}
              onNotifyAdmin={handleNotifyAdmin}
              onExportCsv={handleExportCsv}
            />
          )}

          {activeTab === 'activity' && (
            <ActivityView
              events={events}
              status={status}
              autoRefresh={autoRefresh}
              onToggleAutoRefresh={() => setAutoRefresh((v) => !v)}
              onManualRefresh={fetchTelemetry}
              onUploadEve={handleUploadEve}
            />
          )}

          {activeTab === 'rules' && (
            <RulesView rules={rules} suricataYaml={suricataYaml} />
          )}

          {activeTab === 'docs' && <DocumentationView deliverables={deliverables} />}

          {activeTab === 'deliverables' && <DeliverablesView files={deliverables} />}
        </main>
      </div>
    </div>
  );
}
