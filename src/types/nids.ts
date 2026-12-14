export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';
export type DataSourceTag = 'REAL_SURICATA' | 'TEST_DATA' | 'UPLOADED_EVE';
export type ActiveMode = 'real' | 'test' | 'uploaded';

export interface SuricataStatus {
  suricataInstalled: boolean;
  suricataVersion: string | null;
  interfaceName: string;
  eveLogPath: string;
  eveLogExists: boolean;
  eveLogSizeBytes: number;
  eveLogLastModified: string | null;
  engineState: 'monitoring_ready' | 'installed_awaiting_log' | 'suricata_not_installed';
  statusMessage: string;
  passiveIdsOnly: boolean;
  activeMode: ActiveMode;
  uploadedFilename: string | null;
  checkedAt: string;
}

export interface ResponseGuidance {
  classification: string;
  policyNotice: string;
  recommendedActions: string[];
  investigationSteps: string[];
  manualContainmentCommands: string[];
}

export interface SecurityAlert {
  alertId: string;
  timestamp: string;
  srcIp: string;
  srcPort: number | null;
  destIp: string;
  destPort: number | null;
  protocol: string;
  category: string;
  severity: SeverityLevel;
  suricataSeverity: number | null;
  signatureId: number | null;
  message: string;
  action: string;
  interfaceName: string;
  dataSource: DataSourceTag;
  reviewed: boolean;
  analystNote: string;
  reviewedAt: string | null;
  adminNotified: boolean;
  rawEvent: Record<string, unknown>;
  responseGuidance: ResponseGuidance;
}

export interface NetworkEvent {
  id: string;
  timestamp: string;
  eventType: string;
  srcIp: string;
  srcPort: number | null;
  destIp: string;
  destPort: number | null;
  protocol: string;
  interfaceName: string;
  dataSource: DataSourceTag;
  summary: string;
}

export interface AdminNotification {
  id: string;
  alertId: string;
  severity: SeverityLevel;
  srcIp: string;
  destIp: string;
  summary: string;
  notifiedAt: string;
}

export interface DashboardAnalytics {
  summary: {
    totalAlerts: number;
    criticalAlerts: number;
    highAlerts: number;
    mediumAlerts: number;
    lowAlerts: number;
    totalMonitoredEvents: number;
    reviewedCount: number;
    unreviewedCount: number;
  };
  alertsOverTime: Array<{
    time: string;
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
  severityDistribution: Array<{
    name: SeverityLevel;
    count: number;
  }>;
  protocolDistribution: Array<{
    protocol: string;
    count: number;
  }>;
  topSourceIps: Array<{
    ip: string;
    count: number;
  }>;
  topDestinationIps: Array<{
    ip: string;
    count: number;
  }>;
  activeMode: ActiveMode;
  skippedLines: number;
}

export interface SuricataRule {
  sid: string;
  action: string;
  protocol: string;
  source: string;
  destination: string;
  message: string;
  classtype: string;
  priority: string;
  categoryGroup: string;
  safeTestCommand: string;
  raw: string;
}

export interface DeliverableFile {
  path: string;
  name: string;
  category: 'Python Backend' | 'Suricata Config & Rules' | 'Flask Frontend' | 'Test Data' | 'Documentation';
  language: string;
  sizeBytes: number;
  content: string;
}
