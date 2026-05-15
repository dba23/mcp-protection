export type ThreatLevel = "none" | "low" | "medium" | "high" | "critical";

export interface ThreatResult {
  level: ThreatLevel;
  type: string;
  description: string;
  match?: string;
}

export interface ScanResult {
  threats: ThreatResult[];
  blocked: boolean;
}

export interface RateLimitConfig {
  requestsPerMinute: number;
}

export interface Policy {
  allowedServers?: string[];
  allowedTools?: string[];
  blockedPatterns?: string[];
  rateLimit?: RateLimitConfig;
  alertWebhook?: string;
  webhookSecret?: string;
  blockOnThreatLevel?: ThreatLevel;
  semanticClassification?: boolean;
}

export interface Alert {
  id: string;
  timestamp: string;
  severity: ThreatLevel;
  type: string;
  context: Record<string, unknown>;
}
