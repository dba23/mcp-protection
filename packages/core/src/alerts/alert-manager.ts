import { createHash, randomUUID } from "crypto";
import type { Alert, Policy, ThreatLevel, ThreatResult } from "../types.js";
import { dispatchWebhook } from "./webhook.js";

const LEVEL_ORDER: Record<ThreatLevel, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

// Dedup window: suppress identical alerts within this interval
const DEDUP_WINDOW_MS = 60_000;

export class AlertManager {
  private readonly policy: Policy;
  private readonly recentFingerprints: Map<string, number> = new Map();
  private purgeTimer: ReturnType<typeof setInterval> | null = null;

  constructor(policy: Policy) {
    this.policy = policy;
    // Periodically clear old fingerprints
    this.purgeTimer = setInterval(() => this.purgeStale(), DEDUP_WINDOW_MS);
    // Don't prevent process exit
    this.purgeTimer.unref?.();
  }

  async raise(
    threats: ThreatResult[],
    context: Record<string, unknown>
  ): Promise<Alert | null> {
    if (threats.length === 0) return null;

    const severity = threats.reduce<ThreatLevel>(
      (acc, t) =>
        LEVEL_ORDER[t.level] > LEVEL_ORDER[acc] ? t.level : acc,
      "none"
    );

    if (severity === "none") return null;

    const type = threats[0].type;
    const fingerprint = this.fingerprint(severity, type, context);

    // Dedup check
    const lastSeen = this.recentFingerprints.get(fingerprint);
    if (lastSeen && Date.now() - lastSeen < DEDUP_WINDOW_MS) {
      return null; // suppressed duplicate
    }
    this.recentFingerprints.set(fingerprint, Date.now());

    const alert: Alert = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      severity,
      type,
      context: {
        ...context,
        threats: threats.map((t) => ({
          level: t.level,
          type: t.type,
          description: t.description,
          ...(t.match ? { match: t.match } : {}),
        })),
      },
    };

    // Log to stderr for visibility
    console.error(
      `[mcp-shield] ALERT [${severity.toUpperCase()}] ${type} — ${threats[0].description}`
    );

    // Dispatch webhook if configured
    if (this.policy.alertWebhook) {
      // Fire and forget; dispatchWebhook handles its own error logging
      void dispatchWebhook(
        this.policy.alertWebhook,
        alert,
        this.policy.webhookSecret
      );
    }

    return alert;
  }

  private fingerprint(
    severity: ThreatLevel,
    type: string,
    context: Record<string, unknown>
  ): string {
    const key = JSON.stringify({ severity, type, tool: context["tool"] ?? "" });
    return createHash("sha256").update(key).digest("hex");
  }

  private purgeStale(): void {
    const cutoff = Date.now() - DEDUP_WINDOW_MS;
    for (const [fp, ts] of this.recentFingerprints) {
      if (ts < cutoff) this.recentFingerprints.delete(fp);
    }
  }

  dispose(): void {
    if (this.purgeTimer) {
      clearInterval(this.purgeTimer);
      this.purgeTimer = null;
    }
  }
}
