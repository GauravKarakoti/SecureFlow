import type { ChatProvider } from "@/lib/integrations/chat-webhook";
import type { EffectiveResolvedSettings } from "@/lib/scanner/installation-settings";
import type { PrCommentFormat } from "@/lib/github/scan-report";

export type { PrCommentFormat };

export interface ChatWebhookStatus {
  isConfigured: boolean;
  provider?: ChatProvider | null;
  maskedUrl?: string | null;
}

export interface RepoBadgeSetting {
  id: string;
  fullName: string;
  owner: string;
  publicBadgeEnabled: boolean;
  codeScanningEnabled: boolean;
  codeScanningWarning?: string | null;
  latestStatus?: string | null;
  baselineScanEnabled?: boolean;
  baselineFrequency?: string;
  baselineFileLimit?: number;
  lastBaselineScanAt?: Date | null;
  lastBaselineScanStatus?: string | null;
  enabledPresets?: string[];
  skipDrafts?: boolean | null;
  skipLabelEnabled?: boolean;
  skipLabel?: string;
  commentOnClean?: boolean | null;
  statusLabelsEnabled?: boolean;
  requestChangesOnCritical?: boolean;
  commitEmailCheckEnabled?: boolean;
  commitEmailAllowedDomains?: string[];
  effectiveSettings?: EffectiveResolvedSettings;
}

export interface ApiTokenItem {
  id: string;
  name: string;
  tokenPrefix: string;
  scopes: string[];
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  createdAt: string;
}

export interface OutboundWebhookView {
  id: string;
  url: string;
  events: string[];
  description?: string | null;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
  latestDelivery?: {
    id: string;
    event: string;
    statusCode?: number | null;
    error?: string | null;
    attempts: number;
    deliveredAt?: Date | null;
    createdAt: Date;
  } | null;
}

export interface OutboundWebhookDeliveryView {
  id: string;
  webhookId: string;
  eventId: string;
  event: string;
  statusCode?: number | null;
  error?: string | null;
  attempts: number;
  deliveredAt?: Date | null;
  createdAt: Date;
}
