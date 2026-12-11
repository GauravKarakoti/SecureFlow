import React from "react";
import { Badge } from "@/components/ui/badge";
import { ExternalLink } from "lucide-react";
import { getOwaspDefinition } from "@/lib/owasp";

interface OwaspBadgeProps {
  owasp?: string | null;
  className?: string;
  showLink?: boolean;
}

/**
 * Renders a standardized OWASP Top 10 (2021) category badge with a link to the official OWASP page.
 * Returns null cleanly when owasp is absent, "none", or invalid (#2655).
 */
export function OwaspBadge({ owasp, className = "", showLink = true }: OwaspBadgeProps) {
  const def = getOwaspDefinition(owasp);
  if (!def) {
    return null;
  }

  const badgeContent = (
    <Badge
      variant="outline"
      className={`border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300 font-mono text-[10px] shrink-0 inline-flex items-center gap-1 hover:bg-indigo-500/20 transition-colors ${className}`}
      title={`OWASP Top 10: ${def.label}`}
      data-testid="owasp-badge"
    >
      <span>{def.id}</span>
      {showLink && def.url && (
        <ExternalLink className="w-2.5 h-2.5 opacity-70" aria-hidden="true" />
      )}
    </Badge>
  );

  if (showLink && def.url) {
    return (
      <a
        href={def.url}
        target="_blank"
        rel="noopener noreferrer"
        onClick={(e) => e.stopPropagation()}
        className="inline-flex items-center"
        aria-label={`View OWASP category ${def.id} (${def.name})`}
      >
        {badgeContent}
      </a>
    );
  }

  return badgeContent;
}
