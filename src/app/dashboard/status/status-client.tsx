"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Activity, Database, Server, Brain, RefreshCw, Clock, Zap, Radio } from "lucide-react";
import type { ComponentHealth, ComponentStatus } from "@/lib/health-check";

interface StatusClientProps {
  status: ComponentStatus;
  timestamp: string;
  uptime: number;
  components: ComponentHealth[];
}

const STATUS_STYLES: Record<ComponentStatus, { badge: string; dot: string }> = {
  healthy: { badge: "bg-green-500/10 border-green-500/30 text-green-400", dot: "bg-green-400" },
  degraded: {
    badge: "bg-yellow-500/10 border-yellow-500/30 text-yellow-400",
    dot: "bg-yellow-400",
  },
  down: { badge: "bg-red-500/10 border-red-500/30 text-red-400", dot: "bg-red-400" },
};

const COMPONENT_ICONS: Record<string, React.ReactNode> = {
  PostgreSQL: <Database className="w-4 h-4" />,
  Redis: <Server className="w-4 h-4" />,
  "Groq LLM": <Brain className="w-4 h-4" />,
};

function formatUptime(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function ComponentRow({ component }: { component: ComponentHealth }) {
  const style = STATUS_STYLES[component.status];
  return (
    <div className="flex items-center justify-between rounded-xl border border-foreground/10 bg-foreground/[0.03] p-5 transition-all duration-300 hover:border-primary/30">
      <div className="flex items-center gap-4">
        <div className="rounded-xl bg-primary/10 p-3">
          {COMPONENT_ICONS[component.name] ?? <Activity className="w-4 h-4" />}
        </div>
        <div>
          <p className="text-sm font-bold">{component.name}</p>
          {component.message && (
            <p className="text-[11px] text-muted-foreground mt-0.5">{component.message}</p>
          )}
        </div>
      </div>
      <div className="flex items-center gap-4">
        <span className="text-xs font-mono text-muted-foreground">{component.latencyMs}ms</span>
        <Badge className={`${style.badge} text-xs`}>{component.status}</Badge>
        <span className={`w-2.5 h-2.5 rounded-full ${style.dot}`} />
      </div>
    </div>
  );
}

export default function StatusClient({ status, timestamp, uptime, components }: StatusClientProps) {
  const [data, setData] = useState({ status, timestamp, uptime, components });
  const [refreshing, setRefreshing] = useState(false);
  const [isLive, setIsLive] = useState(false);
  const eventSourceRef = useRef<EventSource | null>(null);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try {
      const res = await fetch("/api/status", { cache: "no-store" });
      const report = await res.json();
      setData(report);
    } catch {
      // Leave existing data on failure
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (typeof EventSource === "undefined") {
      return;
    }

    const connect = () => {
      if (eventSourceRef.current || (typeof document !== "undefined" && document.hidden)) {
        return;
      }

      const es = new EventSource("/api/status?stream=true");
      eventSourceRef.current = es;

      es.onopen = () => {
        setIsLive(true);
      };

      es.onmessage = (event) => {
        try {
          const report = JSON.parse(event.data);
          if (report && report.status) {
            setData(report);
          }
        } catch {
          // Ignore unparseable frames
        }
      };

      es.onerror = () => {
        setIsLive(false);
        es.close();
        eventSourceRef.current = null;
      };
    };

    const disconnect = () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      setIsLive(false);
    };

    const handleVisibilityChange = () => {
      if (document.hidden) {
        disconnect();
      } else {
        connect();
      }
    };

    connect();
    document.addEventListener("visibilitychange", handleVisibilityChange);

    return () => {
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      disconnect();
    };
  }, []);

  const style = STATUS_STYLES[data.status];

  return (
    <div className="space-y-10 animate-in fade-in slide-in-from-bottom-2 duration-500">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-medium uppercase tracking-widest text-primary">
              System
            </span>
            {isLive ? (
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-green-500/10 text-green-400 border border-green-500/20">
                <Radio className="w-3 h-3 animate-pulse" /> LIVE SSE
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-mono text-muted-foreground bg-foreground/5 border border-foreground/10">
                POLLING
              </span>
            )}
          </div>
          <h1 className="mt-1 font-headline text-4xl font-extrabold tracking-tight">
            Health Status
          </h1>
          <p className="mt-2 max-w-xl text-muted-foreground">
            Real-time infrastructure health and status indicators via Server-Sent Events.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link href="/setup">
            <Button
              variant="outline"
              size="sm"
              className="border-white/10 hover:border-primary/40 bg-white/5 cursor-pointer font-mono text-xs"
            >
              Setup Check
            </Button>
          </Link>
          <Button
            variant="outline"
            size="sm"
            onClick={refresh}
            disabled={refreshing}
            className="border-white/10 hover:border-primary/40 bg-white/5 cursor-pointer font-mono text-xs"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 mr-2 ${refreshing ? "animate-spin text-primary" : ""}`}
            />
            {refreshing ? "Checking..." : "Refresh"}
          </Button>
        </div>
      </div>

      {/* Overall Status Banner */}
      <Card
        className={`glass-card overflow-hidden border ${style.dot.replace("bg-", "border-").replace("-400", "-500/30")}`}
      >
        <CardContent className="p-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <span className={`w-4 h-4 rounded-full ${style.dot} animate-pulse`} />
            <div>
              <p className="text-xl font-headline font-extrabold uppercase">{data.status}</p>
              <p className="text-xs text-muted-foreground mt-0.5">
                All systems{" "}
                {data.status === "healthy"
                  ? "operational"
                  : data.status === "degraded"
                    ? "partially operational"
                    : "experiencing issues"}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Clock className="w-3.5 h-3.5" />
              <span>
                Uptime: <span className="text-white font-bold">{formatUptime(data.uptime)}</span>
              </span>
            </div>
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Zap className="w-3.5 h-3.5" />
              <span>
                Checked:{" "}
                <span className="text-white font-bold">
                  {new Date(data.timestamp).toLocaleTimeString()}
                </span>
              </span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Components */}
      <Card className="glass-card">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg font-bold">
            <Activity className="w-5 h-5 text-primary" /> Components
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-3">
            {data.components.map((c) => (
              <ComponentRow key={c.name} component={c} />
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
