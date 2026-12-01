"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { AppShell } from "../../components/layout/AppShell";
import { fetchApi } from "../../lib/api";
import { formatLocalTime } from "../../lib/date";
import {
  PageHeader,
  ChartCard,
  GlassPanel,
  GlassCard,
  StatusBadge,
  SkeletonBlock,
  ErrorState,
} from "../../components/ui/DesignSystem";
import {
  ShieldAlert,
  Server,
  Cpu,
  Activity,
  AlertOctagon,
  Network,
  ArrowUpRight,
  RefreshCw,
  Sparkles,
  CheckCircle,
  ShieldCheck,
  Radar,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  BarChart,
  Bar,
  Cell,
} from "recharts";

export default function DashboardPage() {
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadStats = async () => {
    try {
      const data = await fetchApi("/dashboard/stats");
      setError(null);
      setStats(data);
    } catch (e: any) {
      console.error("Failed to load dashboard metrics", e);
      if (e?.status === 401) {
        return;
      }
      setError(e?.message || "Failed to load command centre telemetry.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadStats();
    const interval = setInterval(loadStats, 15000);
    return () => clearInterval(interval);
  }, []);

  const handleRefresh = () => {
    setRefreshing(true);
    loadStats();
  };

  const severityColors: Record<string, string> = {
    Critical: "#ef4444",
    High: "#f97316",
    Medium: "#f59e0b",
    Low: "#3b82f6",
    Informational: "#94a3b8",
  };

  const barData = stats
    ? Object.entries(stats.severity_distribution || {}).map(([sev, count]) => ({
        name: sev,
        count: Number(count || 0),
        color: severityColors[sev] || "#7dd3fc",
      }))
    : [];

  const trendData = stats?.event_trend_24h || [];
  const hasTrendData = trendData.some((p: any) => Number(p?.events || 0) > 0);
  const hasBarData = barData.some((b) => b.count > 0);

  const riskScore = stats?.fleet_average_risk_score ?? 0;
  const totalAssets = stats?.total_assets ?? 0;
  const onlineSensors = stats?.online_sensors ?? 0;
  const totalSensors = onlineSensors + (stats?.offline_sensors ?? 0);

  const postureTone =
    totalAssets === 0
      ? "slate"
      : riskScore >= 60
      ? "red"
      : riskScore >= 30
      ? "amber"
      : "emerald";
  const postureLabel =
    totalAssets === 0
      ? "Pending"
      : riskScore >= 60
      ? "Elevated"
      : riskScore >= 30
      ? "Moderate"
      : "Nominal";

  const recommendations: {
    title: string;
    detail: string;
    href: string;
    cta: string;
    tone: "ice" | "amber" | "red";
  }[] = [];

  if (totalAssets === 0 || onlineSensors === 0) {
    recommendations.push({
      title: "Enroll an Endpoint Sensor",
      detail:
        "No active sensors are currently reporting telemetry. Deploy the lightweight sensor to begin posture & event monitoring.",
      href: "/sensors",
      cta: "Open Sensors",
      tone: "ice",
    });
  }
  if ((stats?.critical_high_alerts ?? 0) > 0) {
    recommendations.push({
      title: `${stats.critical_high_alerts} Critical/High Alert(s) Require Triage`,
      detail:
        "Review correlated detections and escalate confirmed threats into incident response workflows.",
      href: "/detections",
      cta: "Review Detections",
      tone: "red",
    });
  }
  if ((stats?.open_incidents ?? 0) > 0) {
    recommendations.push({
      title: `${stats.open_incidents} Open Incident(s) Active`,
      detail:
        "Verify SHA-256 evidence integrity and manage approval-gated containment playbooks.",
      href: "/incidents",
      cta: "Investigate Incidents",
      tone: "amber",
    });
  }
  if (recommendations.length === 0) {
    recommendations.push({
      title: "Baseline Posture Nominal",
      detail:
        "Continue periodic vulnerability assessments and LAN discovery scans to maintain continuous visibility.",
      href: "/vulnerabilities",
      cta: "View Vulnerabilities",
      tone: "ice",
    });
  }

  return (
    <AppShell>
      <div className="space-y-6 max-w-[1600px] mx-auto">
        <PageHeader
          moduleCode="COMMAND"
          title="Security Operations Center Overview"
          subtitle="Live telemetry, endpoint sensor health, network visibility, and correlated threat detections"
          icon={<Radar className="w-5 h-5" />}
          actions={
            <>
              <button type="button" onClick={handleRefresh} className="soc-btn-secondary">
                <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin text-sky-300" : ""}`} />
                <span>Refresh Metrics</span>
              </button>
              <Link href="/network?action=scan" className="soc-btn-secondary">
                <span>Quick Scan</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </Link>
              <Link href="/simulation" className="soc-btn-primary">
                <span>Attack Simulation Lab</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </Link>
            </>
          }
        />

        {error && <ErrorState message={error} onRetry={handleRefresh} />}

        {(!error || stats) && (
          <>
            {/* Top Row: 4 Spacious Minimal Enterprise Glass KPI Cards */}
            {loading ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                {Array.from({ length: 4 }).map((_, i) => (
                  <SkeletonBlock key={i} className="h-36" />
                ))}
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                {/* 1. Fleet Posture & Risk */}
                <GlassCard className="p-5 flex flex-col justify-between">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                      Fleet Average Risk Score
                    </span>
                    <StatusBadge tone={postureTone}>{postureLabel}</StatusBadge>
                  </div>
                  <div className="mt-4 flex items-baseline justify-between gap-3">
                    <div className="text-3xl font-semibold tracking-tight text-slate-50">
                      {totalAssets > 0 ? `${riskScore}` : "0"}
                      <span className="text-sm font-normal text-slate-400"> / 100</span>
                    </div>
                    <div className="text-right text-[11px] text-slate-400">
                      <span className="text-red-300 font-semibold">
                        {stats?.high_risk_assets_count ?? 0}
                      </span>{" "}
                      high risk endpoints
                    </div>
                  </div>
                  <div className="mt-4 pt-3 border-t border-white/[0.07] flex items-center justify-between text-[11px] text-slate-400">
                    <span>
                      Genuine: <strong className="text-sky-300">{stats?.genuine_events_24h ?? 0}</strong>
                    </span>
                    <span>
                      Simulated: <strong className="text-amber-300">{stats?.simulated_events_24h ?? 0}</strong>
                    </span>
                  </div>
                </GlassCard>

                {/* 2. Registered Assets & Sensors */}
                <GlassCard className="p-5 flex flex-col justify-between">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                      Registered Assets
                    </span>
                    <div className="w-8 h-8 rounded-xl bg-sky-400/10 border border-sky-300/25 flex items-center justify-center text-sky-300">
                      <Server className="w-4 h-4" />
                    </div>
                  </div>
                  <div className="mt-4 flex items-baseline justify-between gap-3">
                    <Link href="/assets" className="text-3xl font-semibold tracking-tight text-slate-50 hover:text-sky-300 transition-colors">
                      {totalAssets}
                    </Link>
                    <Link href="/sensors" className="text-right text-[11px] text-slate-400 hover:text-slate-200">
                      <span className="block text-slate-400 uppercase tracking-wider text-[10px]">
                        Active Sensors
                      </span>
                      <span className="text-emerald-300 font-semibold text-sm">
                        {onlineSensors}
                      </span>{" "}
                      / {totalSensors}
                    </Link>
                  </div>
                  <div className="mt-4 pt-3 border-t border-white/[0.07] flex items-center justify-between text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <Cpu className="w-3.5 h-3.5 text-emerald-400" />
                      {stats?.offline_sensors ?? 0} offline or pending
                    </span>
                    <Link href="/sensors" className="text-sky-300 hover:underline">
                      Manage &rarr;
                    </Link>
                  </div>
                </GlassCard>

                {/* 3. Alerts & Open Incidents */}
                <GlassCard className="p-5 flex flex-col justify-between">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                      Open Incidents
                    </span>
                    <div className="w-8 h-8 rounded-xl bg-amber-400/10 border border-amber-400/25 flex items-center justify-center text-amber-300">
                      <AlertOctagon className="w-4 h-4" />
                    </div>
                  </div>
                  <div className="mt-4 flex items-baseline justify-between gap-3">
                    <Link href="/incidents" className="text-3xl font-semibold tracking-tight text-amber-300">
                      {stats?.open_incidents ?? 0}
                    </Link>
                    <Link href="/detections" className="text-right text-[11px] text-slate-400 hover:text-slate-200">
                      <span className="block text-slate-400 uppercase tracking-wider text-[10px]">
                        Critical / High Alerts
                      </span>
                      <span className="text-red-400 font-semibold text-sm">
                        {stats?.critical_high_alerts ?? 0}
                      </span>
                    </Link>
                  </div>
                  <div className="mt-4 pt-3 border-t border-white/[0.07] flex items-center justify-between text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
                      Under SOC investigation
                    </span>
                    <Link href="/incidents" className="text-sky-300 hover:underline">
                      Triage &rarr;
                    </Link>
                  </div>
                </GlassCard>

                {/* 4. Events (24h) & LAN Devices */}
                <GlassCard className="p-5 flex flex-col justify-between">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                      Events (24h)
                    </span>
                    <div className="w-8 h-8 rounded-xl bg-blue-400/10 border border-blue-400/25 flex items-center justify-center text-blue-300">
                      <Activity className="w-4 h-4" />
                    </div>
                  </div>
                  <div className="mt-4 flex items-baseline justify-between gap-3">
                    <Link href="/events" className="text-3xl font-semibold tracking-tight text-slate-50 hover:text-sky-300 transition-colors">
                      {stats?.total_events_24h ?? 0}
                    </Link>
                    <Link href="/network" className="text-right text-[11px] text-slate-400 hover:text-slate-200">
                      <span className="block text-slate-400 uppercase tracking-wider text-[10px]">
                        LAN Devices
                      </span>
                      <span className="text-sky-300 font-semibold text-sm">
                        {stats?.network_devices_count ?? 0}
                      </span>
                    </Link>
                  </div>
                  <div className="mt-4 pt-3 border-t border-white/[0.07] flex items-center justify-between text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <Network className="w-3.5 h-3.5 text-sky-300" />
                      Real &amp; simulated logs
                    </span>
                    <Link href="/network" className="text-sky-300 hover:underline">
                      Explore &rarr;
                    </Link>
                  </div>
                </GlassCard>
              </div>
            )}

            {/* Middle Row: Asymmetric 12-Col Analytics */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <ChartCard
                title="Security Telemetry Ingestion Trend (24h)"
                subtitle="Hourly volume of endpoint and network security events"
                loading={loading}
                empty={!loading && !hasTrendData && trendData.length === 0}
                emptyMessage="No hourly event telemetry recorded in the last 24 hours."
                action={
                  <StatusBadge tone="ice" dot>
                    Observed Telemetry
                  </StatusBadge>
                }
                className="lg:col-span-8"
              >
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={trendData}>
                      <defs>
                        <linearGradient id="socIceArea" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#7dd3fc" stopOpacity={0.32} />
                          <stop offset="95%" stopColor="#7dd3fc" stopOpacity={0.0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                      <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 11, fill: "#94a3b8" }} />
                      <YAxis stroke="#64748b" tick={{ fontSize: 11, fill: "#94a3b8" }} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "rgba(15, 23, 42, 0.9)",
                          backdropFilter: "blur(12px)",
                          borderColor: "rgba(125,211,252,0.3)",
                          borderRadius: "12px",
                          fontSize: "12px",
                          color: "#f1f5f9",
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="events"
                        stroke="#7dd3fc"
                        strokeWidth={2}
                        fillOpacity={1}
                        fill="url(#socIceArea)"
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </ChartCard>

              <ChartCard
                title="Severity Distribution"
                subtitle="Categorized threat weight across detections"
                loading={loading}
                empty={!loading && !hasBarData && barData.length === 0}
                emptyMessage="No categorized severity events recorded yet."
                className="lg:col-span-4"
              >
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={barData} layout="vertical">
                      <CartesianGrid
                        strokeDasharray="3 3"
                        stroke="rgba(148,163,184,0.12)"
                        horizontal={false}
                      />
                      <XAxis
                        type="number"
                        stroke="#64748b"
                        tick={{ fontSize: 11, fill: "#94a3b8" }}
                        allowDecimals={false}
                      />
                      <YAxis
                        type="category"
                        dataKey="name"
                        stroke="#64748b"
                        tick={{ fontSize: 11, fill: "#cbd5e1" }}
                        width={92}
                      />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "rgba(15, 23, 42, 0.9)",
                          backdropFilter: "blur(12px)",
                          borderColor: "rgba(125,211,252,0.3)",
                          borderRadius: "12px",
                          fontSize: "12px",
                          color: "#f1f5f9",
                        }}
                      />
                      <Bar dataKey="count" radius={[0, 6, 6, 0]} isAnimationActive={false}>
                        {barData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </ChartCard>
            </div>

            {/* Bottom Row: Suspicious IPs + Recent Activity + Recommendations */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <GlassPanel className="p-5 sm:p-6">
                <div className="flex items-center justify-between mb-4">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Observed Suspicious IP Indicators
                  </h2>
                  <Link href="/ip-intel" className="text-xs text-sky-300 hover:underline">
                    IP Explorer &rarr;
                  </Link>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-white/[0.08] text-slate-400 font-medium">
                        <th className="pb-2.5">IP Address</th>
                        <th className="pb-2.5">Rule</th>
                        <th className="pb-2.5">Severity</th>
                        <th className="pb-2.5">Source</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06]">
                      {stats?.recent_suspicious_ips?.length > 0 ? (
                        stats.recent_suspicious_ips.map((item: any, idx: number) => (
                          <tr key={idx} className="hover:bg-white/[0.03]">
                            <td className="py-2.5 font-mono text-sky-300 font-medium">{item.ip}</td>
                            <td className="py-2.5 text-slate-300 truncate max-w-[120px]">{item.rule}</td>
                            <td className="py-2.5">
                              <StatusBadge
                                tone={
                                  item.severity === "Critical" || item.severity === "High"
                                    ? "red"
                                    : "amber"
                                }
                              >
                                {item.severity}
                              </StatusBadge>
                            </td>
                            <td className="py-2.5">
                              <StatusBadge tone={item.is_simulated ? "amber" : "slate"}>
                                {item.is_simulated ? "SIMULATED" : "TELEMETRY"}
                              </StatusBadge>
                            </td>
                          </tr>
                        ))
                      ) : (
                        <tr>
                          <td colSpan={4} className="py-10 text-center text-slate-500">
                            No suspicious IPs observed in recent telemetry window.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </GlassPanel>

              <GlassPanel className="p-5 sm:p-6">
                <div className="flex items-center justify-between mb-4">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Recent Security Activity Stream
                  </h2>
                  <Link href="/events" className="text-xs text-sky-300 hover:underline">
                    View All &rarr;
                  </Link>
                </div>
                <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                  {stats?.recent_activity?.length > 0 ? (
                    stats.recent_activity.map((ev: any) => (
                      <div
                        key={ev.id}
                        className="p-3 rounded-xl bg-white/[0.03] border border-white/[0.07] hover:border-sky-300/25 transition-colors flex items-center justify-between text-xs gap-2"
                      >
                        <div className="truncate min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-medium text-slate-200 truncate">{ev.title}</span>
                            {ev.is_simulated && (
                              <StatusBadge tone="amber" className="text-[9px] px-1.5 py-0">
                                SIMULATED
                              </StatusBadge>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono mt-0.5 truncate">
                            {ev.source_ip || "Internal"} &rarr; {ev.destination_ip || "N/A"}
                          </div>
                        </div>
                        <div className="text-right shrink-0">
                          <span
                            className={`text-[10px] font-semibold ${
                              ev.severity === "Critical"
                                ? "text-red-400"
                                : ev.severity === "High"
                                ? "text-orange-400"
                                : "text-slate-400"
                            }`}
                          >
                            {ev.severity}
                          </span>
                          <div className="text-[10px] text-slate-500 mt-0.5">
                            {formatLocalTime(ev.timestamp)}
                          </div>
                        </div>
                      </div>
                    ))
                  ) : (
                    <div className="py-10 text-center text-slate-500 text-xs">
                      No recent events logged.
                    </div>
                  )}
                </div>
              </GlassPanel>

              <GlassPanel className="p-5 sm:p-6 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between mb-4">
                    <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4 text-emerald-400" />
                      Actionable Recommendations
                    </h2>
                  </div>
                  <div className="space-y-3">
                    {recommendations.map((rec, i) => (
                      <div
                        key={i}
                        className="p-3.5 rounded-xl bg-white/[0.03] border border-white/[0.08] space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-100">{rec.title}</span>
                          <StatusBadge tone={rec.tone}>{rec.tone.toUpperCase()}</StatusBadge>
                        </div>
                        <p className="text-[11px] text-slate-400 leading-relaxed">{rec.detail}</p>
                        <Link
                          href={rec.href}
                          className="inline-flex items-center gap-1 text-[11px] font-semibold text-sky-300 hover:underline"
                        >
                          <span>{rec.cta}</span>
                          <ArrowUpRight className="w-3 h-3" />
                        </Link>
                      </div>
                    ))}
                  </div>
                </div>
              </GlassPanel>
            </div>

            {/* System & Integration Health Matrix */}
            <GlassPanel className="p-5">
              <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-3">
                System &amp; Integration Health Matrix
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
                <div className="p-3 rounded-xl bg-white/[0.03] border border-white/[0.07]">
                  <div className="text-slate-400 text-[11px]">Database Dialect</div>
                  <div className="font-semibold text-slate-200 mt-1 uppercase flex items-center gap-1.5">
                    <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
                    {stats?.integration_health?.database?.dialect || "SQL"}
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-white/[0.03] border border-white/[0.07]">
                  <div className="text-slate-400 text-[11px]">AI Assistant Provider</div>
                  <div className="font-semibold text-sky-300 mt-1 flex items-center gap-1.5 truncate">
                    <Sparkles className="w-3.5 h-3.5 text-sky-300 shrink-0" />
                    <span className="truncate">
                      {stats?.integration_health?.ai_provider?.status || "CONFIGURED"}
                    </span>
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-white/[0.03] border border-white/[0.07]">
                  <div className="text-slate-400 text-[11px]">Queue &amp; Caching</div>
                  <div className="font-semibold text-slate-200 mt-1 flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-emerald-400" />
                    <span>{stats?.integration_health?.redis?.status || "ACTIVE"}</span>
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-white/[0.03] border border-white/[0.07]">
                  <div className="text-slate-400 text-[11px]">Threat Intel Feed</div>
                  <div className="font-semibold text-slate-300 mt-1 flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-sky-300" />
                    <span>{stats?.integration_health?.abuseipdb?.status || "LOCAL CACHE"}</span>
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-white/[0.03] border border-white/[0.07]">
                  <div className="text-slate-400 text-[11px]">Email Dispatcher</div>
                  <div className="font-semibold text-slate-400 mt-1 truncate">
                    {stats?.integration_health?.email_delivery?.status || "NOT CONFIGURED"}
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-white/[0.03] border border-white/[0.07]">
                  <div className="text-slate-400 text-[11px]">AWS Cloud Security</div>
                  <div className="font-semibold text-slate-400 mt-1">
                    {stats?.integration_health?.aws_cloud?.status || "NOT CONFIGURED"}
                  </div>
                </div>
              </div>
            </GlassPanel>
          </>
        )}
      </div>
    </AppShell>
  );
}
