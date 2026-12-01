"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  ShieldCheck,
  AlertTriangle,
  Server,
  Activity,
  Search,
  ShieldAlert,
  Cloud,
  Bot,
  Lock,
  ArrowLeft,
  Info,
  X,
} from "lucide-react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from "recharts";
import { formatLocalDateTime } from "../../lib/date";
import { ThemeToggle } from "../../components/ui/ThemeToggle";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

type DemoTab =
  | "overview"
  | "assets"
  | "events"
  | "vulnerabilities"
  | "threat-intel"
  | "detections"
  | "aws"
  | "ai";

async function fetchDemo<T = any>(path: string): Promise<T> {
  const res = await fetch(`${API_BASE}/public-demo${path}`, { cache: "no-store" });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      msg = data.detail || msg;
    } catch {
      // ignore
    }
    const err: any = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

export default function PublicDemoPage() {
  const [tab, setTab] = useState<DemoTab>("overview");
  const [loading, setLoading] = useState(true);
  const [disabledNotice, setDisabledNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [overview, setOverview] = useState<any>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [network, setNetwork] = useState<any>({ networks: [], devices: [] });
  const [events, setEvents] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [ti, setTi] = useState<any[]>([]);
  const [detections, setDetections] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [aws, setAws] = useState<any>({ findings: [], resources: [] });
  const [aiBriefing, setAiBriefing] = useState<any>(null);

  const [explainModal, setExplainModal] = useState<{ label: string; reason: string } | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setErrorMsg(null);
      setDisabledNotice(null);
      try {
        const [ov, as, net, ev, vl, th, dt, inc, aw, ai] = await Promise.all([
          fetchDemo("/overview"),
          fetchDemo("/assets"),
          fetchDemo("/network"),
          fetchDemo("/events"),
          fetchDemo("/vulnerabilities"),
          fetchDemo("/threat-intel"),
          fetchDemo("/detections"),
          fetchDemo("/incidents"),
          fetchDemo("/aws"),
          fetchDemo("/ai-briefing"),
        ]);
        if (!active) return;
        setOverview(ov);
        setAssets(as || []);
        setNetwork(net || { networks: [], devices: [] });
        setEvents(ev || []);
        setVulns(vl || []);
        setTi(th || []);
        setDetections(dt || []);
        setIncidents(inc || []);
        setAws(aw || { findings: [], resources: [] });
        setAiBriefing(ai);
      } catch (err: any) {
        if (!active) return;
        if (err.status === 503) {
          setDisabledNotice(err.message || "Public demo is temporarily disabled.");
        } else {
          setErrorMsg(err.message || "Failed to load public demo.");
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, []);

  const tabs: { id: DemoTab; label: string; icon: any }[] = [
    { id: "overview", label: "Overview", icon: ShieldCheck },
    { id: "assets", label: "Assets & Network", icon: Server },
    { id: "events", label: "Security Events", icon: Activity },
    { id: "vulnerabilities", label: "Vulnerabilities", icon: Search },
    { id: "threat-intel", label: "Threat Intel", icon: ShieldAlert },
    { id: "detections", label: "Alerts & Incidents", icon: AlertTriangle },
    { id: "aws", label: "AWS Posture", icon: Cloud },
    { id: "ai", label: "AI Copilot", icon: Bot },
  ];

  const restrictedActions = overview?.disabled_operations || [
    { action: "network_scan", label: "Run Network Scan", reason: "Disabled in public read-only demo." },
    { action: "sensor_enroll", label: "Enroll Sensor", reason: "Disabled in public read-only demo." },
    { action: "aws_connect", label: "Connect AWS", reason: "Disabled in public read-only demo." },
    { action: "incident_response", label: "Execute Playbook", reason: "Disabled in public read-only demo." },
  ];

  return (
    <div className="min-h-screen text-slate-100 flex flex-col soc-grid-bg">
      {/* Persistent Public Demo Banner */}
      <div
        role="status"
        data-testid="public-demo-banner"
        className="bg-amber-950/90 border-b border-amber-700/60 px-4 sm:px-6 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-200"
      >
        <div className="flex items-center gap-2 font-medium">
          <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
          <span>
            <strong>PUBLIC DEMO MODE (READ-ONLY)</strong> — Synthetic sample data only (RFC 5737 / RFC 1918). No account required; write, scan, and admin actions are disabled.
          </span>
        </div>
        <div className="flex items-center gap-3">
          <ThemeToggle />
          <Link href="/" className="text-amber-200 hover:text-white underline inline-flex items-center gap-1">
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Home</span>
          </Link>
          <Link
            href="/login"
            className="px-2.5 py-1 rounded bg-sky-300 hover:bg-sky-200 text-slate-950 font-semibold"
          >
            Operator Sign In
          </Link>
        </div>
      </div>

      <div className="max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6 flex-1">
        {/* Header & Disabled Action Showcase */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-6 h-6 text-sky-300" />
              <span>Sentinel SOC — Interactive Public Demo</span>
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Isolated sandbox organization ({overview?.organization_name || "Sentinel Public Demo Lab"})
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {restrictedActions.slice(0, 4).map((op: any) => (
              <button
                key={op.action}
                type="button"
                onClick={() => setExplainModal({ label: op.label, reason: op.reason })}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/[0.04] border border-white/10 text-slate-400 hover:text-amber-300 hover:border-amber-700/60 text-xs font-medium transition"
              >
                <Lock className="w-3.5 h-3.5 text-amber-400" />
                <span>{op.label}</span>
              </button>
            ))}
          </div>
        </div>

        {disabledNotice ? (
          <div className="p-6 rounded-xl bg-amber-950/40 border border-amber-800 text-amber-200 text-sm space-y-2">
            <div className="font-bold">Public Demo Temporarily Unavailable</div>
            <p className="text-xs text-amber-300">{disabledNotice}</p>
          </div>
        ) : errorMsg ? (
          <div className="p-6 rounded-xl bg-red-950/40 border border-red-800 text-red-200 text-sm">
            {errorMsg}
          </div>
        ) : loading ? (
          <div className="p-12 text-center text-slate-400 text-xs font-mono">Loading isolated public demo dataset...</div>
        ) : (
          <>
            {/* Navigation Tabs */}
            <div className="flex flex-wrap gap-2 border-b border-white/[0.08] pb-3">
              {tabs.map((t) => {
                const Icon = t.icon;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTab(t.id)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
                      tab === t.id
                        ? "bg-cyan-500/15 text-sky-300 border border-cyan-700"
                        : "bg-slate-900/70 text-slate-400 border border-slate-800 hover:text-slate-200"
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span>{t.label}</span>
                  </button>
                );
              })}
            </div>

            {tab === "overview" && (
              <div className="space-y-6">
                <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
                  {Object.entries(overview?.kpis || {}).map(([k, v]) => (
                    <div key={k} className="p-4 rounded-2xl soc-glass-card">
                      <div className="text-[10px] uppercase text-slate-400 font-semibold">{k.replace(/_/g, " ")}</div>
                      <div className="text-2xl font-bold text-sky-300 font-mono mt-1">{String(v)}</div>
                      <div className="text-[10px] text-amber-300/80 mt-1">SIMULATED</div>
                    </div>
                  ))}
                </div>

                {overview?.kpis && Object.keys(overview.kpis).length > 0 && (
                  <div className="p-5 rounded-2xl soc-glass-panel space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <h2 className="text-sm font-semibold text-slate-100">
                          Sandbox Telemetry &amp; Exposure Summary
                        </h2>
                        <p className="text-[11px] text-slate-400">
                          Live counts from the isolated {overview?.organization_name || "Sentinel Public Demo Lab"} dataset
                        </p>
                      </div>
                      <span className="text-[10px] px-2 py-0.5 rounded-full bg-amber-950/70 border border-amber-500/35 text-amber-300 font-mono">
                        DEMO / SIMULATED
                      </span>
                    </div>
                    <div className="h-52 w-full">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart
                          data={Object.entries(overview.kpis).map(([k, v]) => ({
                            name: k.replace(/_/g, " "),
                            count: Number(v || 0),
                          }))}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                          <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 10, fill: "#94a3b8" }} />
                          <YAxis stroke="#64748b" tick={{ fontSize: 10, fill: "#94a3b8" }} allowDecimals={false} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: "#06101e",
                              borderColor: "rgba(34,211,238,0.28)",
                              borderRadius: "12px",
                              fontSize: "12px",
                              color: "#f1f5f9",
                            }}
                          />
                          <Bar dataKey="count" fill="#7dd3fc" radius={[6, 6, 0, 0]} isAnimationActive={false} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                )}

                <div className="p-5 rounded-2xl soc-glass-panel space-y-3">
                  <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                    <Info className="w-4 h-4 text-sky-300" />
                    <span>Disabled Operations in Public Read-Only Demo</span>
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                    {restrictedActions.map((op: any) => (
                      <div key={op.action} className="p-3 rounded-lg bg-white/[0.03] border border-white/[0.08] space-y-1">
                        <div className="font-semibold text-amber-300 flex items-center gap-1.5">
                          <Lock className="w-3.5 h-3.5" />
                          <span>{op.label}</span>
                        </div>
                        <p className="text-slate-400">{op.reason}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {tab === "assets" && (
              <div className="space-y-4">
                <div className="rounded-2xl soc-glass-panel overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="bg-white/[0.04] border-b border-white/[0.08] text-slate-400 uppercase text-[11px]">
                        <th className="py-3 px-4">Hostname</th>
                        <th className="py-3 px-4">OS</th>
                        <th className="py-3 px-4">Private IP</th>
                        <th className="py-3 px-4">Risk</th>
                        <th className="py-3 px-4">Tag</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06]">
                      {assets.map((a) => (
                        <tr key={a.id}>
                          <td className="py-3 px-4 font-mono text-sky-300">{a.hostname}</td>
                          <td className="py-3 px-4 text-slate-300">{a.os_version}</td>
                          <td className="py-3 px-4 font-mono text-slate-400">{a.private_ips}</td>
                          <td className="py-3 px-4 font-semibold text-amber-300">{a.risk_level} ({a.risk_score})</td>
                          <td className="py-3 px-4"><span className="px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 text-[10px]">DEMO</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="rounded-2xl soc-glass-panel p-4 space-y-2">
                  <h3 className="text-xs font-semibold text-slate-200 uppercase">Discovered Lab Devices ({network.devices?.length || 0})</h3>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                    {(network.devices || []).map((d: any) => (
                      <div key={d.id} className="p-3 rounded-lg bg-white/[0.03] border border-white/[0.08] space-y-1">
                        <div className="font-mono text-sky-300">{d.ip_address} · {d.hostname}</div>
                        <div className="text-slate-400">{d.vendor} ({d.device_type})</div>
                        <div className="text-[11px] text-amber-300">Trust: {d.trust_status}</div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {tab === "events" && (
              <div className="rounded-2xl soc-glass-panel overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="bg-white/[0.04] border-b border-white/[0.08] text-slate-400 uppercase text-[11px]">
                      <th className="py-3 px-4">Severity</th>
                      <th className="py-3 px-4">Title</th>
                      <th className="py-3 px-4">Source IP</th>
                      <th className="py-3 px-4">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {events.map((e) => (
                      <tr key={e.id}>
                        <td className="py-3 px-4 font-semibold text-amber-300">{e.severity}</td>
                        <td className="py-3 px-4 text-slate-200">
                          <div>{e.title}</div>
                          <div className="text-[11px] text-slate-400">{e.description}</div>
                        </td>
                        <td className="py-3 px-4 font-mono text-sky-300">{e.source_ip || "—"}</td>
                        <td className="py-3 px-4 font-mono text-slate-500">{formatLocalDateTime(e.timestamp)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {tab === "vulnerabilities" && (
              <div className="space-y-3">
                {vulns.map((v) => (
                  <div key={v.id} className="p-4 rounded-2xl soc-glass-panel space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-bold text-slate-100">{v.title}</span>
                      <span className="px-2 py-0.5 rounded bg-red-950 text-red-300 font-mono text-[11px]">
                        {v.severity} · CVSS {v.cvss_score} · {v.priority_tier}
                      </span>
                    </div>
                    <p className="text-slate-400">{v.description}</p>
                    <div className="text-[11px] text-emerald-400">
                      Product: {v.affected_product} ({v.installed_version} -&gt; {v.fixed_version})
                    </div>
                  </div>
                ))}
              </div>
            )}

            {tab === "threat-intel" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {ti.map((t) => (
                  <div key={t.id} className="p-4 rounded-2xl soc-glass-panel space-y-1.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-sky-300 font-bold">{t.indicator_value}</span>
                      <span className="px-2 py-0.5 rounded bg-red-950 text-red-300 text-[10px] font-semibold">
                        {t.reputation_tier} ({t.confidence}/100)
                      </span>
                    </div>
                    <div className="text-slate-300">{t.threat_type}</div>
                    <p className="text-slate-400 text-[11px]">{t.description}</p>
                  </div>
                ))}
              </div>
            )}

            {tab === "detections" && (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="p-4 rounded-2xl soc-glass-panel space-y-3">
                  <h3 className="text-xs font-semibold uppercase text-slate-300">Sample Detection Alerts</h3>
                  {detections.map((d) => (
                    <div key={d.id} className="p-3 rounded-lg bg-white/[0.03] border border-white/[0.08] text-xs space-y-1">
                      <div className="font-semibold text-amber-300">{d.title}</div>
                      <p className="text-slate-400">{d.description}</p>
                      <div className="text-[11px] text-slate-500">Confidence: {d.confidence}% · Status: {d.status}</div>
                    </div>
                  ))}
                </div>
                <div className="p-4 rounded-2xl soc-glass-panel space-y-3">
                  <h3 className="text-xs font-semibold uppercase text-slate-300">Sample Incidents</h3>
                  {incidents.map((i) => (
                    <div key={i.id} className="p-3 rounded-lg bg-white/[0.03] border border-white/[0.08] text-xs space-y-1">
                      <div className="font-semibold text-sky-300">{i.title}</div>
                      <p className="text-slate-400">{i.description}</p>
                      <div className="text-[11px] text-slate-500">Severity: {i.severity} · Status: {i.status}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {tab === "aws" && (
              <div className="space-y-3">
                {(aws.findings || []).map((f: any) => (
                  <div key={f.id} className="p-4 rounded-2xl soc-glass-panel text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-sky-300">{f.service} · {f.finding_type}</span>
                      <span className="px-2 py-0.5 rounded bg-purple-950 text-purple-300 text-[10px] font-bold">SIMULATED</span>
                    </div>
                    <p className="text-slate-300">{f.description}</p>
                    <p className="text-emerald-400 text-[11px]">Fix: {f.remediation_guidance}</p>
                  </div>
                ))}
              </div>
            )}

            {tab === "ai" && aiBriefing && (
              <div className="p-5 rounded-2xl soc-glass-panel space-y-4 text-xs">
                <div className="flex items-center justify-between">
                  <div className="font-semibold text-slate-100">{aiBriefing.target}</div>
                  <span className="px-2 py-0.5 rounded bg-amber-950 text-amber-300 text-[10px] font-bold">DEMO AI BRIEFING</span>
                </div>
                <div>
                  <div className="font-semibold text-emerald-400 uppercase text-[11px] mb-1">Verified Facts</div>
                  <ul className="list-disc pl-5 space-y-1 text-slate-300">
                    {(aiBriefing.verified_facts || []).map((x: string, idx: number) => <li key={idx}>{x}</li>)}
                  </ul>
                </div>
                <div>
                  <div className="font-semibold text-sky-300 uppercase text-[11px] mb-1">Recommendations</div>
                  <ul className="list-disc pl-5 space-y-1 text-slate-300">
                    {(aiBriefing.recommendations || []).map((x: string, idx: number) => <li key={idx}>{x}</li>)}
                  </ul>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      {/* Disabled Action Explanation Modal */}
      {explainModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-md rounded-2xl soc-glass-panel p-5 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <div className="font-semibold text-amber-300 flex items-center gap-2 text-sm">
                <Lock className="w-4 h-4" />
                <span>{explainModal.label} — Disabled in Public Demo</span>
              </div>
              <button type="button" onClick={() => setExplainModal(null)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-slate-300 leading-relaxed">{explainModal.reason}</p>
            <div className="flex justify-end pt-2">
              <button
                type="button"
                onClick={() => setExplainModal(null)}
                className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold"
              >
                Understood
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
