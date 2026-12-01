"use client";

import React, { useState, useEffect, useCallback } from "react";
import { AppShell } from "../../components/layout/AppShell";
import { fetchApi } from "../../lib/api";
import { formatLocalDateTime } from "../../lib/date";
import {
  Activity,
  Search,
  RefreshCw,
  ShieldAlert,
  Lock,
  X,
  ChevronLeft,
  ChevronRight,
  Server,
  Clock,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
} from "recharts";

const SEVERITY_BADGE: Record<string, string> = {
  Critical: "bg-red-500/20 text-red-300 border-red-500/40",
  High: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  Medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  Low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  Informational: "bg-slate-500/20 text-slate-300 border-slate-500/40",
};

export default function EventsPage() {
  const [events, setEvents] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [offset, setOffset] = useState(0);
  const limit = 25;

  const [summary, setSummary] = useState<any>(null);
  const [workerHealth, setWorkerHealth] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [hours, setHours] = useState(48);
  const [severityFilter, setSeverityFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [activeQuery, setActiveQuery] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<any | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        hours: String(hours),
        limit: String(limit),
        offset: String(offset),
      });
      if (activeQuery.trim()) params.set("q", activeQuery.trim());
      if (severityFilter) params.set("severity", severityFilter);
      if (categoryFilter) params.set("event_category", categoryFilter);
      if (sourceFilter) params.set("source_type", sourceFilter);

      const [searchRes, sumRes, healthRes] = await Promise.all([
        fetchApi(`/events/search?${params.toString()}`),
        fetchApi(`/events/summary?hours=${hours}`),
        fetchApi("/events/worker/health").catch(() => null),
      ]);

      setEvents(searchRes?.items || []);
      setTotal(searchRes?.total || 0);
      setHasMore(Boolean(searchRes?.has_more));
      setSummary(sumRes || null);
      setWorkerHealth(healthRes || null);
    } catch (err: any) {
      setError(err?.message || "Failed to load security events");
    } finally {
      setLoading(false);
    }
  }, [hours, offset, activeQuery, severityFilter, categoryFilter, sourceFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setOffset(0);
    setActiveQuery(searchInput);
  };

  const parseRedacted = (raw: string | null | undefined): string[] => {
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  };

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-slate-100 flex items-center gap-2">
              <Activity className="w-6 h-6 text-sky-300" />
              Security Event Explorer (M08)
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Full-text searchable, normalized, and secret-redacted telemetry pipeline.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              aria-label="Time range"
              value={hours}
              onChange={(e) => {
                setOffset(0);
                setHours(Number(e.target.value));
              }}
              className="bg-white/[0.04] border border-white/10 text-slate-200 text-sm rounded-lg px-3 py-2"
            >
              <option value={24}>Last 24 hours</option>
              <option value={48}>Last 48 hours</option>
              <option value={168}>Last 7 days</option>
              <option value={720}>Last 30 days</option>
            </select>
            <button
              onClick={loadData}
              className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm border border-slate-700"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>

        {/* Summary & Collection Health Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="soc-glass-panel rounded-2xl p-4">
            <div className="text-xs text-slate-400 uppercase tracking-wider">Total Events ({hours}h)</div>
            <div className="text-2xl font-bold text-slate-100 mt-1">
              {summary ? summary.total_events.toLocaleString() : "—"}
            </div>
          </div>

          <div className="soc-glass-panel rounded-2xl p-4">
            <div className="text-xs text-slate-400 uppercase tracking-wider">Severity Distribution</div>
            <div className="flex flex-wrap gap-1.5 mt-2">
              {(summary?.severity_distribution || []).map((b: any) => (
                <span
                  key={b.name}
                  className={`text-xs px-2 py-0.5 rounded border ${SEVERITY_BADGE[b.name] || SEVERITY_BADGE.Informational}`}
                >
                  {b.name}: {b.count}
                </span>
              ))}
              {(!summary?.severity_distribution || summary.severity_distribution.length === 0) && (
                <span className="text-xs text-slate-500">No events in window</span>
              )}
            </div>
          </div>

          <div className="soc-glass-panel rounded-2xl p-4">
            <div className="text-xs text-slate-400 uppercase tracking-wider">Source Distribution</div>
            <div className="flex flex-wrap gap-1.5 mt-2">
              {(summary?.source_distribution || []).map((b: any) => (
                <span
                  key={b.name}
                  className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700"
                >
                  {b.name}: {b.count}
                </span>
              ))}
              {(!summary?.source_distribution || summary.source_distribution.length === 0) && (
                <span className="text-xs text-slate-500">No sources</span>
              )}
            </div>
          </div>

          <div className="soc-glass-panel rounded-2xl p-4">
            <div className="text-xs text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
              <Server className="w-3.5 h-3.5 text-sky-300" /> Collection Health
            </div>
            {workerHealth ? (
              <div className="mt-2 text-xs text-slate-300 space-y-1">
                <div>Mode: <span className="text-sky-300 font-mono">{workerHealth.queue_mode}</span></div>
                <div>
                  Pending: {workerHealth.pending_count} · Retry: {workerHealth.retry_count} · DLQ:{" "}
                  <span className={workerHealth.dead_letter_count > 0 ? "text-red-400 font-semibold" : ""}>
                    {workerHealth.dead_letter_count}
                  </span>
                </div>
              </div>
            ) : (
              <div className="text-xs text-slate-500 mt-2">Health unavailable</div>
            )}
          </div>
        </div>

        {/* Volume Trend Chart */}
        {summary?.volume_trend && summary.volume_trend.length > 0 && (
          <div className="soc-glass-panel rounded-2xl p-4">
            <div className="text-xs text-slate-400 uppercase tracking-wider mb-3">Event Volume Trend (Hourly)</div>
            <div className="h-40 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={summary.volume_trend}>
                  <XAxis dataKey="bucket" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", color: "#f1f5f9" }}
                  />
                  <Area type="monotone" dataKey="count" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}

        {/* Search & Filters */}
        <form onSubmit={handleSearchSubmit} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <div className="md:col-span-2 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Full-text search (IP, title, event, channel)..."
              className="w-full pl-9 pr-3 py-2 bg-white/[0.04] border border-white/10 rounded-lg text-sm text-slate-100 placeholder-slate-500"
            />
          </div>
          <select
            aria-label="Severity filter"
            value={severityFilter}
            onChange={(e) => {
              setOffset(0);
              setSeverityFilter(e.target.value);
            }}
            className="bg-white/[0.04] border border-white/10 text-slate-200 text-sm rounded-lg px-3 py-2"
          >
            <option value="">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Informational">Informational</option>
          </select>
          <select
            aria-label="Category filter"
            value={categoryFilter}
            onChange={(e) => {
              setOffset(0);
              setCategoryFilter(e.target.value);
            }}
            className="bg-white/[0.04] border border-white/10 text-slate-200 text-sm rounded-lg px-3 py-2"
          >
            <option value="">All Categories</option>
            <option value="authentication">Authentication</option>
            <option value="network">Network</option>
            <option value="endpoint">Endpoint</option>
            <option value="malware">Malware</option>
            <option value="privilege">Privilege</option>
            <option value="cloud">Cloud</option>
            <option value="system">System</option>
          </select>
          <select
            aria-label="Source filter"
            value={sourceFilter}
            onChange={(e) => {
              setOffset(0);
              setSourceFilter(e.target.value);
            }}
            className="bg-white/[0.04] border border-white/10 text-slate-200 text-sm rounded-lg px-3 py-2"
          >
            <option value="">All Sources</option>
            <option value="windows_event_log">Windows Event Log</option>
            <option value="linux_auth_log">Linux Auth Log</option>
            <option value="endpoint_sensor">Endpoint Sensor</option>
          </select>
        </form>

        {error && (
          <div className="bg-red-500/10 border border-red-500/40 text-red-300 px-4 py-3 rounded-lg text-sm">
            {error}
          </div>
        )}

        {/* Paginated Events Table */}
        <div className="soc-glass-panel rounded-2xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950/60 text-slate-400 text-xs uppercase border-b border-white/[0.08]">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Category / Type</th>
                  <th className="px-4 py-3">Title</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]/70">
                {loading && events.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                      Loading security events...
                    </td>
                  </tr>
                ) : events.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      No matching security events found in this window.
                    </td>
                  </tr>
                ) : (
                  events.map((ev) => {
                    const redacted = parseRedacted(ev.redacted_fields_json);
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedEvent(ev)}
                        className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                      >
                        <td className="px-4 py-3 text-slate-300 whitespace-nowrap font-mono text-xs">
                          {formatLocalDateTime(ev.timestamp)}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <span
                            className={`text-xs px-2 py-0.5 rounded border ${
                              SEVERITY_BADGE[ev.severity] || SEVERITY_BADGE.Informational
                            }`}
                          >
                            {ev.severity}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-slate-300 text-xs">
                          <div className="font-medium">{ev.event_category || "general"}</div>
                          <div className="text-slate-500 font-mono">{ev.normalized_event_type || ev.event_type}</div>
                        </td>
                        <td className="px-4 py-3 text-slate-100 max-w-md truncate">
                          <div className="flex items-center gap-2">
                            <span className="truncate">{ev.title}</span>
                            {redacted.length > 0 && (
                              <span
                                title={`Redacted: ${redacted.join(", ")}`}
                                className="inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 shrink-0"
                              >
                                <Lock className="w-3 h-3" /> Redacted
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-3 text-slate-400 text-xs font-mono">
                          {ev.source_ip || ev.source_channel || ev.source_type || "sensor"}
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-400">
                          {ev.processing_status || "ingested"}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between px-4 py-3 border-t border-slate-800 bg-slate-950/40 text-xs text-slate-400">
            <div>
              Showing {events.length > 0 ? offset + 1 : 0}–{offset + events.length} of {total}
            </div>
            <div className="flex items-center gap-2">
              <button
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - limit))}
                className="px-2.5 py-1 rounded bg-slate-800 disabled:opacity-40 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1"
              >
                <ChevronLeft className="w-3.5 h-3.5" /> Prev
              </button>
              <button
                disabled={!hasMore}
                onClick={() => setOffset(offset + limit)}
                className="px-2.5 py-1 rounded bg-slate-800 disabled:opacity-40 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1"
              >
                Next <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Event Detail Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm">
          <div className="w-full max-w-xl bg-slate-950 border-l border-slate-800 h-full overflow-y-auto p-6 space-y-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <span
                  className={`text-xs px-2 py-0.5 rounded border ${
                    SEVERITY_BADGE[selectedEvent.severity] || SEVERITY_BADGE.Informational
                  }`}
                >
                  {selectedEvent.severity}
                </span>
                <h2 className="text-lg font-semibold text-slate-100 mt-2">{selectedEvent.title}</h2>
                <div className="text-xs text-slate-400 mt-1 flex items-center gap-2">
                  <Clock className="w-3.5 h-3.5" />
                  {formatLocalDateTime(selectedEvent.timestamp)}
                </div>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400"
                aria-label="Close drawer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {parseRedacted(selectedEvent.redacted_fields_json).length > 0 && (
              <div className="bg-emerald-500/10 border border-emerald-500/30 rounded-lg p-3 text-xs text-emerald-300 flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold">Sensitive Data Redacted at Ingestion</div>
                  <div className="text-emerald-200/80 mt-0.5 font-mono">
                    {parseRedacted(selectedEvent.redacted_fields_json).join(", ")}
                  </div>
                </div>
              </div>
            )}

            <div className="bg-white/[0.03] border border-white/[0.08] rounded-lg p-4 space-y-2 text-xs">
              <div className="text-slate-400 uppercase tracking-wider font-semibold">Normalized Fields</div>
              <div className="grid grid-cols-2 gap-2 text-slate-300">
                <div><span className="text-slate-500">Event ID:</span> <span className="font-mono">{selectedEvent.id}</span></div>
                <div><span className="text-slate-500">Category:</span> {selectedEvent.event_category || "general"}</div>
                <div><span className="text-slate-500">Normalized Type:</span> <span className="font-mono">{selectedEvent.normalized_event_type || selectedEvent.event_type}</span></div>
                <div><span className="text-slate-500">Source Type:</span> {selectedEvent.source_type || "endpoint_sensor"}</div>
                <div><span className="text-slate-500">Channel:</span> {selectedEvent.source_channel || "—"}</div>
                <div><span className="text-slate-500">Record ID:</span> {selectedEvent.source_record_id || "—"}</div>
                <div><span className="text-slate-500">Source IP:</span> <span className="font-mono">{selectedEvent.source_ip || "—"}</span></div>
                <div><span className="text-slate-500">Dest IP:</span> <span className="font-mono">{selectedEvent.destination_ip || "—"}</span></div>
                <div className="col-span-2"><span className="text-slate-500">Dedup Hash:</span> <span className="font-mono break-all">{selectedEvent.dedup_hash || "—"}</span></div>
              </div>
            </div>

            <div className="bg-white/[0.03] border border-white/[0.08] rounded-lg p-4 text-xs space-y-2">
              <div className="text-slate-400 uppercase tracking-wider font-semibold">Description</div>
              <p className="text-slate-200 whitespace-pre-wrap">{selectedEvent.description}</p>
            </div>

            <div className="bg-white/[0.03] border border-white/[0.08] rounded-lg p-4 text-xs space-y-2">
              <div className="text-slate-400 uppercase tracking-wider font-semibold">Sanitized Raw Payload</div>
              <pre className="text-slate-300 font-mono overflow-x-auto whitespace-pre-wrap">
                {selectedEvent.raw_payload || "{}"}
              </pre>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
