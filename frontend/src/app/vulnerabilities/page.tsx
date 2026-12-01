"use client";

import React, { useState, useEffect, useCallback } from "react";
import { AppShell } from "../../components/layout/AppShell";
import { fetchApi, fetchPaginatedApi } from "../../lib/api";
import { PaginationControls } from "../../components/ui/PaginationControls";
import { formatLocalDateTime } from "../../lib/date";
import { useAuth } from "../../lib/auth-context";
import { VulnerabilityDetailDrawer } from "../../components/vulnerabilities/VulnerabilityDetailDrawer";
import {
  ShieldAlert,
  RefreshCw,
  Scan,
  WifiOff,
  AlertTriangle,
  Search,
  Database,
  Package,
  History,
  Info,
  Loader2,
} from "lucide-react";

export default function VulnerabilitiesPage() {
  const { activeOrg } = useAuth();
  const role = (activeOrg?.role || "Viewer").toLowerCase();
  const canMutate = ["platform administrator", "owner", "organization owner", "admin", "organization administrator", "analyst", "security analyst"].includes(role);

  const [overview, setOverview] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [scans, setScans] = useState<any[]>([]);
  const [assets, setAssets] = useState<any[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState<string>("");
  const [assetProfile, setAssetProfile] = useState<any>(null);

  const [activeTab, setActiveTab] = useState<"findings" | "software" | "history">("findings");
  const [searchQ, setSearchQ] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [findingsOffset, setFindingsOffset] = useState(0);
  const [findingsTotal, setFindingsTotal] = useState(0);
  const PAGE_SIZE = 50;
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (severityFilter) params.set("severity", severityFilter);
      if (kevOnly) params.set("is_kev", "true");
      if (searchQ.trim()) params.set("q", searchQ.trim());
      params.set("limit", String(PAGE_SIZE));
      params.set("offset", String(findingsOffset));

      const [ov, fl, sc, al] = await Promise.all([
        fetchApi("/vulnerabilities/overview"),
        fetchPaginatedApi(`/vulnerabilities/findings?${params.toString()}`),
        fetchApi("/vulnerabilities/scans"),
        fetchApi("/assets"),
      ]);
      setOverview(ov);
      setFindings(Array.isArray(fl.items) ? fl.items : []);
      setFindingsTotal(fl.total);
      setScans(Array.isArray(sc) ? sc : []);
      const assetList = Array.isArray(al) ? al : [];
      setAssets(assetList);
      if (assetList.length > 0 && !selectedAssetId) {
        setSelectedAssetId(assetList[0].id);
      }
    } catch (err: any) {
      setBannerMsg(err?.message || "Failed to load vulnerability assessment data");
    } finally {
      setLoading(false);
    }
  }, [severityFilter, kevOnly, searchQ, findingsOffset, selectedAssetId]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (!selectedAssetId) {
      setAssetProfile(null);
      return;
    }
    fetchApi(`/vulnerabilities/assets/${selectedAssetId}`)
      .then((data) => setAssetProfile(data))
      .catch(() => setAssetProfile(null));
  }, [selectedAssetId, scans.length]);

  const handleScan = async (scanMode: "ONLINE_AND_CACHE" | "OFFLINE_CACHE_ONLY") => {
    setBusyAction(scanMode);
    setBannerMsg(null);
    try {
      const res = await fetchApi("/vulnerabilities/scans", {
        method: "POST",
        body: JSON.stringify({
          scan_mode: scanMode,
          refresh_sources: scanMode === "ONLINE_AND_CACHE",
        }),
      });
      setBannerMsg(
        `Scan completed (${res.scan_mode}): ${res.total_findings} active findings (${res.new_findings_count} new, ${res.fixed_findings_count} fixed).`
      );
      await loadAll();
    } catch (err: any) {
      setBannerMsg(err?.message || "Vulnerability scan failed");
    } finally {
      setBusyAction(null);
    }
  };

  const handleSyncSources = async () => {
    setBusyAction("SYNC");
    setBannerMsg(null);
    try {
      await fetchApi("/vulnerabilities/sources/sync", {
        method: "POST",
        body: JSON.stringify({ sync_kev: true, sync_installed_software: true, force_refresh: true }),
      });
      setBannerMsg("Free vulnerability feeds (CISA KEV, NVD 2.0, OSV) synchronized.");
      await loadAll();
    } catch (err: any) {
      setBannerMsg(err?.message || "Source sync failed");
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <AppShell>
      <div className="space-y-6">
        {/* Header & Actions */}
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-white flex items-center gap-2.5">
              <ShieldAlert className="w-6 h-6 text-sky-300" />
              Vulnerability Assessment (M05)
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Matches real host software inventory and M02/M04 exposures against CISA KEV, NVD 2.0, and OSV.
            </p>
          </div>
          {canMutate && (
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                onClick={handleSyncSources}
                disabled={busyAction !== null}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm font-medium border border-slate-700 disabled:opacity-50"
              >
                {busyAction === "SYNC" ? <Loader2 className="w-4 h-4 animate-spin" /> : <RefreshCw className="w-4 h-4" />}
                Sync Free Feeds
              </button>
              <button
                onClick={() => handleScan("OFFLINE_CACHE_ONLY")}
                disabled={busyAction !== null}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-200 text-sm font-medium border border-amber-500/30 disabled:opacity-50"
              >
                {busyAction === "OFFLINE_CACHE_ONLY" ? <Loader2 className="w-4 h-4 animate-spin" /> : <WifiOff className="w-4 h-4" />}
                Scan Offline Cache
              </button>
              <button
                onClick={() => handleScan("ONLINE_AND_CACHE")}
                disabled={busyAction !== null}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-medium disabled:opacity-50"
              >
                {busyAction === "ONLINE_AND_CACHE" ? <Loader2 className="w-4 h-4 animate-spin" /> : <Scan className="w-4 h-4" />}
                Run Assessment
              </button>
            </div>
          )}
        </div>

        {/* Demo Mode & Stale Cache Banners */}
        {overview?.is_demo && (
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-200 text-sm flex items-center gap-2">
            <Info className="w-4 h-4 shrink-0" />
            <span>Demo Mode Active: Displaying isolated synthetic M05 vulnerability findings for evaluation.</span>
          </div>
        )}
        {overview?.stale_cache_warning && (
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-200 text-sm flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              One or more local vulnerability feeds are stale or uninitialized. Sync Free Feeds or run an online
              assessment to refresh cached advisories.
            </span>
          </div>
        )}
        {bannerMsg && (
          <div className="p-3 rounded-lg bg-sky-400/10 border border-sky-300/25 text-sky-200 text-sm">
            {bannerMsg}
          </div>
        )}

        {/* KPI Cards */}
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <div className="p-4 rounded-2xl soc-glass-panel">
            <div className="text-xs text-slate-400">Open Findings</div>
            <div className="text-2xl font-bold text-white mt-1">{overview?.total_open_findings ?? 0}</div>
          </div>
          <div className="p-4 rounded-xl bg-slate-900 border border-red-500/30">
            <div className="text-xs text-red-300">CISA KEV Active</div>
            <div className="text-2xl font-bold text-red-400 mt-1">{overview?.kev_count ?? 0}</div>
          </div>
          <div className="p-4 rounded-xl bg-slate-900 border border-amber-500/30">
            <div className="text-xs text-amber-300">P1 Priority</div>
            <div className="text-2xl font-bold text-amber-400 mt-1">{overview?.p1_count ?? 0}</div>
          </div>
          <div className="p-4 rounded-2xl soc-glass-panel">
            <div className="text-xs text-slate-400">Confirmed Matches</div>
            <div className="text-2xl font-bold text-sky-300 mt-1">{overview?.confirmed_count ?? 0}</div>
          </div>
          <div className="p-4 rounded-2xl soc-glass-panel">
            <div className="text-xs text-slate-400">Outdated Software</div>
            <div className="text-2xl font-bold text-slate-200 mt-1">
              {overview?.outdated_software_count ?? 0}
              <span className="text-xs font-normal text-slate-500 ml-1">/ {overview?.total_software_count ?? 0}</span>
            </div>
          </div>
        </div>

        {/* Tabs */}
        <div className="flex items-center gap-2 border-b border-white/[0.08] pb-2">
          <button
            onClick={() => setActiveTab("findings")}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium ${
              activeTab === "findings" ? "bg-cyan-600/20 text-sky-300 border border-cyan-500/30" : "text-slate-400 hover:text-white"
            }`}
          >
            <ShieldAlert className="w-4 h-4" />
            Prioritized Findings ({findings.length})
          </button>
          <button
            onClick={() => setActiveTab("software")}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium ${
              activeTab === "software" ? "bg-cyan-600/20 text-sky-300 border border-cyan-500/30" : "text-slate-400 hover:text-white"
            }`}
          >
            <Package className="w-4 h-4" />
            Asset Software Inventory
          </button>
          <button
            onClick={() => setActiveTab("history")}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-sm font-medium ${
              activeTab === "history" ? "bg-cyan-600/20 text-sky-300 border border-cyan-500/30" : "text-slate-400 hover:text-white"
            }`}
          >
            <History className="w-4 h-4" />
            Scan History & Feeds
          </button>
        </div>

        {/* Tab 1: Findings */}
        {activeTab === "findings" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative flex-1 min-w-[220px]">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  value={searchQ}
                  onChange={(e) => setSearchQ(e.target.value)}
                  placeholder="Search CVE, product, or finding title..."
                  className="w-full pl-9 pr-3 py-2 rounded-lg soc-glass-panel text-sm text-white"
                />
              </div>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                aria-label="Filter by severity"
                className="px-3 py-2 rounded-lg soc-glass-panel text-sm text-white"
              >
                <option value="">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
              <label className="inline-flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={kevOnly}
                  onChange={(e) => setKevOnly(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900"
                />
                CISA KEV Only
              </label>
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900 text-xs uppercase text-slate-400 border-b border-white/[0.08]">
                  <tr>
                    <th className="px-4 py-3">Priority</th>
                    <th className="px-4 py-3">Vulnerability</th>
                    <th className="px-4 py-3">Asset & Component</th>
                    <th className="px-4 py-3">Confidence</th>
                    <th className="px-4 py-3">Exposure</th>
                    <th className="px-4 py-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]/70">
                  {loading ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                        Loading vulnerability findings...
                      </td>
                    </tr>
                  ) : findings.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                        No active vulnerability findings match the current filter.
                      </td>
                    </tr>
                  ) : (
                    findings.map((f) => (
                      <tr
                        key={f.id}
                        onClick={() => setSelectedFindingId(f.id)}
                        className="hover:bg-slate-800/50 cursor-pointer"
                      >
                        <td className="px-4 py-3 whitespace-nowrap">
                          <span className="font-semibold text-amber-300">{f.priority_rank}</span>
                          <span className="ml-2 text-xs text-slate-400">{f.severity}</span>
                          {f.is_kev && (
                            <span className="ml-2 px-1.5 py-0.5 text-[10px] font-bold rounded bg-red-500/20 text-red-300 border border-red-500/40">
                              KEV
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          <div className="font-mono text-xs text-sky-300">{f.vuln_key}</div>
                          <div className="text-slate-100 font-medium line-clamp-1">{f.title}</div>
                        </td>
                        <td className="px-4 py-3">
                          <div className="text-slate-200">{f.affected_product} {f.installed_version || ""}</div>
                          <div className="text-xs text-slate-400">{f.asset_hostname || f.asset_id}</div>
                        </td>
                        <td className="px-4 py-3 text-xs">
                          <span className="text-slate-200">{f.match_classification}</span>
                          <span className="text-slate-400 ml-1">({f.match_confidence}%)</span>
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-300">{f.exposure_level}</td>
                        <td className="px-4 py-3">
                          <span className="px-2 py-0.5 rounded text-xs bg-slate-800 text-slate-200">
                            {f.remediation_status}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <PaginationControls
              total={findingsTotal}
              limit={PAGE_SIZE}
              offset={findingsOffset}
              onPageChange={(nextOffset) => setFindingsOffset(nextOffset)}
              label="findings"
            />
          </div>
        )}

        {/* Tab 2: Asset Software Inventory */}
        {activeTab === "software" && (
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              <label className="text-sm text-slate-400">Select Asset:</label>
              <select
                value={selectedAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                aria-label="Select Asset"
                className="px-3 py-2 rounded-lg soc-glass-panel text-sm text-white"
              >
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname} ({a.os_family})
                  </option>
                ))}
              </select>
            </div>
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900 text-xs uppercase text-slate-400 border-b border-white/[0.08]">
                  <tr>
                    <th className="px-4 py-3">Normalized Product</th>
                    <th className="px-4 py-3">Installed Version</th>
                    <th className="px-4 py-3">Outdated Status</th>
                    <th className="px-4 py-3">Verified Latest</th>
                    <th className="px-4 py-3">Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]/70">
                  {(assetProfile?.installed_software || []).length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                        No normalized software items recorded for this asset yet. Run an assessment first.
                      </td>
                    </tr>
                  ) : (
                    assetProfile.installed_software.map((sw: any) => (
                      <tr key={sw.id}>
                        <td className="px-4 py-2.5">
                          <div className="text-slate-100 font-medium">{sw.normalized_product}</div>
                          <div className="text-xs text-slate-400">
                            {sw.normalized_vendor || "Unknown vendor"}
                            {sw.is_browser_webapp_shim && " • Browser PWA Shim (excluded from CVE matching)"}
                          </div>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-200">
                          {sw.normalized_version || "Unknown"}
                        </td>
                        <td className="px-4 py-2.5 text-xs">
                          <span
                            className={`px-2 py-0.5 rounded ${
                              sw.outdated_status === "OUTDATED"
                                ? "bg-amber-500/20 text-amber-300"
                                : sw.outdated_status === "CURRENT"
                                ? "bg-emerald-500/20 text-emerald-300"
                                : "bg-slate-800 text-slate-400"
                            }`}
                          >
                            {sw.outdated_status}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-300">
                          {sw.latest_known_version || "—"}
                        </td>
                        <td className="px-4 py-2.5 text-xs text-slate-400">{sw.outdated_reason || "—"}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Tab 3: Scan History & Feeds */}
        {activeTab === "history" && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {(overview?.sources || []).map((s: any) => (
                <div key={s.source_name} className="p-4 rounded-2xl soc-glass-panel space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white flex items-center gap-2">
                      <Database className="w-4 h-4 text-sky-300" />
                      {s.source_name}
                    </span>
                    <span
                      className={`text-xs px-2 py-0.5 rounded ${
                        s.status === "READY" && !s.is_stale
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "bg-amber-500/20 text-amber-300"
                      }`}
                    >
                      {s.is_stale ? "STALE" : s.status}
                    </span>
                  </div>
                  <div className="text-xs text-slate-400">Cached Records: {s.record_count}</div>
                  <div className="text-xs text-slate-500">{s.rate_limit_rule}</div>
                  <div className="text-xs text-slate-400">
                    Last Sync: {s.last_sync_at ? formatLocalDateTime(s.last_sync_at) : "Never"}
                  </div>
                </div>
              ))}
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900 text-xs uppercase text-slate-400 border-b border-white/[0.08]">
                  <tr>
                    <th className="px-4 py-3">Scan Time</th>
                    <th className="px-4 py-3">Mode</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Checked</th>
                    <th className="px-4 py-3">New / Persisting / Fixed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]/70">
                  {scans.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                        No vulnerability assessments recorded yet.
                      </td>
                    </tr>
                  ) : (
                    scans.map((s) => (
                      <tr key={s.id}>
                        <td className="px-4 py-2.5 text-xs text-slate-300">{formatLocalDateTime(s.created_at)}</td>
                        <td className="px-4 py-2.5 text-xs font-mono text-slate-200">{s.scan_mode}</td>
                        <td className="px-4 py-2.5 text-xs">
                          <span className={s.status === "COMPLETED_WITH_LIMITATIONS" ? "text-amber-300 font-medium" : "text-sky-300"}>
                            {s.status}
                          </span>
                          {s.coverage?.limitation_reasons?.length > 0 && (
                            <div className="text-[11px] text-amber-400/90 mt-0.5">
                              {s.coverage.mapped_items_count ?? 0}/{s.coverage.total_installed_software ?? 0} mapped · {s.coverage.limitation_reasons[0]}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-xs text-slate-300">
                          {s.software_checked_count} SW / {s.services_checked_count} Svc
                        </td>
                        <td className="px-4 py-2.5 text-xs">
                          <span className="text-amber-300">+{s.new_findings_count}</span> /{" "}
                          <span className="text-slate-300">{s.persisting_findings_count}</span> /{" "}
                          <span className="text-emerald-300">-{s.fixed_findings_count}</span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      <VulnerabilityDetailDrawer
        findingId={selectedFindingId}
        canEdit={canMutate}
        onClose={() => setSelectedFindingId(null)}
        onUpdated={loadAll}
      />
    </AppShell>
  );
}
