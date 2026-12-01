"use client";

import React, { useState, useEffect, useCallback } from "react";
import { fetchApi } from "../../lib/api";
import { Download, Trash2, CheckCircle } from "lucide-react";

export function PrivacyRetentionTab() {
  const [retentionEvents, setRetentionEvents] = useState(90);
  const [retentionAudit, setRetentionAudit] = useState(365);
  const [retentionNotifs, setRetentionNotifs] = useState(90);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadRetention = useCallback(async () => {
    try {
      const ret = await fetchApi("/privacy/retention").catch(() => null);
      if (ret) {
        setRetentionEvents(ret.retention_days_events ?? 90);
        setRetentionAudit(ret.retention_days_audit ?? 365);
        setRetentionNotifs(ret.retention_days_notifications ?? 90);
      }
    } catch {}
  }, []);

  useEffect(() => {
    loadRetention();
  }, [loadRetention]);

  const handleSaveRetention = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await fetchApi("/privacy/retention", {
        method: "PUT",
        body: JSON.stringify({
          retention_days_events: Number(retentionEvents),
          retention_days_audit: Number(retentionAudit),
          retention_days_notifications: Number(retentionNotifs),
        }),
      });
      setStatusMsg("Retention policy updated.");
    } catch (e: any) {
      alert(e.message);
    }
  };

  const handleExportData = async () => {
    try {
      const data = await fetchApi("/privacy/export");
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sentinel_privacy_export_${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setStatusMsg("Privacy export downloaded.");
    } catch (e: any) {
      alert(e.message);
    }
  };

  const handlePurgeOrgData = async () => {
    if (!confirm("Permanently delete operational events, assets, findings, and incidents in this organization? Audit logs remain preserved.")) return;
    try {
      await fetchApi("/privacy/organization-data", { method: "DELETE" });
      setStatusMsg("Organization operational telemetry purged.");
    } catch (e: any) {
      alert(e.message);
    }
  };

  return (
    <div className="space-y-6 text-xs">
      {statusMsg && (
        <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-800/60 text-emerald-300 flex items-center gap-2">
          <CheckCircle className="w-4 h-4 text-emerald-400" />
          <span>{statusMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <form onSubmit={handleSaveRetention} className="p-5 rounded-2xl soc-glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-100">Data Retention Settings</h3>
          <div className="space-y-3">
            <label className="block">
              <span className="text-slate-400 block mb-1">Security Events Retention (days)</span>
              <input type="number" min={7} max={3650} value={retentionEvents} onChange={(e) => setRetentionEvents(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Audit Log Retention (days)</span>
              <input type="number" min={30} max={3650} value={retentionAudit} onChange={(e) => setRetentionAudit(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" />
            </label>
            <label className="block">
              <span className="text-slate-400 block mb-1">Notifications Retention (days)</span>
              <input type="number" min={7} max={1825} value={retentionNotifs} onChange={(e) => setRetentionNotifs(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" />
            </label>
          </div>
          <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold">Save Retention Policy</button>
        </form>

        <div className="p-5 rounded-2xl soc-glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-100">Privacy Controls &amp; Data Portability</h3>
          <p className="text-slate-400">Export your personal profile and organization telemetry bundle or purge operational data.</p>
          <div className="flex flex-wrap gap-3">
            <button onClick={handleExportData} className="px-4 py-2 rounded-lg bg-slate-800 border border-slate-700 hover:border-cyan-500 text-slate-200 flex items-center gap-2 font-semibold">
              <Download className="w-4 h-4 text-sky-300" />
              Export My Data (JSON)
            </button>
            <button onClick={handlePurgeOrgData} className="px-4 py-2 rounded-lg bg-red-950/60 border border-red-800 hover:bg-red-900/60 text-red-300 flex items-center gap-2 font-semibold">
              <Trash2 className="w-4 h-4" />
              Delete Org Telemetry Data
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
