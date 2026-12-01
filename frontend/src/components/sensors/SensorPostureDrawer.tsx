"use client";

import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw, Shield, ShieldAlert, ShieldCheck, Sliders, X, Package, Network } from "lucide-react";
import { fetchApi } from "../../lib/api";
import { formatLocalDateTime } from "../../lib/date";

interface SensorPostureDrawerProps {
  sensor?: any;
  assetId?: string;
  assetHostname?: string;
  onClose: () => void;
  onUpdated?: () => void;
}

function safeJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function SensorPostureDrawer({ sensor, assetId, assetHostname, onClose, onUpdated }: SensorPostureDrawerProps) {
  const [tab, setTab] = useState<"posture" | "findings" | "config">("posture");
  const [detail, setDetail] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [swFilter, setSwFilter] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const initialPerms = safeJson<Record<string, any>>(sensor?.permissions_json, {
    collect_posture: true,
    collect_ports: true,
    collect_software: true,
    collect_security_logs: true,
    allow_network_discovery: true,
    allow_remote_commands: true,
    event_log_ids: [4624, 4625, 4648, 4672, 4720, 4726, 4732, 4740, 1102, 7045, 1116, 1117, 5001],
  });
  const initialScope = safeJson<Record<string, any>>(sensor?.scan_scope_json, { allowed_cidrs: [] });

  const [perms, setPerms] = useState<Record<string, any>>(initialPerms);
  const [eventIdsText, setEventIdsText] = useState<string>((initialPerms.event_log_ids || []).join(", "));
  const [cidrsText, setCidrsText] = useState<string>((initialScope.allowed_cidrs || []).join(", "));

  const loadPosture = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const endpoint = sensor?.id ? `/posture/sensors/${sensor.id}` : `/posture/assets/${assetId}`;
      setDetail(await fetchApi(endpoint));
    } catch (e: any) {
      setErrorMsg(e.message || "Unable to load host posture");
    } finally {
      setLoading(false);
    }
  }, [sensor?.id, assetId]);

  useEffect(() => {
    loadPosture();
  }, [loadPosture]);

  const snap = detail?.snapshot;
  const findings: any[] = detail?.findings || [];
  const defender = safeJson<Record<string, any>>(snap?.defender_status_json, {});
  const firewall = safeJson<Record<string, any>>(snap?.firewall_profiles_json, {});
  const bitlocker = safeJson<Record<string, any>>(snap?.bitlocker_status_json, {});
  const winUpdate = safeJson<Record<string, any>>(snap?.windows_update_json, {});
  const admins = safeJson<Record<string, any>>(snap?.local_admins_json, {});
  const rdp = safeJson<Record<string, any>>(snap?.rdp_status_json, {});
  const smb1 = safeJson<Record<string, any>>(snap?.smb1_status_json, {});
  const ports = safeJson<any[]>(snap?.listening_ports_json, []);
  const software = safeJson<any[]>(snap?.installed_software_json, []);
  const filteredSoftware = software.filter((s) =>
    `${s.name || ""} ${s.publisher || ""}`.toLowerCase().includes(swFilter.toLowerCase())
  );

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sensor?.id) return;
    setErrorMsg(null);
    setStatusMsg(null);
    const parsedIds = eventIdsText.split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => !Number.isNaN(n) && n > 0);
    const parsedCidrs = cidrsText.split(",").map((x) => x.trim()).filter(Boolean);
    try {
      await fetchApi(`/sensors/${sensor.id}/config`, {
        method: "PATCH",
        body: JSON.stringify({
          permissions: { ...perms, event_log_ids: parsedIds },
          scan_scope: { allowed_cidrs: parsedCidrs },
        }),
      });
      setStatusMsg("Sensor permissions & scan scope saved cleanly.");
      onUpdated?.();
    } catch (e: any) {
      setErrorMsg(e.message || "Failed to save sensor config");
    }
  };

  const triggerAction = async (path: string, msg: string) => {
    setErrorMsg(null);
    try {
      await fetchApi(path, { method: "POST" });
      setStatusMsg(msg);
      onUpdated?.();
    } catch (e: any) {
      setErrorMsg(e.message || "Command failed");
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="w-full max-w-4xl bg-[#0B1120] border-l border-slate-800 h-full flex flex-col text-xs">
        <div className="p-4 border-b border-white/[0.08] flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Shield className="w-4 h-4 text-sky-300" />
              <span>{sensor ? `Sensor: ${sensor.name}` : `Asset Posture: ${assetHostname || assetId}`}</span>
            </h2>
            {snap && (
              <p className="text-[11px] text-slate-400 mt-0.5">
                {snap.os_version || snap.os_platform} • Context: {snap.is_elevated ? "Administrator" : "Standard User (Least Privilege)"} • Collected {formatLocalDateTime(snap.collected_at)}
              </p>
            )}
          </div>
          <div className="flex items-center gap-2">
            {sensor?.id && sensor.status !== "Revoked" && (
              <>
                <button type="button" onClick={() => triggerAction(`/sensors/${sensor.id}/scan-posture`, "Read-only posture scan queued for next heartbeat.")} className="px-2.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">Run Posture Check</button>
                <button type="button" onClick={() => triggerAction(`/sensors/${sensor.id}/update`, "Sensor update notice queued.")} className="px-2.5 py-1.5 rounded border border-slate-700 text-slate-200 hover:border-cyan-500">Queue Update</button>
              </>
            )}
            <button type="button" onClick={loadPosture} className="p-1.5 rounded border border-slate-800 text-slate-300 hover:text-sky-300" title="Refresh"><RefreshCw className="w-4 h-4" /></button>
            <button type="button" onClick={onClose} className="p-1.5 rounded border border-slate-800 text-slate-400 hover:text-white"><X className="w-4 h-4" /></button>
          </div>
        </div>

        <div className="flex border-b border-white/[0.08] px-4 gap-5 font-semibold text-slate-400">
          <button type="button" onClick={() => setTab("posture")} className={`py-2.5 border-b-2 ${tab === "posture" ? "border-cyan-400 text-sky-300" : "border-transparent"}`}>Host Security Posture</button>
          <button type="button" onClick={() => setTab("findings")} className={`py-2.5 border-b-2 ${tab === "findings" ? "border-cyan-400 text-sky-300" : "border-transparent"}`}>Findings ({findings.length})</button>
          {sensor && <button type="button" onClick={() => setTab("config")} className={`py-2.5 border-b-2 ${tab === "config" ? "border-cyan-400 text-sky-300" : "border-transparent"}`}>Permissions &amp; Scope</button>}
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {statusMsg && <div className="p-2.5 rounded bg-emerald-950/50 border border-emerald-800 text-emerald-300">{statusMsg}</div>}
          {errorMsg && <div className="p-2.5 rounded bg-red-950/50 border border-red-800 text-red-300">{errorMsg}</div>}
          {loading ? (
            <div className="py-10 text-center text-slate-400">Loading real host posture data...</div>
          ) : tab === "posture" ? (
            !snap ? (
              <div className="p-6 rounded-xl bg-slate-900/50 border border-slate-800 text-center text-slate-400">
                No host posture report collected yet for this endpoint. Pair the sensor and run a posture check to populate real Windows telemetry.
              </div>
            ) : (
              <div className="space-y-5">
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  <div className="p-3.5 rounded-lg soc-glass-panel space-y-1">
                    <div className="text-slate-400 font-semibold">Microsoft Defender</div>
                    <div className={`font-bold ${defender.realtime_protection_enabled ? "text-emerald-400" : "text-red-400"}`}>{defender.status || "Unknown"}</div>
                    <div className="text-[11px] text-slate-400">Sig age: {defender.signature_age_days ?? "N/A"}d • Scan age: {defender.quick_scan_age_days ?? "N/A"}d</div>
                  </div>
                  <div className="p-3.5 rounded-lg soc-glass-panel space-y-1">
                    <div className="text-slate-400 font-semibold">Windows Firewall</div>
                    <div className={`font-bold ${firewall.status === "All Enabled" ? "text-emerald-400" : "text-amber-300"}`}>{firewall.status || "Unknown"}</div>
                    <div className="text-[11px] text-slate-400">{(firewall.profiles || []).map((p: any) => `${p.name}:${p.enabled ? "On" : "Off"}`).join(" | ")}</div>
                  </div>
                  <div className="p-3.5 rounded-lg soc-glass-panel space-y-1">
                    <div className="text-slate-400 font-semibold">BitLocker Encryption</div>
                    <div className={`font-bold ${bitlocker.status === "requires administrator" ? "text-amber-300" : bitlocker.status === "Encrypted" ? "text-emerald-400" : "text-red-400"}`}>{bitlocker.status || "Unknown"}</div>
                    <div className="text-[11px] text-slate-400">{(bitlocker.volumes || []).map((v: any) => `${v.MountPoint} ${v.EncryptionPercentage}%`).join(", ") || "Standard user visibility"}</div>
                  </div>
                  <div className="p-3.5 rounded-lg soc-glass-panel space-y-1">
                    <div className="text-slate-400 font-semibold">Windows Update</div>
                    <div className="font-bold text-slate-200">{winUpdate.status || "Unknown"}</div>
                    <div className="text-[11px] text-slate-400">Latest KB: {winUpdate.latest_hotfix_id || "None"} ({winUpdate.latest_hotfix_date || "N/A"})</div>
                  </div>
                  <div className="p-3.5 rounded-lg soc-glass-panel space-y-1">
                    <div className="text-slate-400 font-semibold">RDP &amp; SMBv1</div>
                    <div className="text-slate-200 font-semibold">RDP: {rdp.status || "Unknown"} (NLA: {String(rdp.nla_enabled ?? "N/A")})</div>
                    <div className={`text-[11px] font-semibold ${smb1.smb1_enabled ? "text-red-400" : "text-emerald-400"}`}>SMBv1: {smb1.status || "Unknown"}</div>
                  </div>
                  <div className="p-3.5 rounded-lg soc-glass-panel space-y-1">
                    <div className="text-slate-400 font-semibold">Local Administrators ({(admins.members || []).length})</div>
                    <div className="text-[11px] text-slate-200 break-words">{(admins.members || []).map((m: any) => m.name).join(", ") || admins.status}</div>
                  </div>
                </div>

                <div className="rounded-2xl soc-glass-panel overflow-hidden">
                  <div className="px-4 py-2.5 bg-slate-900/70 border-b border-white/[0.08] font-semibold text-slate-200 flex items-center gap-2">
                    <Network className="w-4 h-4 text-sky-300" /> Open Listening Ports ({ports.length})
                  </div>
                  <div className="max-h-52 overflow-y-auto">
                    <table className="w-full text-left text-[11px]">
                      <thead className="bg-slate-900/40 text-slate-400">
                        <tr><th className="p-2 px-4">Bind IP</th><th className="p-2">Port</th><th className="p-2">Proto</th><th className="p-2">PID</th><th className="p-2">Process</th></tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.06]">
                        {ports.map((p, idx) => (
                          <tr key={`${p.ip}-${p.port}-${idx}`}>
                            <td className="p-2 px-4 font-mono text-slate-300">{p.ip}</td>
                            <td className="p-2 font-mono text-sky-300">{p.port}</td>
                            <td className="p-2 text-slate-400">{p.protocol || "TCP"}</td>
                            <td className="p-2 font-mono text-slate-400">{p.pid ?? "—"}</td>
                            <td className={`p-2 font-mono ${p.process_name === "requires administrator" ? "text-amber-300" : "text-slate-200"}`}>{p.process_name}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="rounded-2xl soc-glass-panel overflow-hidden">
                  <div className="px-4 py-2.5 bg-slate-900/70 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-slate-200 flex items-center gap-2"><Package className="w-4 h-4 text-sky-300" /> Installed Software ({filteredSoftware.length})</span>
                    <input value={swFilter} onChange={(e) => setSwFilter(e.target.value)} placeholder="Filter software..." className="px-2.5 py-1 rounded bg-white/[0.03] border border-white/[0.08] text-slate-200 text-[11px]" />
                  </div>
                  <div className="max-h-56 overflow-y-auto">
                    <table className="w-full text-left text-[11px]">
                      <thead className="bg-slate-900/40 text-slate-400">
                        <tr><th className="p-2 px-4">Name</th><th className="p-2">Version</th><th className="p-2">Publisher</th></tr>
                      </thead>
                      <tbody className="divide-y divide-white/[0.06]">
                        {filteredSoftware.slice(0, 150).map((sw, idx) => (
                          <tr key={`${sw.name}-${idx}`}>
                            <td className="p-2 px-4 text-slate-200">{sw.name}</td>
                            <td className="p-2 font-mono text-sky-300">{sw.version || "—"}</td>
                            <td className="p-2 text-slate-400">{sw.publisher || "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            )
          ) : tab === "findings" ? (
            <div className="space-y-2.5">
              {findings.length === 0 ? (
                <div className="p-6 text-center text-slate-400 border border-slate-800 rounded-xl">No findings recorded for this endpoint yet.</div>
              ) : (
                findings.map((f) => (
                  <div key={f.id} className="p-3.5 rounded-lg soc-glass-panel space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-bold text-slate-100 flex items-center gap-1.5">
                        {f.status === "pass" ? <ShieldCheck className="w-4 h-4 text-emerald-400" /> : <ShieldAlert className="w-4 h-4 text-amber-400" />}
                        {f.title}
                      </span>
                      <div className="flex items-center gap-2 text-[10px] font-semibold">
                        <span className="px-2 py-0.5 rounded bg-white/[0.04] border border-white/10 text-slate-300">{f.source_check}</span>
                        <span className="px-2 py-0.5 rounded bg-white/[0.04] border border-white/10 text-sky-300">{f.severity}</span>
                        <span className="px-2 py-0.5 rounded bg-white/[0.04] border border-white/10 uppercase text-amber-300">{f.status}</span>
                      </div>
                    </div>
                    <div className="text-[11px] text-slate-300"><strong className="text-slate-400">Evidence:</strong> {f.evidence}</div>
                    <div className="text-[11px] text-sky-300/90"><strong className="text-slate-400">Recommendation:</strong> {f.recommendation}</div>
                  </div>
                ))
              )}
            </div>
          ) : (
            <form onSubmit={handleSaveConfig} className="p-4 rounded-2xl soc-glass-panel space-y-4">
              <div className="font-semibold text-slate-100 flex items-center gap-2"><Sliders className="w-4 h-4 text-sky-300" /> Per-Sensor Permissions &amp; Scan Scope</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {[
                  ["collect_posture", "Windows Host Security Posture Checks"],
                  ["collect_ports", "Open Listening Ports & Process Map"],
                  ["collect_software", "Installed Software Registry Inventory"],
                  ["collect_security_logs", "Security Event Log Filtered Query"],
                  ["allow_network_discovery", "Local ARP Device Observation"],
                  ["allow_remote_commands", "Remote Safe Commands Execution"],
                ].map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 p-2.5 rounded bg-white/[0.03] border border-white/[0.08] text-slate-200 cursor-pointer">
                    <input type="checkbox" checked={Boolean(perms[key])} onChange={(e) => setPerms({ ...perms, [key]: e.target.checked })} />
                    <span>{label}</span>
                  </label>
                ))}
              </div>
              <div>
                <label className="block text-slate-300 font-medium mb-1">Security Event IDs Allow-List (comma-separated, never full logs)</label>
                <input value={eventIdsText} onChange={(e) => setEventIdsText(e.target.value)} className="w-full px-3 py-2 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200 font-mono text-[11px]" />
              </div>
              <div>
                <label className="block text-slate-300 font-medium mb-1">Authorized Scan Scope CIDRs (comma-separated, enforced by M03/M04)</label>
                <input value={cidrsText} onChange={(e) => setCidrsText(e.target.value)} placeholder="e.g. 192.168.1.0/24" className="w-full px-3 py-2 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200 font-mono text-[11px]" />
              </div>
              <button type="submit" className="px-4 py-2 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 font-semibold">Save Permissions &amp; Scope</button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
