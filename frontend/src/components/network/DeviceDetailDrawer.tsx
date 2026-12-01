"use client";

import React, { useState, useEffect } from "react";
import { X, ShieldCheck, ShieldAlert, Clock, Cpu, Save, Loader2 } from "lucide-react";
import { fetchApi } from "../../lib/api";
import { formatLocalDateTime } from "../../lib/date";

interface DeviceDetailDrawerProps {
  device: any | null;
  onClose: () => void;
  onUpdated: () => void;
}

export function DeviceDetailDrawer({ device, onClose, onUpdated }: DeviceDetailDrawerProps) {
  const [trustStatus, setTrustStatus] = useState<string>("Unknown");
  const [notes, setNotes] = useState<string>("");
  const [history, setHistory] = useState<any[]>([]);
  const [loadingHist, setLoadingHist] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!device) return;
    setTrustStatus(device.trust_status || (device.is_trusted ? "Trusted" : "Unknown"));
    setNotes(device.notes || "");
    setLoadingHist(true);
    fetchApi(`/network/devices/${device.id}/history`)
      .then((rows) => setHistory(rows || []))
      .catch(() => setHistory([]))
      .finally(() => setLoadingHist(false));
  }, [device]);

  if (!device) return null;

  let basisList: string[] = [];
  try {
    basisList = device.classification_basis ? JSON.parse(device.classification_basis) : [];
  } catch {
    basisList = [];
  }

  let openPorts: Array<{ port: number; service: string }> = [];
  try {
    openPorts = device.open_ports_json ? JSON.parse(device.open_ports_json) : [];
  } catch {
    openPorts = [];
  }

  const handleSave = async (nextTrust?: string) => {
    const finalTrust = nextTrust || trustStatus;
    setSaving(true);
    try {
      await fetchApi(`/network/devices/${device.id}`, {
        method: "PATCH",
        body: JSON.stringify({ trust_status: finalTrust, notes }),
      });
      setTrustStatus(finalTrust);
      onUpdated();
      const rows = await fetchApi(`/network/devices/${device.id}/history`).catch(() => []);
      setHistory(rows || []);
    } catch (err: any) {
      alert(`Failed to update device: ${err?.message || "Unknown error"}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="w-full max-w-md h-full bg-[#0B1120] border-l border-slate-800 p-6 overflow-y-auto space-y-5 text-xs shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-white/[0.08] pb-4">
          <div>
            <div className="flex items-center gap-2">
              <span
                className={`w-2 h-2 rounded-full ${
                  device.is_online ? "bg-emerald-400" : "bg-slate-600"
                }`}
              />
              <h2 className="text-base font-bold text-slate-100 font-mono">{device.ip_address}</h2>
            </div>
            <p className="text-slate-400 mt-0.5">
              {device.hostname || device.dhcp_hostname || device.dns_name || device.vendor || "Unidentified LAN Neighbor"}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-900"
            aria-label="Close device drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 p-3.5 rounded-2xl soc-glass-panel">
          <div>
            <div className="text-[10px] text-slate-500 uppercase">MAC Address</div>
            <div className="font-mono text-slate-200 mt-0.5">{device.mac_address || "Unavailable"}</div>
            {device.mac_is_randomized && (
              <span className="inline-block mt-1 px-1.5 py-0.5 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-800/60">
                Randomized Private MAC
              </span>
            )}
          </div>
          <div>
            <div className="text-[10px] text-slate-500 uppercase">OUI Manufacturer</div>
            <div className="text-slate-200 mt-0.5">
              {device.mac_is_randomized
                ? "Hidden (Randomized MAC)"
                : device.vendor || "Not resolved locally"}
            </div>
          </div>
          <div>
            <div className="text-[10px] text-slate-500 uppercase">Classification</div>
            <div className="text-slate-200 mt-0.5 flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-sky-300" />
              <span>{device.device_type}</span>
              <span className="font-mono text-[10px] text-sky-300">({device.device_confidence ?? 30}%)</span>
            </div>
          </div>
          <div>
            <div className="text-[10px] text-slate-500 uppercase">Subnet / Gateway</div>
            <div className="font-mono text-slate-300 mt-0.5">
              {device.subnet_cidr || "LAN"} &bull; {device.gateway_ip || "N/A"}
            </div>
          </div>
        </div>

        {basisList.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-[10px] text-slate-400 uppercase tracking-wider font-semibold">
              Classification Signals
            </div>
            <div className="flex flex-wrap gap-1.5">
              {basisList.map((b, i) => (
                <span key={i} className="px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-300 text-[11px]">
                  {b}
                </span>
              ))}
            </div>
          </div>
        )}

        <div className="space-y-1.5">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider font-semibold">
            Observed Open Service Ports ({openPorts.length})
          </div>
          {openPorts.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {openPorts.map((p) => {
                const risky = [21, 23, 445, 1883, 3389].includes(p.port);
                return (
                  <span
                    key={p.port}
                    className={`px-2 py-0.5 rounded font-mono text-[11px] border ${
                      risky
                        ? "bg-red-950/60 border-red-800/70 text-red-300"
                        : "bg-slate-900 border-slate-800 text-slate-300"
                    }`}
                  >
                    {p.port}/{p.service}
                  </span>
                );
              })}
            </div>
          ) : (
            <div className="text-slate-500 text-[11px]">No exposed ports recorded on the 16-port check list.</div>
          )}
        </div>

        <div className="space-y-3 p-3.5 rounded-xl soc-glass-panel">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider font-semibold">
            Trust Policy &amp; Analyst Notes
          </div>
          <div className="grid grid-cols-3 gap-2">
            {(["Trusted", "Unknown", "Untrusted"] as const).map((st) => (
              <button
                key={st}
                type="button"
                disabled={saving}
                onClick={() => handleSave(st)}
                className={`py-1.5 px-2 rounded-lg border font-semibold text-[11px] flex items-center justify-center gap-1 transition-colors ${
                  trustStatus === st
                    ? st === "Trusted"
                      ? "bg-emerald-950 border-emerald-600 text-emerald-300"
                      : st === "Untrusted"
                      ? "bg-red-950 border-red-600 text-red-300"
                      : "bg-amber-950 border-amber-600 text-amber-300"
                    : "bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {st === "Trusted" ? <ShieldCheck className="w-3.5 h-3.5" /> : <ShieldAlert className="w-3.5 h-3.5" />}
                <span>{st}</span>
              </button>
            ))}
          </div>
          <textarea
            rows={3}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Record owner, room, hardware label, or remediation notes..."
            className="w-full px-3 py-2 rounded-lg bg-white/[0.03] border border-white/[0.08] text-slate-200 focus:outline-none focus:border-sky-300/60"
          />
          <button
            type="button"
            disabled={saving}
            onClick={() => handleSave()}
            className="w-full py-2 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 font-semibold flex items-center justify-center gap-1.5 disabled:opacity-50"
          >
            {saving ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />}
            <span>Save Notes &amp; Trust Policy</span>
          </button>
        </div>

        <div className="space-y-2">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider font-semibold flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-sky-300" />
            <span>Connection &amp; IP History</span>
          </div>
          {loadingHist ? (
            <div className="text-slate-500 py-2">Loading device history...</div>
          ) : history.length > 0 ? (
            <div className="space-y-2">
              {history.map((h) => (
                <div key={h.id} className="p-2.5 rounded-lg bg-white/[0.04] border border-white/[0.08] flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-200">{h.event_type}</div>
                    <div className="font-mono text-[10px] text-slate-400">
                      {h.ip_address} {h.mac_address ? `(${h.mac_address})` : ""}
                    </div>
                  </div>
                  <div className="text-[10px] text-slate-500 font-mono text-right">
                    {formatLocalDateTime(h.observed_at)}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-slate-500 py-2">No historical transition events yet.</div>
          )}
        </div>
      </div>
    </div>
  );
}
