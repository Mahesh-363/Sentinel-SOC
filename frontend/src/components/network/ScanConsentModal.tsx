"use client";

import React, { useState, useEffect } from "react";
import { ShieldCheck, AlertTriangle, Loader2, Play, X } from "lucide-react";
import { fetchApi } from "../../lib/api";

interface ScanConsentModalProps {
  open: boolean;
  onClose: () => void;
  sensors: any[];
  suggestedCidrs: string[];
  onCompleted: (msg: string) => void;
}

export function ScanConsentModal({
  open,
  onClose,
  sensors,
  suggestedCidrs,
  onCompleted,
}: ScanConsentModalProps) {
  const [targetCidr, setTargetCidr] = useState("");
  const [sensorId, setSensorId] = useState("");
  const [purpose, setPurpose] = useState("Authorized local network device inventory & exposure assessment");
  const [rateLimit, setRateLimit] = useState(15);
  const [scanPorts, setScanPorts] = useState(true);
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    setConfirmed(false);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    if (!targetCidr && suggestedCidrs.length > 0) {
      setTargetCidr(suggestedCidrs[0]);
    }
    const activeSensors = sensors.filter((s) => s.status !== "Revoked" && s.is_token_used !== false);
    if (!sensorId && activeSensors.length > 0) {
      setSensorId(activeSensors[0].id);
    }
  }, [open, sensors, suggestedCidrs, targetCidr, sensorId]);

  if (!open) return null;

  const activeSensors = sensors.filter((s) => s.status !== "Revoked");

  const handleAuthorizeAndScan = async (runNow: boolean) => {
    setErrorMsg(null);
    if (!confirmed) {
      setErrorMsg("Please check the explicit ownership/authorization confirmation before continuing.");
      return;
    }
    if (!targetCidr.trim()) {
      setErrorMsg("Enter a valid private RFC1918 subnet CIDR (for example 192.168.1.0/24).");
      return;
    }
    if (runNow && !sensorId) {
      setErrorMsg("Select an enrolled sensor to execute the local network scan.");
      return;
    }

    setSubmitting(true);
    try {
      const consent = await fetchApi("/network/scan-consents", {
        method: "POST",
        body: JSON.stringify({
          cidr: targetCidr.trim(),
          sensor_id: sensorId || null,
          purpose: purpose.trim() || "Authorized local network scan",
          confirmed_ownership: true,
          rate_limit_hosts_per_sec: Number(rateLimit),
        }),
      });

      if (runNow) {
        await fetchApi("/network/scans", {
          method: "POST",
          body: JSON.stringify({
            target_cidr: consent.cidr || targetCidr.trim(),
            sensor_id: sensorId,
            consent_id: consent.id,
            rate_limit_hosts_per_sec: Number(rateLimit),
            scan_ports: scanPorts,
          }),
        });
        onCompleted(
          `Authorized scan queued for ${consent.cidr} at ${consent.rate_limit_hosts_per_sec} hosts/s. The sensor will execute it on its next heartbeat while monitoring is Running.`
        );
      } else {
        onCompleted(`Explicit scan authorization recorded for ${consent.cidr}.`);
      }
      onClose();
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to record authorization or queue scan.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
      <div className="w-full max-w-lg rounded-xl border border-slate-800 bg-[#0B1120] p-6 shadow-2xl space-y-4 text-xs">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-sky-300" />
              Authorize &amp; Scan Local Network
            </h2>
            <p className="text-slate-400 mt-0.5">
              Strict safety guardrail: only RFC1918 private LAN subnets (10/8, 172.16/12, 192.168/16, max /22) with explicit owner consent may be scanned.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 p-1 rounded"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {errorMsg && (
          <div className="p-3 rounded-lg bg-red-950/60 border border-red-800/70 text-red-300 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
            <span>{errorMsg}</span>
          </div>
        )}

        <div className="space-y-3">
          <div>
            <label className="block text-slate-300 font-medium mb-1">Target Private Subnet CIDR</label>
            <input
              type="text"
              value={targetCidr}
              onChange={(e) => setTargetCidr(e.target.value)}
              placeholder="192.168.1.0/24"
              className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 font-mono focus:outline-none focus:border-sky-300/60"
            />
            {suggestedCidrs.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-1.5">
                {suggestedCidrs.slice(0, 4).map((c) => (
                  <button
                    key={c}
                    type="button"
                    onClick={() => setTargetCidr(c)}
                    className="px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.09] hover:border-cyan-600 text-[10px] font-mono text-sky-300"
                  >
                    {c}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-300 font-medium mb-1">Executing Sensor</label>
              <select
                value={sensorId}
                onChange={(e) => setSensorId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
              >
                <option value="">-- Select sensor --</option>
                {activeSensors.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.monitoring_status || s.status})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-slate-300 font-medium mb-1">
                Rate Limit ({rateLimit} hosts/s, max 25)
              </label>
              <input
                type="range"
                min={1}
                max={25}
                value={rateLimit}
                onChange={(e) => setRateLimit(Number(e.target.value))}
                className="w-full accent-cyan-400 mt-2"
              />
            </div>
          </div>

          <div>
            <label className="block text-slate-300 font-medium mb-1">Scan Purpose (Audit Log)</label>
            <input
              type="text"
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
            />
          </div>

          <label className="flex items-center gap-2 text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={scanPorts}
              onChange={(e) => setScanPorts(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            <span>Run safe common-port exposure check (16 local service ports including Telnet/FTP/SMB/RDP)</span>
          </label>

          <label className="flex items-start gap-2.5 p-3 rounded-lg bg-slate-900/90 border border-cyan-900/50 text-slate-200 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="mt-0.5 rounded border-slate-700 bg-slate-950 text-cyan-500"
            />
            <span>
              I confirm that I own or hold explicit written permission to discover and assess devices on this local private subnet, and acknowledge this action is permanently audit-logged.
            </span>
          </label>
        </div>

        <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-800 text-slate-400 hover:bg-slate-900"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => handleAuthorizeAndScan(false)}
            className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold border border-slate-700 disabled:opacity-50"
          >
            Save Consent Only
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => handleAuthorizeAndScan(true)}
            className="px-4 py-2 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 font-semibold flex items-center gap-1.5 disabled:opacity-50"
          >
            {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
            <span>Authorize &amp; Run Safe Scan</span>
          </button>
        </div>
      </div>
    </div>
  );
}
