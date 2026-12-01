"use client";

import React, { useState, useEffect } from "react";
import { AppShell } from "../../components/layout/AppShell";
import { fetchApi } from "../../lib/api";
import { formatLocalTime } from "../../lib/date";
import {
  Cpu,
  Key,
  Copy,
  Check,
  RefreshCw,
  Terminal,
  AlertTriangle,
  HelpCircle,
  Shield,
  Sliders,
  Play,
  Square,
  Monitor,
  Globe,
} from "lucide-react";
import { ExplainErrorModal } from "../../components/ExplainErrorModal";
import { SensorPostureDrawer } from "../../components/sensors/SensorPostureDrawer";
import {
  LocalSensorControlState,
  MonitoringState,
  queryLocalSensorStatus,
  triggerLocalSensorMonitoring,
} from "../../lib/sensor-controller";

export default function SensorsPage() {
  // M5: Derive backend base URL from env var so deployed builds point to the correct host
  const serverBase = (
    process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1"
  ).replace(/\/api\/v1\/?$/, "");

  const [sensors, setSensors] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [tokenModalOpen, setTokenModalOpen] = useState(false);
  const [sensorName, setSensorName] = useState("");
  const [sensorOs, setSensorOs] = useState("Windows");
  const [generatedToken, setGeneratedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [explainOpen, setExplainOpen] = useState(false);
  const [selectedError, setSelectedError] = useState("Sensor status error");
  const [selectedSensor, setSelectedSensor] = useState<any | null>(null);
  const [localStates, setLocalStates] = useState<Record<string, LocalSensorControlState>>({});
  const [busySensorId, setBusySensorId] = useState<string | null>(null);
  const [controlFeedback, setControlFeedback] = useState<{ type: "success" | "error"; message: string } | null>(null);

  const loadSensors = async () => {
    try {
      setRefreshing(true);
      const data = await fetchApi("/sensors");
      const list = data || [];
      setSensors(list);
      const enrolled = list.filter((s: any) => s.status !== "Pending enrollment" && s.status !== "Revoked");
      const pairs = await Promise.all(
        enrolled.map(async (s: any) => [s.id, await queryLocalSensorStatus(s.id)] as const)
      );
      setLocalStates(Object.fromEntries(pairs));
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadSensors();
    const interval = setInterval(loadSensors, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleGenerateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetchApi("/sensors/generate-token", {
        method: "POST",
        body: JSON.stringify({ name: sensorName, os_type: sensorOs }),
      });
      setGeneratedToken(res.enrollment_token);
      loadSensors();
    } catch (err: any) {
      alert(`Error generating token: ${err.message}`);
    }
  };

  const handleRevoke = async (sensorId: string, sensorName: string) => {
    if (!confirm(`Are you sure you want to revoke credentials for sensor '${sensorName}'? It will no longer be permitted to submit telemetry.`)) {
      return;
    }
    try {
      await fetchApi(`/sensors/${sensorId}/revoke`, { method: "POST" });
      loadSensors();
    } catch (err: any) {
      alert(`Failed to revoke sensor: ${err.message}`);
    }
  };

  const handleMonitoringAction = async (sensor: any, action: "start" | "stop") => {
    setBusySensorId(sensor.id);
    setControlFeedback(null);
    try {
      const updated = await triggerLocalSensorMonitoring(sensor.id, action);
      setLocalStates((prev) => ({ ...prev, [sensor.id]: updated }));
      setControlFeedback({
        type: "success",
        message: `${sensor.name}: ${updated.monitoringStatus} — ${updated.detail}`,
      });
      await loadSensors();
    } catch (err: any) {
      setControlFeedback({
        type: "error",
        message: err?.message || `Unable to ${action} monitoring for ${sensor.name}`,
      });
    } finally {
      setBusySensorId(null);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <AppShell>
      <div className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center gap-2">
              <Cpu className="w-5 h-5 text-sky-300" />
              Sensor Management &amp; Enrollment
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Secure single-use token enrollment, heartbeat health, and credential lifecycle
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={loadSensors}
              disabled={refreshing}
              title="Refresh Sensor Fleet"
              className="p-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-300 hover:text-sky-300 disabled:opacity-50 transition-colors"
            >
              <RefreshCw className={`w-4 h-4 ${refreshing ? "animate-spin text-sky-300" : ""}`} />
            </button>
            <button
              onClick={() => {
                setGeneratedToken(null);
                setSensorName("");
                setTokenModalOpen(true);
              }}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 text-xs font-semibold"
            >
              <Key className="w-4 h-4" />
              <span>Generate Enrollment Token</span>
            </button>
          </div>
        </div>

        {controlFeedback && (
          <div
            role="status"
            className={`px-4 py-2.5 rounded-xl border text-xs flex items-center justify-between ${
              controlFeedback.type === "success"
                ? "bg-emerald-950/50 border-emerald-800/70 text-emerald-300"
                : "bg-red-950/50 border-red-800/70 text-red-300"
            }`}
          >
            <span>{controlFeedback.message}</span>
            <button onClick={() => setControlFeedback(null)} className="text-[11px] underline ml-4 opacity-80 hover:opacity-100">
              Dismiss
            </button>
          </div>
        )}

        {/* Sensor Table */}
        <div className="rounded-2xl soc-glass-panel overflow-x-auto shadow-sm">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-white/[0.04] border-b border-white/[0.08] text-slate-400 font-semibold uppercase tracking-wider">
                <th className="py-3 px-4">Sensor</th>
                <th className="py-3 px-4">Monitoring Status</th>
                <th className="py-3 px-4">Connection Status</th>
                <th className="py-3 px-4">Capabilities</th>
                <th className="py-3 px-4">Last Heartbeat</th>
                <th className="py-3 px-4">Last Telemetry</th>
                <th className="py-3 px-4 text-right">Controls &amp; Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {sensors.length > 0 ? (
                sensors.map((sensor) => {
                  let caps: any = {};
                  try {
                    caps = JSON.parse(sensor.capabilities || "{}");
                  } catch {}

                  const localState = localStates[sensor.id];
                  const monStatus: MonitoringState =
                    localState?.isLocalHost && localState.monitoringStatus
                      ? localState.monitoringStatus
                      : (sensor.monitoring_status as MonitoringState) || "Stopped";
                  const monDetail = localState?.isLocalHost
                    ? localState.detail
                    : sensor.monitoring_status_detail || "User-controlled (manual start)";
                  const isBusy = busySensorId === sensor.id;
                  const canControlLocally = Boolean(localState?.reachable && localState?.isLocalHost);
                  const isEnrolled = sensor.status !== "Pending enrollment" && sensor.status !== "Revoked";

                  return (
                    <tr key={sensor.id} className="hover:bg-white/[0.03] transition-colors">
                      <td className="py-3 px-4 font-semibold text-slate-200">
                        <div className="flex items-center gap-2">
                          <span>{sensor.name}</span>
                          <span className="text-[10px] font-normal text-slate-400">({sensor.os_type} v{sensor.version})</span>
                        </div>
                        <div className="mt-1 flex items-center gap-1.5 text-[10px] font-normal">
                          {canControlLocally ? (
                            <span className="inline-flex items-center gap-1 text-sky-300">
                              <Monitor className="w-3 h-3" /> Local host controller ready{localState?.pid ? ` (PID ${localState.pid})` : ""}
                            </span>
                          ) : localState?.reachable && !localState.isLocalHost ? (
                            <span className="inline-flex items-center gap-1 text-slate-400">
                              <Globe className="w-3 h-3" /> Remote endpoint (manage on host CLI)
                            </span>
                          ) : isEnrolled ? (
                            <span className="inline-flex items-center gap-1 text-amber-300/90">
                              <Monitor className="w-3 h-3" /> Local controller offline (port 7432) or remote host
                            </span>
                          ) : null}
                        </div>
                        {sensor.update_available && sensor.status !== "Revoked" && (
                          <span className="mt-1 inline-block px-1.5 py-0.5 rounded bg-amber-950/60 border border-amber-700/60 text-amber-300 text-[9px]">Update available</span>
                        )}
                        {sensor.error_message && (
                          <div className="text-[11px] text-red-400 flex items-center gap-1 mt-0.5 font-normal">
                            <AlertTriangle className="w-3 h-3" />
                            <span>{sensor.error_message}</span>
                            <button
                              onClick={() => {
                                setSelectedError(sensor.error_message);
                                setExplainOpen(true);
                              }}
                              className="underline text-sky-300 text-[10px] ml-1"
                            >
                              Explain Error
                            </button>
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-semibold inline-block ${
                            monStatus === "Running"
                              ? "bg-emerald-950 text-emerald-300 border border-emerald-700/60"
                              : monStatus === "Error"
                              ? "bg-red-950 text-red-300 border border-red-800/60"
                              : "bg-slate-800 text-slate-300 border border-slate-700"
                          }`}
                        >
                          {monStatus}
                        </span>
                        <div className="text-[10px] text-slate-400 mt-1 max-w-[200px] truncate" title={monDetail}>
                          {monDetail}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                            sensor.status === "Online"
                              ? "bg-emerald-950 text-emerald-400 border border-emerald-800/50"
                              : sensor.status === "Stale"
                              ? "bg-amber-950 text-amber-300 border border-amber-700/60"
                              : sensor.status === "Pending enrollment"
                              ? "bg-cyan-950 text-sky-300 border border-cyan-800/50"
                              : sensor.status === "Revoked"
                              ? "bg-red-950 text-red-400 border border-red-800/50"
                              : "bg-slate-800 text-slate-400"
                          }`}
                        >
                          {sensor.status}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-[11px] text-slate-400">
                        <div className="flex flex-wrap gap-1">
                          {Object.entries(caps).map(([k, v]) => (
                            <span key={k} className={`px-1.5 py-0.5 rounded border text-[10px] ${String(v).toLowerCase().includes("requires") ? "bg-amber-950/40 border-amber-800/60 text-amber-300" : "bg-slate-900 border-slate-800 text-slate-300"}`}>
                              {k}: {String(v)}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-400">
                        {formatLocalTime(sensor.last_heartbeat)}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-400">
                        {formatLocalTime(sensor.last_telemetry_at)}
                      </td>
                      <td className="py-3 px-4 text-right space-x-1.5 whitespace-nowrap">
                        {isEnrolled && (
                          <>
                            <button
                              type="button"
                              disabled={isBusy || monStatus === "Running" || (localState?.reachable && !localState.isLocalHost)}
                              onClick={() => handleMonitoringAction(sensor, "start")}
                              className="px-2 py-1 rounded bg-emerald-950/60 border border-emerald-700/60 hover:bg-emerald-900/70 text-emerald-300 text-[11px] inline-flex items-center gap-1 disabled:opacity-40 disabled:cursor-not-allowed"
                            >
                              <Play className="w-3 h-3" /> {isBusy ? "Working..." : "Start Monitoring"}
                            </button>
                            <button
                              type="button"
                              disabled={isBusy || monStatus !== "Running" || (localState?.reachable && !localState.isLocalHost)}
                              onClick={() => handleMonitoringAction(sensor, "stop")}
                              className="px-2 py-1 rounded bg-amber-950/60 border border-amber-700/60 hover:bg-amber-900/70 text-amber-200 text-[11px] inline-flex items-center gap-1 disabled:opacity-40 disabled:cursor-not-allowed"
                            >
                              <Square className="w-3 h-3" /> Stop Monitoring
                            </button>
                          </>
                        )}
                        <button
                          onClick={() => setSelectedSensor(sensor)}
                          className="px-2 py-1 rounded bg-white/[0.04] border border-white/[0.09] hover:border-cyan-700 text-sky-300 text-[11px] inline-flex items-center gap-1"
                        >
                          <Sliders className="w-3 h-3" /> Posture &amp; Config
                        </button>
                        {sensor.status !== "Revoked" && (
                          <button
                            onClick={() => handleRevoke(sensor.id, sensor.name)}
                            className="px-2 py-1 rounded bg-white/[0.04] border border-white/[0.09] hover:border-red-800 text-red-400 hover:bg-red-950/40 text-[11px] transition-colors"
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500 text-xs">
                    {loading ? "Loading sensors..." : "No sensors enrolled yet."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Installation Instructions Box */}
        <div className="p-5 rounded-2xl soc-glass-panel space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Terminal className="w-4 h-4 text-sky-300" />
            <span>Endpoint Sensor Quick Deployment Guide (Windows &amp; Linux)</span>
          </div>
          <p className="text-xs text-slate-400">
            Sentinel SOC includes an actual Python-based cross-platform sensor. The sensor initiates outbound HTTPS connections to Sentinel SOC—no open inbound ports required on routers.
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs pt-1">
            <div className="p-3 rounded-lg bg-white/[0.03] border border-white/[0.08] space-y-2">
              <span className="font-semibold text-sky-300">Linux / Ubuntu / Debian</span>
              <pre className="p-2.5 rounded bg-slate-900 text-slate-200 overflow-x-auto text-[11px] font-mono leading-relaxed">
{`# 1. Enter sensor directory
cd sensor

# 2. Install lightweight dependencies
pip install -r requirements.txt

# 3. Enroll & start sensor daemon
python install.py --enroll <YOUR_TOKEN> --server ${serverBase}
python install.py --setup-service`}
              </pre>
            </div>

            <div className="p-3 rounded-lg bg-white/[0.03] border border-white/[0.08] space-y-2">
              <span className="font-semibold text-sky-300">Windows 11 (User-Controlled, Zero Auto-Start)</span>
              <pre className="p-2.5 rounded bg-slate-900 text-slate-200 overflow-x-auto text-[11px] font-mono leading-relaxed">
{`# 1. Open PowerShell as standard user
cd sensor
pip install -r requirements.txt

# 2. Install & pair cleanly under %LOCALAPPDATA%\\SentinelSensor (no logon task)
python install.py --install-user --enroll <YOUR_TOKEN> --server ${serverBase}

# 3. Explicitly control monitoring or enable browser dashboard controls:
python install.py --start        # Start monitoring manually
python install.py --stop         # Stop monitoring gracefully
python install.py --controller   # Idle localhost controller (port 7432) for UI buttons
python install.py --uninstall    # Remove all sensor files cleanly`}
              </pre>
            </div>
          </div>
        </div>

        {/* Modal: Generate Token */}
        {tokenModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
            <div className="w-full max-w-lg rounded-2xl soc-glass-panel p-6 shadow-2xl">
              <h2 className="text-base font-semibold text-slate-100 mb-1">Generate Sensor Enrollment Token</h2>
              <p className="text-xs text-slate-400 mb-4">
                Tokens are tenant-bound, single-use, and expire automatically after 48 hours.
              </p>

              {!generatedToken ? (
                <form onSubmit={handleGenerateToken} className="space-y-4 text-xs">
                  <div>
                    <label className="block text-slate-300 font-medium mb-1">Sensor Identifier Name</label>
                    <input
                      type="text"
                      required
                      value={sensorName}
                      onChange={(e) => setSensorName(e.target.value)}
                      placeholder="e.g. prod-app-server01"
                      className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-300 font-medium mb-1">Target Operating System</label>
                    <select
                      value={sensorOs}
                      onChange={(e) => setSensorOs(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
                    >
                      <option value="Windows">Windows 11 (User-Level Task)</option>
                      <option value="Linux">Linux (Future Adapter)</option>
                      <option value="macOS">macOS (Future Adapter)</option>
                    </select>
                  </div>
                  <div className="flex justify-end gap-3 pt-2">
                    <button
                      type="button"
                      onClick={() => setTokenModalOpen(false)}
                      className="px-4 py-2 rounded-lg border border-slate-800 text-slate-400 hover:bg-slate-900"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold hover:bg-cyan-400"
                    >
                      Generate Secure Token
                    </button>
                  </div>
                </form>
              ) : (
                <div className="space-y-4 text-xs">
                  <div className="p-3 rounded-lg bg-cyan-950/40 border border-cyan-800/50 space-y-2">
                    <div className="font-semibold text-sky-300">Single-Use Enrollment Token Generated:</div>
                    <div className="flex items-center justify-between p-2 rounded bg-white/[0.03] border border-white/[0.08] font-mono text-[11px] text-slate-200">
                      <span className="truncate mr-2">{generatedToken}</span>
                      <button
                        onClick={() => copyToClipboard(generatedToken)}
                        className="text-sky-300 hover:text-sky-300 p-1 flex-shrink-0"
                      >
                        {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>

                  <div>
                    <label className="block font-medium text-slate-300 mb-1">Run on target host at standard user level:</label>
                    <div className="p-2.5 rounded bg-white/[0.04] border border-white/[0.09] font-mono text-[11px] text-sky-300 break-all select-all">
                      python install.py --install-user --enroll {generatedToken} --server {window.location.origin.replace(":3000", ":8000")}
                    </div>
                  </div>

                  <div className="flex justify-end pt-2">
                    <button
                      onClick={() => setTokenModalOpen(false)}
                      className="px-4 py-2 rounded-lg bg-slate-800 text-slate-200 hover:bg-slate-700 font-semibold"
                    >
                      Done
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        <ExplainErrorModal
          isOpen={explainOpen}
          onClose={() => setExplainOpen(false)}
          errorMessage={selectedError}
          moduleName="Sensor Management"
          errorCode="ERR_SENSOR_DIAGNOSTIC"
        />

        {selectedSensor && (
          <SensorPostureDrawer
            sensor={selectedSensor}
            onClose={() => setSelectedSensor(null)}
            onUpdated={loadSensors}
          />
        )}
      </div>
    </AppShell>
  );
}
