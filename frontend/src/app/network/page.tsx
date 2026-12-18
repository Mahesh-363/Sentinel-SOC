"use client";

import React, { useState, useEffect, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { AppShell } from "../../components/layout/AppShell";
import { fetchApi } from "../../lib/api";
import { formatLocalDateTime } from "../../lib/date";
import { InternetExposureCard } from "../../components/network/InternetExposureCard";
import { ScanConsentModal } from "../../components/network/ScanConsentModal";
import { DeviceDetailDrawer } from "../../components/network/DeviceDetailDrawer";
import {
  Network,
  Plus,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  Server,
  Router,
  Laptop,
  Radio,
  CheckCircle2,
  GitBranch,
  Layers,
  Loader2,
  ArrowRight,
  Scan,
  Eye,
  Ban,
} from "lucide-react";

function NetworkContent() {
  const searchParams = useSearchParams();
  const [subnets, setSubnets] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [coverage, setCoverage] = useState<any>(null);
  const [topology, setTopology] = useState<any>(null);
  const [integrations, setIntegrations] = useState<any[]>([]);
  const [internetStatus, setInternetStatus] = useState<any[]>([]);
  const [consents, setConsents] = useState<any[]>([]);
  const [scans, setScans] = useState<any[]>([]);
  const [sensors, setSensors] = useState<any[]>([]);
  const [exposureFindings, setExposureFindings] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  // Modals & Drawers
  const [subnetModalOpen, setSubnetModalOpen] = useState(false);
  const [integrationModalOpen, setIntegrationModalOpen] = useState(false);
  const [scanModalOpen, setScanModalOpen] = useState(false);
  const [selectedDevice, setSelectedDevice] = useState<any | null>(null);

  // Subnet form
  const [name, setName] = useState("");
  const [cidr, setCidr] = useState("");
  const [netType, setNetType] = useState("Home Office");

  // Gateway Integration form
  const [integType, setIntegType] = useState("PFSENSE");
  const [integName, setIntegName] = useState("");
  const [integHost, setIntegHost] = useState("192.168.1.1");
  const [integPort, setIntegPort] = useState(443);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<"inventory" | "scans" | "topology" | "integrations">("inventory");

  const loadData = async () => {
    try {
      const [subs, devs, cov, topo, integs, inet, cons, scanRuns, sensList, fndList] = await Promise.all([
        fetchApi("/network/subnets"),
        fetchApi("/network/devices"),
        fetchApi("/network/coverage"),
        fetchApi("/network/topology"),
        fetchApi("/network/integrations"),
        fetchApi("/network/internet-status").catch(() => []),
        fetchApi("/network/scan-consents").catch(() => []),
        fetchApi("/network/scans").catch(() => []),
        fetchApi("/sensors").catch(() => []),
        fetchApi("/posture/findings").catch(() => []),
      ]);
      setSubnets(subs || []);
      setDevices(devs || []);
      setCoverage(cov || null);
      setTopology(topo || null);
      setIntegrations(integs || []);
      setInternetStatus(inet || []);
      setConsents(cons || []);
      setScans(scanRuns || []);
      setSensors(sensList || []);
      setExposureFindings((fndList || []).filter((f: any) => f.category === "network_scan"));
      setSelectedDevice((prev: any) => {
        if (!prev) return null;
        return (devs || []).find((d: any) => d.id === prev.id) || prev;
      });
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (searchParams.get("action") === "scan") {
      setScanModalOpen(true);
    }
  }, [searchParams]);

  const handleCreateSubnet = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await fetchApi("/network/subnets", {
        method: "POST",
        body: JSON.stringify({ name, cidr, network_type: netType }),
      });
      setSubnetModalOpen(false);
      setName("");
      setCidr("");
      loadData();
    } catch (err: any) {
      alert(`Failed to add subnet: ${err.message}`);
    }
  };

  const handleCreateIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await fetchApi("/network/integrations", {
        method: "POST",
        body: JSON.stringify({
          integration_type: integType,
          name: integName || `${integType} Edge`,
          target_host: integHost,
          port: Number(integPort),
          is_enabled: true,
        }),
      });
      setIntegrationModalOpen(false);
      setIntegName("");
      loadData();
    } catch (err: any) {
      alert(`Failed to add gateway integration: ${err.message}`);
    }
  };

  const handleSyncIntegration = async (id: string) => {
    setSyncingId(id);
    setBannerMsg(null);
    try {
      const res = await fetchApi(`/network/integrations/${id}/sync`, { method: "POST" });
      setBannerMsg(res.message || "Gateway configuration verified.");
      loadData();
    } catch (err: any) {
      alert(`Sync failed: ${err.message}`);
    } finally {
      setSyncingId(null);
    }
  };

  const handleTrustQuick = async (dev: any) => {
    const nextTrust = dev.is_trusted || dev.is_authorized ? "Untrusted" : "Trusted";
    try {
      await fetchApi(`/network/devices/${dev.id}`, {
        method: "PATCH",
        body: JSON.stringify({ trust_status: nextTrust }),
      });
      loadData();
    } catch (err: any) {
      alert(`Error updating device trust: ${err.message}`);
    }
  };

  const handleRevokeConsent = async (consentId: string) => {
    try {
      await fetchApi(`/network/scan-consents/${consentId}/revoke`, { method: "POST" });
      setBannerMsg("Scan authorization revoked immediately.");
      loadData();
    } catch (err: any) {
      alert(`Failed to revoke consent: ${err.message}`);
    }
  };

  const suggestedCidrs = Array.from(
    new Set([
      ...internetStatus.map((i) => i.subnet_cidr).filter(Boolean),
      ...subnets.map((s) => s.cidr).filter(Boolean),
    ])
  );

  const parsePorts = (raw?: string | null): Array<{ port: number; service: string }> => {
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
      <div className="space-y-6 max-w-7xl mx-auto">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center gap-2">
              <Network className="w-5 h-5 text-sky-300" />
              Network Intelligence &amp; Topology
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              Authorized LAN inventory, Wi-Fi/ISP edge visibility, consented port exposure scans, and observed vs. inferred topology.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <button
              onClick={loadData}
              className="p-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-300 hover:text-sky-300"
              title="Refresh network tables"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              onClick={() => setScanModalOpen(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold"
            >
              <Scan className="w-3.5 h-3.5" />
              <span>Authorize &amp; Scan LAN</span>
            </button>
            <button
              onClick={() => setIntegrationModalOpen(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700"
            >
              <Router className="w-3.5 h-3.5 text-sky-300" />
              <span>Connect Gateway</span>
            </button>
            <button
              onClick={() => setSubnetModalOpen(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 text-xs font-semibold"
            >
              <Plus className="w-4 h-4" />
              <span>Define Authorized Subnet</span>
            </button>
          </div>
        </div>

        {bannerMsg && (
          <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-900/50 text-emerald-300 text-xs flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
              <span>{bannerMsg}</span>
            </div>
            <button onClick={() => setBannerMsg(null)} className="text-slate-400 hover:text-slate-200 text-[11px]">
              Dismiss
            </button>
          </div>
        )}

        {/* Network & Sensor Visibility Coverage Metrics */}
        {coverage && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-2xl soc-glass-panel flex items-center gap-3.5">
              <div className="p-2.5 rounded-lg bg-cyan-500/10 text-sky-300">
                <Network className="w-5 h-5" />
              </div>
              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Subnet Coverage</div>
                <div className="text-lg font-bold font-mono text-slate-100">{coverage.subnet_coverage_percent}%</div>
                <div className="text-[10px] text-slate-400">
                  {coverage.monitored_subnets} of {coverage.total_subnets} subnets monitored
                </div>
              </div>
            </div>

            <div className="p-4 rounded-2xl soc-glass-panel flex items-center gap-3.5">
              <div className="p-2.5 rounded-lg bg-purple-500/10 text-purple-400">
                <Radio className="w-5 h-5" />
              </div>
              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Sensor Coverage</div>
                <div className="text-lg font-bold font-mono text-slate-100">{coverage.device_sensor_coverage_percent}%</div>
                <div className="text-[10px] text-slate-400">
                  {coverage.monitored_devices_count} active agents / {coverage.total_devices} devices
                </div>
              </div>
            </div>

            <div className="p-4 rounded-2xl soc-glass-panel flex items-center gap-3.5">
              <div className="p-2.5 rounded-lg bg-emerald-500/10 text-emerald-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Authorized Devices</div>
                <div className="text-lg font-bold font-mono text-emerald-400">{coverage.authorized_devices_count}</div>
                <div className="text-[10px] text-slate-400">Trusted / approved inventory</div>
              </div>
            </div>

            <div className="p-4 rounded-2xl soc-glass-panel flex items-center gap-3.5">
              <div className="p-2.5 rounded-lg bg-red-500/10 text-red-400">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <div>
                <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Unverified / Rogue</div>
                <div className="text-lg font-bold font-mono text-red-400">{coverage.unauthorized_devices_count}</div>
                <div className="text-[10px] text-slate-400">Pending analyst trust review</div>
              </div>
            </div>
          </div>
        )}

        {/* M04 Internet Edge & Wireless Context */}
        <InternetExposureCard items={internetStatus} />

        {/* View Selection Tabs */}
        <div className="flex flex-wrap border-b border-white/[0.08] text-xs font-semibold gap-6">
          <button
            onClick={() => setActiveTab("inventory")}
            className={`pb-3 border-b-2 transition-colors flex items-center gap-2 ${
              activeTab === "inventory"
                ? "border-cyan-400 text-sky-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Server className="w-4 h-4" />
            <span>Device Inventory &amp; Subnets ({devices.length})</span>
          </button>
          <button
            onClick={() => setActiveTab("scans")}
            className={`pb-3 border-b-2 transition-colors flex items-center gap-2 ${
              activeTab === "scans"
                ? "border-cyan-400 text-sky-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Scan className="w-4 h-4" />
            <span>Consents, Scans &amp; Exposures ({scans.length})</span>
          </button>
          <button
            onClick={() => setActiveTab("topology")}
            className={`pb-3 border-b-2 transition-colors flex items-center gap-2 ${
              activeTab === "topology"
                ? "border-cyan-400 text-sky-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <GitBranch className="w-4 h-4" />
            <span>Interactive Topology Graph</span>
          </button>
          <button
            onClick={() => setActiveTab("integrations")}
            className={`pb-3 border-b-2 transition-colors flex items-center gap-2 ${
              activeTab === "integrations"
                ? "border-cyan-400 text-sky-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Router className="w-4 h-4" />
            <span>Router &amp; Gateway Adapters ({integrations.length})</span>
          </button>
        </div>

        {/* TAB 1: Inventory View */}
        {activeTab === "inventory" && (
          <div className="space-y-6">
            <div>
              <h2 className="text-sm font-semibold text-slate-200 mb-3 flex items-center gap-2">
                <Layers className="w-4 h-4 text-sky-300" />
                Authorized CIDR Subnets ({subnets.length})
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {subnets.map((sub) => (
                  <div key={sub.id} className="p-4 rounded-2xl soc-glass-panel shadow-sm space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-200">{sub.name}</span>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-cyan-950 text-sky-300 border border-cyan-800/40">
                        {sub.network_type}
                      </span>
                    </div>
                    <div className="text-lg font-mono text-sky-300 font-bold">{sub.cidr}</div>
                    <div className="text-[11px] text-slate-400 flex items-center justify-between gap-1.5 pt-1 border-t border-slate-800/60">
                      <span className="flex items-center gap-1">
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                        {sub.observation_source}
                      </span>
                      {sub.gateway_ip && <span className="font-mono text-[10px]">GW {sub.gateway_ip}</span>}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-2xl soc-glass-panel overflow-hidden shadow-sm">
              <div className="p-4 border-b border-white/[0.08] flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-slate-200">Discovered Network Devices &amp; Neighbors</h2>
                  <p className="text-[11px] text-slate-400">
                    MAC-deduplicated LAN inventory enriched with offline IEEE OUI lookups, mDNS/SSDP, and safe port exposure telemetry.
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-400">{devices.length} Devices Discovered</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="bg-white/[0.04] border-b border-white/[0.08] text-slate-400 font-semibold uppercase tracking-wider">
                      <th className="py-3 px-4">Device IP</th>
                      <th className="py-3 px-4">MAC / Privacy</th>
                      <th className="py-3 px-4">Hostname / OUI Vendor</th>
                      <th className="py-3 px-4">Type &amp; Confidence</th>
                      <th className="py-3 px-4">Open Ports</th>
                      <th className="py-3 px-4">Trust Status</th>
                      <th className="py-3 px-4">Last Observed</th>
                      <th className="py-3 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {devices.length > 0 ? (
                      devices.map((dev) => {
                        const ports = parsePorts(dev.open_ports_json);
                        const trust = dev.trust_status || (dev.is_trusted ? "Trusted" : "Unknown");
                        return (
                          <tr key={dev.id} className="hover:bg-white/[0.03] transition-colors">
                            <td className="py-3 px-4 font-mono font-medium text-sky-300">
                              <div className="flex items-center gap-2">
                                <span
                                  className={`w-2 h-2 rounded-full ${
                                    dev.is_online ? "bg-emerald-400" : "bg-slate-600"
                                  }`}
                                  title={dev.is_online ? "Online" : "Offline"}
                                />
                                <span>{dev.ip_address}</span>
                              </div>
                            </td>
                            <td className="py-3 px-4 font-mono text-[11px] text-slate-300">
                              <div>{dev.mac_address || "Unknown"}</div>
                              {dev.mac_is_randomized && (
                                <span className="inline-block mt-0.5 px-1.5 py-0.2 rounded text-[9px] bg-amber-950 text-amber-300 border border-amber-800/60">
                                  Randomized Private MAC
                                </span>
                              )}
                            </td>
                            <td className="py-3 px-4 text-slate-200">
                              <div className="font-medium">{dev.hostname || dev.dhcp_hostname || dev.dns_name || "Unresolved Host"}</div>
                              <div className="text-[11px] text-slate-400">
                                {dev.mac_is_randomized ? "Hidden (Private MAC)" : dev.vendor || "OUI Unknown"}
                              </div>
                            </td>
                            <td className="py-3 px-4 text-slate-300">
                              <div>{dev.device_type}</div>
                              <div className="text-[10px] font-mono text-sky-300">
                                {dev.device_confidence ?? 30}% confidence &bull; {dev.discovery_method || "ARP"}
                              </div>
                            </td>
                            <td className="py-3 px-4 font-mono text-[10px] text-slate-300">
                              {ports.length > 0 ? (
                                <span>{ports.map((p) => p.port).slice(0, 4).join(", ")}{ports.length > 4 ? "…" : ""}</span>
                              ) : (
                                <span className="text-slate-500">None scanned</span>
                              )}
                            </td>
                            <td className="py-3 px-4">
                              {trust === "Trusted" || dev.is_authorized ? (
                                <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-950 text-emerald-400 border border-emerald-800/50">
                                  Trusted
                                </span>
                              ) : trust === "Untrusted" ? (
                                <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-red-950 text-red-400 border border-red-800/50">
                                  Untrusted
                                </span>
                              ) : (
                                <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-amber-950 text-amber-300 border border-amber-800/50">
                                  Unknown (Alert)
                                </span>
                              )}
                            </td>
                            <td className="py-3 px-4 text-slate-400 font-mono text-[11px]">
                              {formatLocalDateTime(dev.last_seen)}
                            </td>
                            <td className="py-3 px-4 text-right space-x-1.5 whitespace-nowrap">
                              <button
                                onClick={() => setSelectedDevice(dev)}
                                className="px-2 py-1 rounded text-[11px] font-medium bg-white/[0.04] border border-white/10 text-slate-300 hover:text-sky-300 inline-flex items-center gap-1"
                              >
                                <Eye className="w-3 h-3" />
                                <span>Inspect</span>
                              </button>
                              <button
                                onClick={() => handleTrustQuick(dev)}
                                className={`px-2 py-1 rounded text-[11px] font-medium border transition-colors ${
                                  dev.is_trusted || dev.is_authorized
                                    ? "bg-slate-900 border-slate-800 text-slate-400 hover:text-red-400"
                                    : "bg-emerald-950/80 border-emerald-800 text-emerald-300 hover:bg-emerald-900"
                                }`}
                              >
                                {dev.is_trusted || dev.is_authorized ? "Untrust" : "Trust"}
                              </button>
                            </td>
                          </tr>
                        );
                      })
                    ) : (
                      <tr>
                        <td colSpan={8} className="py-8 text-center text-slate-400 text-xs">
                          {loading ? "Discovering devices..." : "No devices recorded in network table."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: Consents, Scans & Exposure Findings */}
        {activeTab === "scans" && (
          <div className="space-y-6">
            <div className="rounded-2xl soc-glass-panel overflow-hidden">
              <div className="p-4 border-b border-white/[0.08] flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-slate-200">Explicit Scan Consents &amp; Scope Guardrails</h2>
                  <p className="text-[11px] text-slate-400">Audit-logged authorizations governing active RFC1918 scans.</p>
                </div>
                <button
                  onClick={() => setScanModalOpen(true)}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400"
                >
                  New Authorized Scan
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="bg-white/[0.04] border-b border-white/[0.08] text-slate-400 uppercase tracking-wider">
                      <th className="py-2.5 px-4">CIDR Scope</th>
                      <th className="py-2.5 px-4">Consented By</th>
                      <th className="py-2.5 px-4">Purpose</th>
                      <th className="py-2.5 px-4">Rate Cap</th>
                      <th className="py-2.5 px-4">Status</th>
                      <th className="py-2.5 px-4 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {consents.map((c) => (
                      <tr key={c.id}>
                        <td className="py-2.5 px-4 font-mono text-sky-300 font-semibold">{c.cidr}</td>
                        <td className="py-2.5 px-4 text-slate-300">{c.consented_by_email || "Authorized Owner"}</td>
                        <td className="py-2.5 px-4 text-slate-400">{c.purpose}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-300">{c.rate_limit_hosts_per_sec} hosts/s</td>
                        <td className="py-2.5 px-4">
                          {c.is_active ? (
                            <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800/50 text-[10px]">
                              Active
                            </span>
                          ) : (
                            <span className="px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-700 text-[10px]">
                              Revoked
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          {c.is_active && (
                            <button
                              onClick={() => handleRevokeConsent(c.id)}
                              className="px-2 py-1 rounded bg-red-950/70 border border-red-800 text-red-300 hover:bg-red-900/60 text-[10px] inline-flex items-center gap-1"
                            >
                              <Ban className="w-3 h-3" />
                              <span>Revoke</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                    {consents.length === 0 && (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-400">
                          No scan consents recorded yet. Click &quot;Authorize &amp; Scan LAN&quot; to consent to a private subnet.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-2xl soc-glass-panel overflow-hidden">
                <div className="p-4 border-b border-white/[0.08]">
                  <h3 className="text-sm font-semibold text-slate-200">Scan Run History ({scans.length})</h3>
                </div>
                <div className="divide-y divide-white/[0.06] text-xs">
                  {scans.map((sr) => (
                    <div key={sr.id} className="p-3.5 flex items-center justify-between gap-2">
                      <div>
                        <div className="font-mono text-sky-300 font-semibold">{sr.target_cidr}</div>
                        <div className="text-[11px] text-slate-400">
                          {sr.scan_mode} &bull; {sr.rate_limit_applied} hosts/s &bull; {formatLocalDateTime(sr.created_at)}
                        </div>
                      </div>
                      <div className="text-right">
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-white/[0.04] border border-white/10 text-slate-200">
                          {sr.status}
                        </span>
                        <div className="text-[10px] text-slate-400 mt-1">
                          {sr.hosts_alive_count} alive &bull; {sr.findings_count} exposures
                        </div>
                      </div>
                    </div>
                  ))}
                  {scans.length === 0 && (
                    <div className="p-6 text-center text-slate-400">No network scan runs recorded yet.</div>
                  )}
                </div>
              </div>

              <div className="rounded-2xl soc-glass-panel overflow-hidden">
                <div className="p-4 border-b border-white/[0.08]">
                  <h3 className="text-sm font-semibold text-slate-200">LAN Exposure Findings ({exposureFindings.length})</h3>
                </div>
                <div className="divide-y divide-white/[0.06] text-xs">
                  {exposureFindings.map((f) => (
                    <div key={f.id} className="p-3.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-100">{f.title}</span>
                        <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-amber-950 text-amber-300 border border-amber-800/60">
                          {f.severity}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400">{f.description}</div>
                      {f.recommendation && (
                        <div className="text-[11px] text-emerald-300/90">Remediation: {f.recommendation}</div>
                      )}
                    </div>
                  ))}
                  {exposureFindings.length === 0 && (
                    <div className="p-6 text-center text-slate-400">No network exposure findings recorded yet.</div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: Topology Graph View */}
        {activeTab === "topology" && (
          <div className="space-y-4">
            <div className="p-4 rounded-2xl soc-glass-panel flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs">
              <div className="space-y-1">
                <span className="font-semibold text-slate-200">Topological Observation Architecture:</span>
                <p className="text-slate-400">
                  Sentinel SOC strictly separates <strong className="text-sky-300">OBSERVED</strong> direct connections (verified via host agent socket inspection or active ARP probes) from <strong className="text-amber-400">INFERRED</strong> topology (gateway routing assumptions).
                </p>
              </div>
              <div className="flex items-center gap-4 text-[11px]">
                <div className="flex items-center gap-1.5">
                  <div className="w-4 h-0.5 bg-cyan-400" />
                  <span className="text-slate-300 font-semibold">OBSERVED ({topology?.observed_links || 0})</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="w-4 h-0.5 border-t border-dashed border-amber-400" />
                  <span className="text-slate-300 font-semibold">INFERRED ({topology?.inferred_links || 0})</span>
                </div>
              </div>
            </div>

            <div className="p-6 rounded-xl soc-glass-panel min-h-[400px]">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div className="space-y-4">
                  <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider border-b border-white/[0.08] pb-2">
                    Gateway &amp; Edge
                  </h3>
                  {topology?.nodes?.filter((n: any) => n.node_type === "GATEWAY").map((n: any) => (
                    <div key={n.id} className="p-4 rounded-xl bg-slate-900 border-2 border-cyan-500/60 shadow-lg text-xs space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-sky-300 flex items-center gap-1.5">
                          <Router className="w-4 h-4 text-sky-300" />
                          {n.label}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800">
                          {n.status}
                        </span>
                      </div>
                      <div className="font-mono text-slate-400">{n.ip_address}</div>
                    </div>
                  ))}
                </div>

                <div className="space-y-4">
                  <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider border-b border-white/[0.08] pb-2">
                    Routed Subnet Segments
                  </h3>
                  {topology?.nodes?.filter((n: any) => n.node_type === "SUBNET").map((n: any) => (
                    <div key={n.id} className="p-4 rounded-xl bg-slate-900/90 border border-slate-800 text-xs space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-slate-200 flex items-center gap-1.5">
                          <Layers className="w-4 h-4 text-purple-400" />
                          {n.label}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">Segment</span>
                      </div>
                      <div className="font-mono text-sky-300">{n.ip_address}</div>
                      <div className="text-[10px] text-amber-400 flex items-center gap-1 pt-1 border-t border-slate-800">
                        <ArrowRight className="w-3 h-3" /> Routed subnet association
                      </div>
                    </div>
                  ))}
                </div>

                <div className="space-y-4">
                  <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider border-b border-white/[0.08] pb-2">
                    Enrolled Endpoints &amp; Neighbors
                  </h3>
                  <div className="space-y-3 max-h-[500px] overflow-y-auto pr-1">
                    {topology?.nodes?.filter((n: any) => n.node_type === "ASSET" || n.node_type === "DEVICE").map((n: any) => (
                      <div
                        key={n.id}
                        className={`p-3 rounded-lg bg-slate-900/80 border text-xs space-y-1 ${
                          n.is_monitored
                            ? "border-cyan-800/80 hover:border-cyan-500"
                            : "border-slate-800 hover:border-slate-700"
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-medium text-slate-200 flex items-center gap-1.5">
                            {n.node_type === "ASSET" ? <Laptop className="w-3.5 h-3.5 text-sky-300" /> : <Server className="w-3.5 h-3.5 text-slate-500" />}
                            {n.label}
                          </span>
                          <span
                            className={`text-[9px] px-1.5 py-0.5 rounded font-semibold ${
                              n.is_monitored
                                ? "bg-cyan-950 text-sky-300 border border-cyan-800"
                                : "bg-slate-800 text-slate-300"
                            }`}
                          >
                            {n.is_monitored ? "AGENT OBSERVED" : n.status}
                          </span>
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 flex justify-between">
                          <span>{n.ip_address}</span>
                          <span>{n.mac_address || "MAC Unknown"}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 4: Integrations View */}
        {activeTab === "integrations" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                  <Router className="w-4 h-4 text-sky-300" />
                  Router &amp; Gateway Integration Adapters
                </h2>
                <p className="text-xs text-slate-400">
                  Register pfSense, OPNsense, UniFi, or OpenWrt gateway endpoints cleanly alongside local Windows sensor LAN scans.
                </p>
              </div>
              <button
                onClick={() => setIntegrationModalOpen(true)}
                className="px-3 py-1.5 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 flex items-center gap-1.5"
              >
                <Plus className="w-4 h-4" />
                <span>Add Router Connection</span>
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {integrations.map((integ) => (
                <div key={integ.id} className="p-5 rounded-2xl soc-glass-panel space-y-4 text-xs">
                  <div className="flex items-center justify-between">
                    <div>
                      <h3 className="font-bold text-slate-100 text-sm">{integ.name}</h3>
                      <div className="text-[11px] text-sky-300 font-mono mt-0.5">{integ.integration_type}</div>
                    </div>
                    <span
                      className={`text-[10px] px-2 py-0.5 rounded font-mono ${
                        integ.status === "CONNECTED"
                          ? "bg-emerald-950 text-emerald-300 border border-emerald-800"
                          : "bg-slate-900 text-slate-400 border border-slate-800"
                      }`}
                    >
                      {integ.status}
                    </span>
                  </div>

                  <div className="space-y-1.5 text-slate-400 text-[11px]">
                    <div>Endpoint URL: <span className="font-mono text-slate-200">{integ.endpoint_url || "Configured"}</span></div>
                    <div>Last Checked: <span className="text-slate-300">{formatLocalDateTime(integ.last_sync_at)}</span></div>
                  </div>

                  <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-2">
                    <span className="text-[10px] text-slate-500">
                      {integ.is_demo ? "Demo sample adapter active" : "Real mode: zero fabricated neighbors"}
                    </span>
                    <button
                      onClick={() => handleSyncIntegration(integ.id)}
                      disabled={syncingId === integ.id}
                      className="px-3 py-1.5 rounded-lg bg-sky-400/10 border border-sky-300/25 hover:bg-cyan-900/60 text-sky-300 font-semibold text-xs flex items-center gap-1.5 transition-colors disabled:opacity-50 shrink-0"
                    >
                      {syncingId === integ.id ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
                      <span>Verify &amp; Sync</span>
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Modal: Define Subnet */}
        {subnetModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
            <div className="w-full max-w-md rounded-2xl soc-glass-panel p-6 shadow-2xl">
              <h2 className="text-base font-semibold text-slate-100 mb-1">Define Authorized Subnet</h2>
              <p className="text-xs text-slate-400 mb-4">Register an RFC1918 IP CIDR block for your local network (max /22)</p>
              <form onSubmit={handleCreateSubnet} className="space-y-4 text-xs">
                <div>
                  <label className="block text-slate-300 font-medium mb-1">Subnet Name</label>
                  <input
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Home Wi-Fi LAN"
                    className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 font-medium mb-1">Network CIDR Block</label>
                  <input
                    type="text"
                    required
                    value={cidr}
                    onChange={(e) => setCidr(e.target.value)}
                    placeholder="192.168.1.0/24 or 10.0.0.0/24"
                    className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 font-medium mb-1">Network Type</label>
                  <select
                    value={netType}
                    onChange={(e) => setNetType(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
                  >
                    <option value="Home Office">Home Office</option>
                    <option value="Corporate LAN">Corporate LAN</option>
                    <option value="Lab">Lab</option>
                    <option value="DMZ">DMZ</option>
                  </select>
                </div>
                <div className="flex justify-end gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => setSubnetModalOpen(false)}
                    className="px-4 py-2 rounded-lg border border-slate-800 text-slate-400 hover:bg-slate-900"
                  >
                    Cancel
                  </button>
                  <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold hover:bg-cyan-400">
                    Save Subnet
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        {/* Modal: Connect Gateway Integration */}
        {integrationModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
            <div className="w-full max-w-md rounded-2xl soc-glass-panel p-6 shadow-2xl">
              <h2 className="text-base font-semibold text-slate-100 mb-1">Connect Gateway / Router</h2>
              <p className="text-xs text-slate-400 mb-4">Register local router gateway metadata cleanly</p>
              <form onSubmit={handleCreateIntegration} className="space-y-4 text-xs">
                <div>
                  <label className="block text-slate-300 font-medium mb-1">Appliance Type</label>
                  <select
                    value={integType}
                    onChange={(e) => setIntegType(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
                  >
                    <option value="PFSENSE">pfSense</option>
                    <option value="OPNSENSE">OPNsense</option>
                    <option value="UNIFI">Ubiquiti UniFi</option>
                    <option value="OPENWRT">OpenWrt</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300 font-medium mb-1">Display Name</label>
                  <input
                    type="text"
                    required
                    value={integName}
                    onChange={(e) => setIntegName(e.target.value)}
                    placeholder="Core Firewall 01"
                    className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60"
                  />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 font-medium mb-1">Target Host / IP</label>
                    <input
                      type="text"
                      required
                      value={integHost}
                      onChange={(e) => setIntegHost(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60 font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-slate-300 font-medium mb-1">Port</label>
                    <input
                      type="number"
                      required
                      value={integPort}
                      onChange={(e) => setIntegPort(Number(e.target.value))}
                      className="w-full px-3 py-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 focus:outline-none focus:border-sky-300/60 font-mono"
                    />
                  </div>
                </div>
                <div className="flex justify-end gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => setIntegrationModalOpen(false)}
                    className="px-4 py-2 rounded-lg border border-slate-800 text-slate-400 hover:bg-slate-900"
                  >
                    Cancel
                  </button>
                  <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold hover:bg-cyan-400">
                    Save Connection
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}

        <ScanConsentModal
          open={scanModalOpen}
          onClose={() => setScanModalOpen(false)}
          sensors={sensors}
          suggestedCidrs={suggestedCidrs}
          onCompleted={(msg) => {
            setBannerMsg(msg);
            loadData();
          }}
        />

        <DeviceDetailDrawer
          device={selectedDevice}
          onClose={() => setSelectedDevice(null)}
          onUpdated={loadData}
        />
      </div>
    </AppShell>
  );
}

export default function NetworkPage() {
  return (
    <Suspense fallback={null}>
      <NetworkContent />
    </Suspense>
  );
}
