"use client";

import React from "react";
import { Globe, Wifi, ShieldAlert, Info, Radio, Router } from "lucide-react";
import { formatLocalDateTime } from "../../lib/date";

export interface InternetContextItem {
  id: string;
  sensor_id: string;
  public_ip?: string | null;
  asn?: string | null;
  isp_org?: string | null;
  approx_country?: string | null;
  approx_region?: string | null;
  approx_city?: string | null;
  geo_disclaimer?: string | null;
  lookup_source?: string | null;
  wifi_ssid?: string | null;
  wifi_bssid_masked?: string | null;
  wifi_security?: string | null;
  wifi_signal_percent?: number | null;
  adapter_name?: string | null;
  gateway_ip?: string | null;
  subnet_cidr?: string | null;
  hotspot_active?: boolean;
  limits_note?: string | null;
  observed_at: string;
  is_demo?: boolean;
}

export function InternetExposureCard({ items }: { items: InternetContextItem[] }) {
  if (!items || items.length === 0) {
    return (
      <div className="p-4 rounded-2xl soc-glass-panel/90 text-xs flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-400">
            <Globe className="w-4 h-4" />
          </div>
          <div>
            <div className="font-semibold text-slate-200">ISP Edge &amp; Wi-Fi Exposure Context</div>
            <div className="text-[11px] text-slate-400">
              Start monitoring on an enrolled Windows sensor to observe its active gateway, Wi-Fi SSID, public egress IP, and ISP ASN.
            </div>
          </div>
        </div>
        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-400 shrink-0">
          Awaiting Telemetry
        </span>
      </div>
    );
  }

  const primary = items[0];

  return (
    <div className="p-4 rounded-2xl soc-glass-panel space-y-3 text-xs">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-sky-300" />
          <span className="font-semibold text-slate-100 text-sm">Internet Egress &amp; Wireless Link Context</span>
          {primary.hotspot_active && (
            <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-amber-950/80 text-amber-300 border border-amber-800/60">
              Mobile Hotspot Active
            </span>
          )}
        </div>
        <div className="text-[10px] text-slate-400 font-mono">
          Source: {primary.lookup_source || "Sensor telemetry"} &bull; {formatLocalDateTime(primary.observed_at)}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="p-3 rounded-lg bg-white/[0.04] border border-white/[0.08] space-y-1">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider">Public Egress IP</div>
          <div className="font-mono text-sm font-bold text-sky-300">{primary.public_ip || "Unavailable"}</div>
          <div className="text-[11px] text-slate-400">
            Country: <span className="text-slate-200 font-medium">{primary.approx_country || "Unknown"}</span>
            {primary.approx_region ? `, ${primary.approx_region}` : ""}
          </div>
        </div>

        <div className="p-3 rounded-lg bg-white/[0.04] border border-white/[0.08] space-y-1">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider">ISP &amp; Autonomous System</div>
          <div className="font-semibold text-slate-200 truncate" title={primary.isp_org || ""}>
            {primary.isp_org || "Not resolved"}
          </div>
          <div className="font-mono text-[11px] text-purple-300">{primary.asn || "ASN Unknown"}</div>
        </div>

        <div className="p-3 rounded-lg bg-white/[0.04] border border-white/[0.08] space-y-1">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1">
            <Wifi className="w-3 h-3 text-emerald-400" />
            <span>Wi-Fi &amp; Adapter</span>
          </div>
          <div className="font-semibold text-slate-200">
            {primary.wifi_ssid || primary.adapter_name || "Ethernet / Wired"}
          </div>
          <div className="text-[11px] text-slate-400 flex items-center gap-2">
            <span>{primary.wifi_security || "Adapter connected"}</span>
            {typeof primary.wifi_signal_percent === "number" && (
              <span className="text-emerald-400 font-mono">{primary.wifi_signal_percent}%</span>
            )}
            {primary.wifi_bssid_masked && (
              <span className="font-mono text-[10px] text-slate-500">{primary.wifi_bssid_masked}</span>
            )}
          </div>
        </div>

        <div className="p-3 rounded-lg bg-white/[0.04] border border-white/[0.08] space-y-1">
          <div className="text-[10px] text-slate-400 uppercase tracking-wider flex items-center gap-1">
            <Router className="w-3 h-3 text-sky-300" />
            <span>Local Gateway &amp; Segment</span>
          </div>
          <div className="font-mono text-sm font-bold text-slate-100">{primary.gateway_ip || "Unknown"}</div>
          <div className="font-mono text-[11px] text-sky-300">{primary.subnet_cidr || "No private CIDR"}</div>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-950/70 border border-slate-800/80 text-[11px] text-slate-400">
        <div className="flex items-start sm:items-center gap-2">
          <Info className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5 sm:mt-0" />
          <span>
            {primary.geo_disclaimer ||
              "Approximate regional allocation from public IP/ASN registry data only. Does not identify a precise street address or individual."}
          </span>
        </div>
        {primary.limits_note && (
          <span className="text-[10px] text-slate-500 shrink-0 flex items-center gap-1">
            <Radio className="w-3 h-3" />
            {primary.limits_note}
          </span>
        )}
      </div>
    </div>
  );
}
