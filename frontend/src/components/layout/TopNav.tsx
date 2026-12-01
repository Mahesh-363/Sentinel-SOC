"use client";

import React, { useMemo, useState, useEffect, useCallback } from "react";
import Image from "next/image";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  ChevronDown,
  Bell,
  HelpCircle,
  Menu,
  Search,
  ChevronRight,
  User,
  Scan,
  ShieldCheck,
  Network,
  X,
  Loader2,
  ArrowUpRight,
  Wifi,
  WifiOff,
} from "lucide-react";
import { useAuth, OrgInfo } from "../../lib/auth-context";
import { fetchApi } from "../../lib/api";
import { ThemeToggle } from "../ui/ThemeToggle";

const ROUTE_LABELS: Record<string, string> = {
  "/dashboard": "Command Overview",
  "/assets": "Asset Inventory",
  "/sensors": "Sensors & Posture",
  "/network": "Network Intelligence & Scanner",
  "/vulnerabilities": "Vulnerability Assessment",
  "/ip-intel": "Threat Intelligence",
  "/events": "Log Explorer",
  "/detections": "Detection & Correlation",
  "/incidents": "Incident Response",
  "/ai-analyst": "AI Security Analyst",
  "/ai-helpdesk": "AI Helpdesk",
  "/aws-security": "Cloud Security (AWS)",
  "/notifications": "Alert Notifications",
  "/reports": "Analytics & Reporting",
  "/simulation": "Simulation Lab",
  "/admin": "Identity, Org & Privacy",
};

const QUICK_ROUTES = Object.entries(ROUTE_LABELS).map(([href, label]) => ({
  href,
  label,
}));

type SearchEntityResult = {
  kind: "Asset" | "Event" | "Vulnerability" | "Incident";
  title: string;
  subtitle: string;
  href: string;
};

export function TopNav({ onOpenMobileNav }: { onOpenMobileNav?: () => void }) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, token, organizations, activeOrg, setActiveOrg, demoMode } = useAuth();
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [scanMenuOpen, setScanMenuOpen] = useState(false);
  const [unreadCount, setUnreadCount] = useState(0);
  const [connState, setConnState] = useState<"connected" | "degraded" | "checking">("checking");
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchingEntities, setSearchingEntities] = useState(false);
  const [entityResults, setEntityResults] = useState<SearchEntityResult[]>([]);

  const pollStatusAndNotifications = useCallback(async () => {
    if (!activeOrg || !token) return;
    try {
      const res = await fetchApi("/notifications?unread_only=true");
      setUnreadCount(Array.isArray(res) ? res.length : 0);
      setConnState("connected");
      setLastSyncedAt(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
    } catch {
      setConnState("degraded");
    }
  }, [activeOrg, token]);

  useEffect(() => {
    pollStatusAndNotifications();
    const timer = setInterval(pollStatusAndNotifications, 30000);
    const onVisible = () => {
      if (document.visibilityState === "visible") {
        pollStatusAndNotifications();
      }
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [pollStatusAndNotifications]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      } else if (e.key === "Escape") {
        setSearchOpen(false);
        setDropdownOpen(false);
        setScanMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (!searchOpen) return;
    const q = searchQuery.trim();
    if (q.length < 2 || !activeOrg || !token) {
      setEntityResults([]);
      setSearchingEntities(false);
      return;
    }

    let cancelled = false;
    setSearchingEntities(true);
    const timer = setTimeout(async () => {
      try {
        const [assetsRes, eventsRes, vulnsRes, incidentsRes] = await Promise.all([
          fetchApi("/assets").catch(() => []),
          fetchApi(`/events?q=${encodeURIComponent(q)}&limit=4`).catch(() => []),
          fetchApi("/vulnerabilities/findings?limit=15").catch(() => []),
          fetchApi("/incidents?limit=15").catch(() => []),
        ]);
        if (cancelled) return;
        const ql = q.toLowerCase();
        const merged: SearchEntityResult[] = [];

        (Array.isArray(assetsRes) ? assetsRes : [])
          .filter(
            (a: any) =>
              String(a.hostname || "").toLowerCase().includes(ql) ||
              String(a.os_version || "").toLowerCase().includes(ql)
          )
          .slice(0, 3)
          .forEach((a: any) =>
            merged.push({
              kind: "Asset",
              title: a.hostname || "Unnamed Asset",
              subtitle: `${a.os_version || "Host"} • Risk ${a.risk_level || "Unknown"}`,
              href: "/assets",
            })
          );

        (Array.isArray(eventsRes) ? eventsRes : [])
          .slice(0, 3)
          .forEach((ev: any) =>
            merged.push({
              kind: "Event",
              title: ev.title || "Security Event",
              subtitle: `${ev.severity || "Info"} • ${ev.source_ip || "Internal"}`,
              href: "/events",
            })
          );

        (Array.isArray(vulnsRes) ? vulnsRes : [])
          .filter(
            (v: any) =>
              String(v.cve_id || "").toLowerCase().includes(ql) ||
              String(v.title || "").toLowerCase().includes(ql) ||
              String(v.affected_product || "").toLowerCase().includes(ql)
          )
          .slice(0, 3)
          .forEach((v: any) =>
            merged.push({
              kind: "Vulnerability",
              title: v.cve_id || v.title || "CVE Finding",
              subtitle: `${v.severity || "Unknown"} • ${v.affected_product || ""}`,
              href: "/vulnerabilities",
            })
          );

        (Array.isArray(incidentsRes) ? incidentsRes : [])
          .filter(
            (inc: any) =>
              String(inc.title || "").toLowerCase().includes(ql) ||
              String(inc.status || "").toLowerCase().includes(ql)
          )
          .slice(0, 3)
          .forEach((inc: any) =>
            merged.push({
              kind: "Incident",
              title: inc.title || "Incident Case",
              subtitle: `${inc.severity || "Medium"} • ${inc.status || "Open"}`,
              href: "/incidents",
            })
          );

        setEntityResults(merged);
      } finally {
        if (!cancelled) setSearchingEntities(false);
      }
    }, 220);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [searchOpen, searchQuery, activeOrg, token]);

  const currentRouteLabel = useMemo(() => {
    if (!pathname) return "Command Centre";
    return ROUTE_LABELS[pathname] || pathname.replace("/", "").toUpperCase();
  }, [pathname]);

  const filteredRoutes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return QUICK_ROUTES.slice(0, 6);
    return QUICK_ROUTES.filter(
      (r) => r.label.toLowerCase().includes(q) || r.href.toLowerCase().includes(q)
    );
  }, [searchQuery]);

  return (
    <>
      <header className="mx-4 sm:mx-6 mt-4 rounded-2xl soc-glass-panel h-14 px-4 sm:px-5 flex items-center justify-between gap-3 z-40 sticky top-4">
        {/* Left: Mobile Menu + Org Switcher + Breadcrumbs */}
        <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
          {onOpenMobileNav && (
            <button
              type="button"
              onClick={onOpenMobileNav}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 rounded-xl bg-white/[0.05] border border-white/10 text-slate-300 hover:text-sky-300"
            >
              <Menu className="w-4 h-4" />
            </button>
          )}

          <div className="lg:hidden flex items-center">
            <div className="w-8 h-8 rounded-lg bg-white/[0.05] border border-sky-300/25 p-1 flex items-center justify-center">
              <Image
                src="/branding/sentinel-logo.png"
                alt="Sentinel SOC"
                width={24}
                height={24}
                className="object-contain"
              />
            </div>
          </div>

          <div className="relative">
            <button
              type="button"
              onClick={() => setDropdownOpen(!dropdownOpen)}
              className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-white/[0.04] border border-white/10 text-xs font-medium text-slate-200 hover:border-sky-300/35 transition-colors"
            >
              <span className="w-2 h-2 rounded-full bg-sky-300" />
              <span className="truncate max-w-[110px] sm:max-w-[170px]">
                {activeOrg?.name || "Select Organization"}
              </span>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            </button>

            {dropdownOpen && (
              <div className="absolute left-0 mt-2 w-64 rounded-2xl soc-glass-panel py-1.5 z-50 text-xs">
                <div className="px-3 py-1.5 text-[10px] uppercase font-semibold text-slate-400 tracking-wider">
                  Switch Organization
                </div>
                {organizations.map((org: OrgInfo) => (
                  <button
                    key={org.id}
                    type="button"
                    onClick={() => {
                      setActiveOrg(org);
                      setDropdownOpen(false);
                    }}
                    className={`w-full text-left px-3 py-2 flex items-center justify-between hover:bg-white/[0.06] transition-colors ${
                      activeOrg?.id === org.id
                        ? "text-sky-300 font-semibold bg-sky-400/10"
                        : "text-slate-300"
                    }`}
                  >
                    <span className="truncate">{org.name}</span>
                    <span className="text-[10px] text-slate-400 uppercase">{org.role}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <nav
            aria-label="Breadcrumb"
            className="hidden lg:flex items-center gap-1.5 text-xs text-slate-400 pl-1"
          >
            <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
            <span className="text-slate-200 font-medium truncate">{currentRouteLabel}</span>
          </nav>
        </div>

        {/* Right: Global Search, Quick Scan, Status, Theme, Notifications, Profile */}
        <div className="flex items-center gap-2 sm:gap-2.5 text-xs">
          <button
            type="button"
            onClick={() => setSearchOpen(true)}
            data-testid="global-search-trigger"
            aria-label="Open global intelligent search"
            className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-xl bg-white/[0.04] border border-white/10 text-xs text-slate-400 hover:text-slate-200 hover:border-sky-300/35 transition-colors"
          >
            <Search className="w-3.5 h-3.5 text-sky-300" />
            <span className="hidden xl:inline">Search tenant &amp; modules...</span>
            <kbd className="hidden md:inline-block px-1.5 py-0.5 text-[10px] font-mono rounded bg-white/[0.06] border border-white/10 text-slate-400">
              Ctrl+K
            </kbd>
          </button>

          <div className="relative hidden md:block">
            <button
              type="button"
              onClick={() => setScanMenuOpen((prev) => !prev)}
              data-testid="quick-scan-trigger"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-sky-400/10 border border-sky-300/25 text-sky-300 hover:bg-sky-400/15 text-[11px] font-medium transition-colors"
            >
              <Scan className="w-3.5 h-3.5" />
              <span>Quick Scan</span>
              <ChevronDown className="w-3 h-3" />
            </button>
            {scanMenuOpen && (
              <div className="absolute right-0 mt-2 w-64 rounded-2xl soc-glass-panel py-1.5 z-50 text-xs">
                <div className="px-3 py-1.5 text-[10px] uppercase font-semibold text-slate-400 tracking-wider">
                  Consent-Protected Scan Workspaces
                </div>
                <Link
                  href="/network?action=scan"
                  onClick={() => setScanMenuOpen(false)}
                  className="px-3 py-2 flex items-start gap-2.5 hover:bg-white/[0.06] text-slate-200"
                >
                  <Network className="w-4 h-4 text-sky-300 mt-0.5 shrink-0" />
                  <div>
                    <div className="font-semibold">Consented LAN Scan (M04)</div>
                    <div className="text-[10px] text-slate-400">Requires explicit RFC1918 ScanConsent</div>
                  </div>
                </Link>
                <Link
                  href="/vulnerabilities"
                  onClick={() => setScanMenuOpen(false)}
                  className="px-3 py-2 flex items-start gap-2.5 hover:bg-white/[0.06] text-slate-200"
                >
                  <ShieldCheck className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                  <div>
                    <div className="font-semibold">Vulnerability Assessment (M05)</div>
                    <div className="text-[10px] text-slate-400">Offline cache or online NVD/KEV match</div>
                  </div>
                </Link>
              </div>
            )}
          </div>

          {demoMode && (
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-amber-400/10 border border-amber-400/30 text-amber-300 text-[11px] font-medium">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
              <span>Demo Mode</span>
            </div>
          )}

          <div
            title={
              lastSyncedAt
                ? `Last API sync at ${lastSyncedAt}`
                : "Checking backend API connectivity"
            }
            className={`hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-medium ${
              connState === "connected"
                ? "bg-emerald-400/10 border-emerald-400/25 text-emerald-300"
                : connState === "degraded"
                ? "bg-amber-400/10 border-amber-400/30 text-amber-300"
                : "bg-white/[0.04] border-white/10 text-slate-400"
            }`}
          >
            {connState === "degraded" ? (
              <WifiOff className="w-3 h-3" />
            ) : (
              <Wifi className="w-3 h-3" />
            )}
            <span>
              {connState === "connected"
                ? "API Connected"
                : connState === "degraded"
                ? "API Degraded"
                : "Syncing..."}
            </span>
          </div>

          <ThemeToggle />

          <Link
            href="/ai-helpdesk"
            title="Sentinel AI Helpdesk"
            aria-label="Sentinel AI Helpdesk"
            className="hidden sm:inline-flex p-2 rounded-xl border border-white/10 bg-white/[0.04] text-slate-400 hover:text-sky-300 hover:border-sky-300/30 transition-colors"
          >
            <HelpCircle className="w-4 h-4" />
          </Link>

          <Link
            href="/notifications"
            title={unreadCount > 0 ? `${unreadCount} unread notifications` : "Notifications"}
            aria-label="Notifications"
            className="relative p-2 rounded-xl border border-white/10 bg-white/[0.04] text-slate-400 hover:text-slate-100 hover:border-sky-300/30 transition-colors"
          >
            <Bell className="w-4 h-4" />
            {unreadCount > 0 && (
              <span className="absolute -top-1 -right-1 px-1 min-w-[16px] h-4 rounded-full bg-red-500 text-white text-[10px] font-bold flex items-center justify-center">
                {unreadCount}
              </span>
            )}
          </Link>

          <Link
            href="/admin"
            title="Identity & Organization Settings"
            className="hidden sm:flex items-center gap-2 pl-2 pr-2.5 py-1 rounded-xl border border-white/10 bg-white/[0.04] hover:border-sky-300/30 transition-colors"
          >
            <div className="w-6 h-6 rounded-lg bg-sky-400/15 border border-sky-300/25 flex items-center justify-center text-sky-300">
              <User className="w-3.5 h-3.5" />
            </div>
            <span className="text-[11px] font-medium text-slate-200 max-w-[100px] truncate">
              {user?.full_name || "Analyst"}
            </span>
          </Link>
        </div>
      </header>

      {searchOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center pt-20 px-4 bg-black/60 backdrop-blur-sm"
          onClick={() => setSearchOpen(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Global Intelligent Search"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-2xl rounded-2xl soc-glass-panel overflow-hidden shadow-2xl"
          >
            <div className="flex items-center gap-2.5 px-4 py-3 border-b border-white/10">
              <Search className="w-4 h-4 text-sky-300 shrink-0" />
              <input
                type="text"
                autoFocus
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={`Search ${activeOrg?.name || "tenant"} assets, events, CVEs, incidents, or jump to module...`}
                className="flex-1 bg-transparent text-xs sm:text-sm text-slate-100 placeholder-slate-500 focus:outline-none"
              />
              {searchingEntities && <Loader2 className="w-4 h-4 animate-spin text-sky-300" />}
              <button
                type="button"
                onClick={() => setSearchOpen(false)}
                aria-label="Close global search"
                className="p-1 rounded-lg text-slate-400 hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="max-h-96 overflow-y-auto p-3 space-y-4 text-xs">
              {searchQuery.trim().length >= 2 && (
                <div className="space-y-1.5">
                  <div className="px-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Tenant-Scoped Results ({activeOrg?.name || "Active Org"})
                  </div>
                  {entityResults.length > 0 ? (
                    entityResults.map((item, idx) => (
                      <button
                        key={`${item.kind}-${idx}`}
                        type="button"
                        onClick={() => {
                          setSearchOpen(false);
                          router.push(item.href);
                        }}
                        className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/[0.06] flex items-center justify-between gap-3 transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-slate-100 truncate">{item.title}</div>
                          <div className="text-[11px] text-slate-400 truncate">{item.subtitle}</div>
                        </div>
                        <span className="text-[10px] px-2 py-0.5 rounded-md bg-sky-400/10 border border-sky-300/25 text-sky-300 shrink-0">
                          {item.kind}
                        </span>
                      </button>
                    ))
                  ) : !searchingEntities ? (
                    <div className="px-3 py-2 text-slate-500">
                      No matching assets, events, CVEs, or incidents found in this organization.
                    </div>
                  ) : null}
                </div>
              )}

              <div className="space-y-1">
                <div className="px-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Modules &amp; Workspaces
                </div>
                {filteredRoutes.map((route) => (
                  <button
                    key={route.href}
                    type="button"
                    onClick={() => {
                      setSearchOpen(false);
                      setSearchQuery("");
                      router.push(route.href);
                    }}
                    className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/[0.06] flex items-center justify-between text-slate-200 transition-colors"
                  >
                    <span className="font-medium">{route.label}</span>
                    <span className="inline-flex items-center gap-1 text-[10px] font-mono text-slate-400">
                      {route.href}
                      <ArrowUpRight className="w-3 h-3" />
                    </span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
