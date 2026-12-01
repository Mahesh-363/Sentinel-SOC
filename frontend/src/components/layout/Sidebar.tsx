"use client";

import React, { useEffect, useState } from "react";
import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  LayoutDashboard,
  Server,
  Cpu,
  Network,
  Globe,
  Activity,
  ShieldAlert,
  AlertOctagon,
  Bot,
  HelpCircle,
  Cloud,
  Bell,
  FileText,
  Flame,
  Settings,
  LogOut,
  ChevronLeft,
  ChevronRight,
  X,
  ExternalLink,
  ShieldCheck,
  Lock,
} from "lucide-react";
import { useAuth } from "../../lib/auth-context";

type NavItem = {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string;
  minRoleLevel?: number;
};

type NavGroup = {
  title: string;
  items: NavItem[];
};

function getRoleLevel(role?: string, isPlatformAdmin?: boolean): number {
  if (isPlatformAdmin) return 100;
  const r = (role || "Viewer").trim().toLowerCase();
  if (r.includes("owner")) return 80;
  if (r.includes("admin")) return 60;
  if (r.includes("analyst")) return 40;
  return 20;
}

const NAV_GROUPS: NavGroup[] = [
  {
    title: "Command",
    items: [{ href: "/dashboard", label: "Overview", icon: LayoutDashboard }],
  },
  {
    title: "Endpoints & Network",
    items: [
      { href: "/assets", label: "Assets", icon: Server },
      { href: "/sensors", label: "Sensors", icon: Cpu },
      { href: "/network", label: "Network Intelligence", icon: Network },
    ],
  },
  {
    title: "Exposure & Cloud",
    items: [
      { href: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldCheck },
      { href: "/ip-intel", label: "IP Intelligence", icon: Globe },
      { href: "/aws-security", label: "AWS Security", icon: Cloud },
    ],
  },
  {
    title: "SecOps & Response",
    items: [
      { href: "/events", label: "Security Events", icon: Activity },
      { href: "/detections", label: "Detection Center", icon: ShieldAlert },
      { href: "/incidents", label: "Incidents", icon: AlertOctagon },
      { href: "/notifications", label: "Notifications", icon: Bell },
    ],
  },
  {
    title: "AI & Analytics",
    items: [
      { href: "/ai-analyst", label: "AI Security Analyst", icon: Bot, badge: "AI" },
      { href: "/ai-helpdesk", label: "AI Helpdesk", icon: HelpCircle, badge: "RAG" },
      { href: "/reports", label: "Reports", icon: FileText },
    ],
  },
  {
    title: "Governance & Lab",
    items: [
      { href: "/simulation", label: "Simulation Lab", icon: Flame, badge: "Lab", minRoleLevel: 40 },
      { href: "/admin", label: "Administration", icon: Settings, badge: "Admin", minRoleLevel: 60 },
      { href: "/", label: "Public Portal", icon: ExternalLink },
    ],
  },
];

export function Sidebar({
  mobileOpen = false,
  onCloseMobile,
}: {
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}) {
  const pathname = usePathname();
  const { user, activeOrg, logout } = useAuth();
  const [collapsed, setCollapsed] = useState(false);

  const userRoleLevel = getRoleLevel(activeOrg?.role, user?.is_platform_admin);

  useEffect(() => {
    try {
      const saved = localStorage.getItem("sentinel_sidebar_collapsed");
      if (saved === "true") setCollapsed(true);
    } catch {}
  }, []);

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("sentinel_sidebar_collapsed", String(next));
      } catch {}
      return next;
    });
  };

  const renderSidebarBody = (isMobileDrawer: boolean) => {
    const isCompact = !isMobileDrawer && collapsed;
    return (
      <div
        className={`flex flex-col h-full soc-glass-panel text-slate-300 select-none ${
          isMobileDrawer ? "rounded-none" : "md:rounded-2xl"
        }`}
      >
        {/* Brand Header */}
        <div className="p-4 border-b border-white/[0.08]">
          <div className={`flex items-center ${isCompact ? "justify-center" : "justify-between"} gap-2`}>
            <Link
              href="/dashboard"
              onClick={onCloseMobile}
              className="flex items-center gap-2.5 min-w-0 group"
              title="Sentinel SOC Command Centre"
            >
              <div className="relative w-9 h-9 rounded-xl bg-white/[0.05] border border-sky-300/25 flex items-center justify-center overflow-hidden shrink-0">
                <Image
                  src="/branding/sentinel-logo.png"
                  alt="Sentinel SOC Metallic Cyber-Eye"
                  width={34}
                  height={34}
                  className="object-contain p-0.5 transform group-hover:scale-105 transition-transform duration-200"
                  priority
                />
              </div>
              {!isCompact && (
                <div className="min-w-0">
                  <div className="font-semibold text-slate-100 tracking-wider text-sm flex items-center gap-1.5 truncate">
                    SENTINEL
                    <span className="text-sky-300 text-[10px] px-1.5 py-0.5 rounded-md bg-sky-400/10 border border-sky-300/25 font-mono">
                      SOC
                    </span>
                  </div>
                  <p className="text-[10px] text-slate-400 tracking-tight truncate">
                    Command &bull; Detect &bull; Respond
                  </p>
                </div>
              )}
            </Link>

            {isMobileDrawer ? (
              <button
                type="button"
                onClick={onCloseMobile}
                aria-label="Close navigation menu"
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-white/[0.06]"
              >
                <X className="w-4 h-4" />
              </button>
            ) : (
              !isCompact && (
                <button
                  type="button"
                  onClick={toggleCollapsed}
                  title="Collapse sidebar"
                  aria-label="Collapse sidebar"
                  className="p-1.5 rounded-lg text-slate-400 hover:text-sky-300 hover:bg-white/[0.06] transition-colors"
                >
                  <ChevronLeft className="w-4 h-4" />
                </button>
              )
            )}
          </div>

          {isCompact && !isMobileDrawer && (
            <button
              type="button"
              onClick={toggleCollapsed}
              title="Expand sidebar"
              aria-label="Expand sidebar"
              className="mt-2.5 w-full flex items-center justify-center p-1.5 rounded-lg text-slate-400 hover:text-sky-300 hover:bg-white/[0.06] transition-colors"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          )}

          {!isCompact && activeOrg && (
            <div className="mt-3 px-3 py-2 rounded-xl bg-white/[0.04] border border-white/[0.08] text-[11px] flex items-center justify-between gap-2">
              <span className="truncate font-medium text-slate-200">{activeOrg.name}</span>
              <span className="text-[9px] px-1.5 py-0.5 rounded-md bg-sky-400/10 text-sky-300 border border-sky-300/25 uppercase shrink-0 font-medium">
                {activeOrg.role}
              </span>
            </div>
          )}
        </div>

        {/* Grouped Navigation */}
        <nav aria-label="Primary SOC Navigation" className="flex-1 overflow-y-auto px-3 py-3 space-y-4">
          {NAV_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              {!isCompact && (
                <div className="px-2.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  {group.title}
                </div>
              )}
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive =
                    item.href === "/"
                      ? pathname === "/"
                      : pathname === item.href || pathname?.startsWith(`${item.href}/`);
                  const isElevatedRestricted =
                    typeof item.minRoleLevel === "number" && userRoleLevel < item.minRoleLevel;
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      onClick={onCloseMobile}
                      title={
                        isCompact
                          ? `${item.label}${isElevatedRestricted ? " (Limited by role)" : ""}`
                          : undefined
                      }
                      className={`flex items-center ${
                        isCompact ? "justify-center px-2" : "justify-between px-3"
                      } py-2 rounded-xl text-xs font-medium transition-all ${
                        isActive
                          ? "bg-sky-400/12 text-sky-200 border border-sky-300/30 shadow-sm"
                          : "text-slate-400 border border-transparent hover:text-slate-100 hover:bg-white/[0.05] hover:border-white/[0.08]"
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            isActive ? "text-sky-300" : "text-slate-400"
                          }`}
                        />
                        {!isCompact && <span className="truncate">{item.label}</span>}
                      </div>
                      {!isCompact && isElevatedRestricted ? (
                        <span
                          title="Elevated role required for write actions (enforced by backend RBAC)"
                          className="inline-flex items-center gap-1 text-[9px] px-1.5 py-0.5 rounded-md font-medium bg-white/[0.05] text-slate-400 border border-white/10 shrink-0"
                        >
                          <Lock className="w-2.5 h-2.5" />
                          <span>Role</span>
                        </span>
                      ) : (
                        !isCompact &&
                        item.badge && (
                          <span className="text-[9px] px-1.5 py-0.5 rounded-md font-medium bg-sky-400/10 text-sky-300 border border-sky-300/20 shrink-0">
                            {item.badge}
                          </span>
                        )
                      )}
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {/* User Footer */}
        <div className="p-3.5 border-t border-white/[0.08]">
          <div className={`flex items-center ${isCompact ? "justify-center" : "justify-between"} gap-2`}>
            {!isCompact && (
              <div className="min-w-0">
                <p className="text-xs font-medium text-slate-200 truncate">
                  {user?.full_name || "Analyst"}
                </p>
                <p className="text-[10px] text-slate-400 truncate">{user?.email}</p>
              </div>
            )}
            <button
              type="button"
              onClick={logout}
              title="Log out"
              aria-label="Log out"
              className="p-2 rounded-xl hover:bg-red-500/15 text-slate-400 hover:text-red-300 border border-transparent hover:border-red-400/25 transition-colors shrink-0"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>
    );
  };

  return (
    <>
      {/* Desktop Floating Glass Sidebar */}
      <aside
        className={`hidden lg:flex flex-col shrink-0 lg:my-4 lg:ml-4 lg:h-[calc(100vh-2rem)] lg:sticky lg:top-4 transition-[width] duration-200 ${
          collapsed ? "w-[76px]" : "w-64"
        }`}
      >
        {renderSidebarBody(false)}
      </aside>

      {/* Mobile / Tablet Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-sm"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative w-72 max-w-[85vw] h-full z-10">
            {renderSidebarBody(true)}
          </aside>
        </div>
      )}
    </>
  );
}
