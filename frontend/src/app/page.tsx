"use client";

import React from "react";
import Link from "next/link";
import { useAuth } from "../lib/auth-context";
import { ThemeToggle } from "../components/ui/ThemeToggle";
import {
  ShieldCheck,
  Activity,
  Search,
  AlertTriangle,
  Bot,
  BarChart2,
  Cloud,
  Lock,
  ArrowRight,
  Terminal,
  FileText,
} from "lucide-react";

const CAPABILITIES = [
  {
    title: "Endpoint & Network Telemetry",
    description:
      "Windows sensor ingestion, asset inventory, ARP/network discovery, and authenticated telemetry pipelines.",
    icon: Activity,
  },
  {
    title: "Vulnerability Assessment (M05)",
    description:
      "Deterministic CPE/version matching enriched with NVD, CISA KEV, and EPSS scoring with full remediation history.",
    icon: Search,
  },
  {
    title: "Detection, Alerts & Incidents (M07–M10)",
    description:
      "Rule-based correlation engine, alert triage lifecycle, and structured incident case management with audit trails.",
    icon: AlertTriangle,
  },
  {
    title: "Threat Intelligence (M06)",
    description:
      "Multi-feed IOC ingestion (Feodo, URLhaus, ThreatFox, AbuseIPDB, OTX) with explainable confidence scoring.",
    icon: ShieldCheck,
  },
  {
    title: "Evidence-Grounded AI Copilot (M12)",
    description:
      "Separates verified telemetry facts from hypotheses and unknowns, with prompt-injection sanitization and offline fallback.",
    icon: Bot,
  },
  {
    title: "Analytics, Exports & Cloud Posture (M11/M13)",
    description:
      "SQL-aggregated posture dashboards, RBAC-audited CSV/JSON exports, and read-only AWS IAM AssumeRole validation.",
    icon: Cloud,
  },
];

export default function HomePage() {
  const { user, loading } = useAuth();
  const dashboardHref = user?.must_change_password ? "/change-password" : "/dashboard";

  return (
    <div className="min-h-screen text-slate-100 flex flex-col soc-grid-bg">
      {/* Top Navigation */}
      <header className="border-b border-white/[0.08] soc-glass-panel border-x-0 border-t-0 sticky top-0 z-30">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 min-h-16 py-2 flex flex-wrap items-center justify-between gap-2 sm:gap-4">
          <Link href="/" className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/35 flex items-center justify-center shadow-sm shadow-cyan-950/60">
              <ShieldCheck className="w-4 h-4 text-sky-300" />
            </div>
            <span className="font-bold tracking-wider text-slate-100 text-sm">
              SENTINEL <span className="text-sky-300 font-mono text-xs">SOC</span>
            </span>
          </Link>

          <nav className="hidden md:flex items-center gap-6 text-xs font-medium text-slate-400">
            <a href="#capabilities" className="hover:text-slate-100 transition">
              Capabilities
            </a>
            <a href="#architecture" className="hover:text-slate-100 transition">
              Architecture
            </a>
            <Link href="/security" className="hover:text-slate-100 transition">
              Security
            </Link>
          </nav>

          <div className="flex items-center gap-1.5 sm:gap-2.5">
            <ThemeToggle />
            <Link
              href="/demo"
              className="hidden sm:inline-flex px-3.5 py-2 rounded-lg bg-emerald-500/15 border border-emerald-500/40 hover:bg-emerald-500/25 text-emerald-300 text-xs font-semibold transition"
            >
              Explore Live Demo
            </Link>
            {!loading && user ? (
              <Link
                href={dashboardHref}
                className="px-3 py-1.5 sm:px-3.5 sm:py-2 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 text-xs font-semibold flex items-center gap-1.5 transition"
              >
                <span>Open Dashboard</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            ) : (
              <>
                <Link
                  href="/login"
                  className="px-2.5 py-1.5 sm:px-3.5 sm:py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-slate-200 text-xs font-medium transition whitespace-nowrap"
                >
                  Sign In
                </Link>
                <Link
                  href="/register"
                  className="px-2.5 py-1.5 sm:px-3.5 sm:py-2 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 text-xs font-semibold transition whitespace-nowrap"
                >
                  Get Started
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <main className="flex-1">
        <section className="max-w-6xl mx-auto px-4 sm:px-6 pt-16 pb-14 sm:pt-24 sm:pb-20">
          <div className="max-w-3xl space-y-6">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-sky-400/10 border border-sky-300/25 text-sky-300 text-xs font-mono">
              <Terminal className="w-3.5 h-3.5" />
              <span>SELF-HOSTABLE SECURITY OPERATIONS PLATFORM</span>
            </div>

            <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-slate-50 leading-tight">
              Monitor, Detect, and Investigate with{" "}
              <span className="text-sky-300">Verifiable Evidence</span>.
            </h1>

            <p className="text-sm sm:text-base text-slate-400 leading-relaxed max-w-2xl">
              Sentinel SOC unifies endpoint telemetry, vulnerability assessment, detection engineering,
              incident case management, threat intelligence, and an evidence-grounded AI Copilot in
              a tenant-isolated workspace built with zero paid runtime dependencies.
            </p>

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <Link
                href="/demo"
                className="px-5 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-sm font-semibold inline-flex items-center gap-2 transition"
              >
                <span>Explore Live Demo</span>
                <ArrowRight className="w-4 h-4" />
              </Link>
              {!loading && user ? (
                <Link
                  href={dashboardHref}
                  className="px-5 py-2.5 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 text-sm font-semibold inline-flex items-center gap-2 transition"
                >
                  <span>Go to SOC Workspace</span>
                  <ArrowRight className="w-4 h-4" />
                </Link>
              ) : (
                <>
                  <Link
                    href="/register"
                    className="px-5 py-2.5 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 text-sm font-semibold inline-flex items-center gap-2 transition"
                  >
                    <span>Create Organization</span>
                    <ArrowRight className="w-4 h-4" />
                  </Link>
                  <Link
                    href="/login"
                    className="px-5 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-sm font-medium transition"
                  >
                    Operator Sign In
                  </Link>
                </>
              )}
            </div>
            <p className="text-xs text-emerald-300/90 font-mono">
              No account required to explore the live read-only demo sandbox.
            </p>
          </div>
        </section>

        {/* Capabilities Grid */}
        <section id="capabilities" className="border-t border-slate-800/80 bg-slate-950/40 py-14 sm:py-16">
          <div className="max-w-6xl mx-auto px-4 sm:px-6 space-y-8">
            <div className="space-y-2 max-w-2xl">
              <h2 className="text-xl sm:text-2xl font-bold text-slate-100">
                Core Platform Modules
              </h2>
              <p className="text-xs sm:text-sm text-slate-400">
                Every workflow enforces strict organization isolation, Demo Mode separation, and audit logging.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {CAPABILITIES.map((cap) => {
                const Icon = cap.icon;
                return (
                  <div
                    key={cap.title}
                    className="p-5 rounded-2xl soc-glass-card space-y-3"
                  >
                    <div className="w-10 h-10 rounded-xl bg-sky-400/10 border border-sky-300/25 flex items-center justify-center">
                      <Icon className="w-4 h-4 text-sky-300" />
                    </div>
                    <h3 className="text-sm font-semibold text-slate-100">{cap.title}</h3>
                    <p className="text-xs text-slate-400 leading-relaxed">{cap.description}</p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Architecture & Trust Notice */}
        <section id="architecture" className="border-t border-white/[0.08] py-14">
          <div className="max-w-6xl mx-auto px-4 sm:px-6 grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="p-6 rounded-2xl soc-glass-panel space-y-3">
              <div className="flex items-center gap-2 text-sky-300 text-xs font-mono uppercase">
                <Lock className="w-4 h-4" />
                <span>Security &amp; Tenant Boundaries</span>
              </div>
              <h3 className="text-base font-semibold text-slate-100">
                Strict Tenant &amp; Demo Isolation
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                All telemetry, alerts, vulnerabilities, threat indicators, reports, and AI investigations
                are scoped by organization ID and <code className="text-slate-300">is_demo</code> mode,
                ensuring simulated training data never contaminates live operational records.
              </p>
            </div>

            <div className="p-6 rounded-2xl soc-glass-panel space-y-3">
              <div className="flex items-center gap-2 text-emerald-400 text-xs font-mono uppercase">
                <BarChart2 className="w-4 h-4" />
                <span>Deployment Stack</span>
              </div>
              <h3 className="text-base font-semibold text-slate-100">
                FastAPI, PostgreSQL/SQLite, Redis &amp; Next.js
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Run locally with SQLite or deploy via Docker Compose with PostgreSQL 16 and Redis 7.
                External AI providers are optional—Sentinel operates deterministically when offline.
              </p>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/80 bg-[#090D16] py-8">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-slate-500">
          <div className="space-y-1">
            <div className="font-semibold text-slate-300">Sentinel SOC</div>
            <div className="flex items-center gap-1.5 text-[11px]">
              <FileText className="w-3.5 h-3.5 text-slate-400" />
              <span>
                Legal &amp; compliance pages are draft templates pending formal review prior to public commercial launch. Contact: [OWNER: insert contact email here — do not use this placeholder in production].
              </span>
            </div>
          </div>
          <div className="flex items-center gap-5">
            <Link href="/privacy" className="hover:text-slate-200 transition">
              Privacy
            </Link>
            <Link href="/terms" className="hover:text-slate-200 transition">
              Terms
            </Link>
            <Link href="/security" className="hover:text-slate-200 transition">
              Security
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
