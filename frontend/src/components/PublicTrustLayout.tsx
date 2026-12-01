"use client";

import React from "react";
import Link from "next/link";
import Image from "next/image";
import { Lock, FileText } from "lucide-react";
import { ThemeToggle } from "./ui/ThemeToggle";

export function PublicTrustLayout({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle: string;
  children: React.ReactNode;
}) {
  return (
    <div className="min-h-screen bg-[#040812] text-slate-200 flex flex-col soc-grid-bg">
      <header className="border-b border-white/[0.08] soc-glass-panel border-x-0 border-t-0 sticky top-0 z-30">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <Link href="/" className="flex items-center gap-2.5 text-slate-100 font-bold tracking-wider text-sm">
            <div className="w-8 h-8 rounded-xl bg-[#091322] border border-cyan-500/35 p-1 flex items-center justify-center">
              <Image
                src="/branding/sentinel-logo.png"
                alt="Sentinel SOC"
                width={26}
                height={26}
                className="object-contain"
              />
            </div>
            <span>SENTINEL <span className="text-sky-300 font-mono text-xs">SOC</span></span>
          </Link>
          <nav className="flex items-center gap-4 text-xs font-medium text-slate-300">
            <ThemeToggle />
            <Link href="/demo" className="hover:text-sky-300 transition-colors">Live Demo</Link>
            <Link href="/privacy" className="hover:text-sky-300 transition-colors">Privacy</Link>
            <Link href="/terms" className="hover:text-sky-300 transition-colors">Terms</Link>
            <Link href="/security" className="hover:text-sky-300 transition-colors">Security</Link>
            <Link href="/login" className="soc-btn-primary py-1.5 px-3">
              Sign In
            </Link>
          </nav>
        </div>
      </header>

      <main className="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-6 py-8 space-y-6">
        <div className="p-3.5 rounded-2xl bg-amber-950/40 border border-amber-500/35 text-amber-200 text-xs flex items-center gap-2.5">
          <FileText className="w-4 h-4 text-amber-400 shrink-0" />
          <span>
            <strong>Draft Notice:</strong> This legal and policy text is marked for organization owner / legal counsel review prior to public publication.
          </span>
        </div>

        <div className="space-y-1.5">
          <h1 className="text-2xl font-bold text-slate-50 tracking-tight">{title}</h1>
          <p className="text-sm text-slate-400">{subtitle}</p>
        </div>

        <div className="soc-glass-panel rounded-2xl p-6 sm:p-8 space-y-5 text-sm leading-relaxed text-slate-300">
          {children}
        </div>
      </main>

      <footer className="border-t border-white/[0.08] py-5 text-xs text-slate-500 soc-glass-panel border-x-0 border-b-0">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-sky-300" />
            <span>Sentinel SOC — Security Operations Platform</span>
          </div>
          <div className="flex items-center gap-4">
            <Link href="/privacy" className="hover:text-slate-300">Privacy Policy</Link>
            <Link href="/terms" className="hover:text-slate-300">Terms of Service</Link>
            <Link href="/security" className="hover:text-slate-300">Security &amp; Disclosure</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
