"use client";

import React, { useEffect, useState } from "react";
import Image from "next/image";
import { useRouter } from "next/navigation";
import { useAuth } from "../../lib/auth-context";
import { fetchApi } from "../../lib/api";
import { Sidebar } from "./Sidebar";
import { TopNav } from "./TopNav";
import { ExplainErrorModal } from "../ExplainErrorModal";
import { AlertTriangle, HelpCircle, Loader2 } from "lucide-react";

export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, loading, demoMode, setDemoModeState } = useAuth();
  const router = useRouter();
  const [explainModalOpen, setExplainModalOpen] = useState(false);
  const [exitingDemo, setExitingDemo] = useState(false);
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  useEffect(() => {
    if (!loading) {
      if (!user) {
        router.push("/login");
      } else if (user.must_change_password) {
        router.push("/change-password");
      }
    }
  }, [user, loading, router]);

  const handleExitDemo = async () => {
    setExitingDemo(true);
    try {
      await fetchApi("/demo-mode", {
        method: "POST",
        body: JSON.stringify({ enabled: false }),
      });
      setDemoModeState(false);
      window.location.reload();
    } catch (e) {
      console.error(e);
    } finally {
      setExitingDemo(false);
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center text-sky-300">
        <div className="flex flex-col items-center gap-4">
          <div className="relative w-16 h-16 rounded-2xl soc-glass-panel p-2 flex items-center justify-center animate-pulse">
            <Image
              src="/branding/sentinel-logo.png"
              alt="Sentinel SOC"
              width={52}
              height={52}
              className="object-contain"
              priority
            />
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-400 font-mono uppercase tracking-wider">
            <Loader2 className="w-3.5 h-3.5 animate-spin text-sky-300" />
            <span>Initializing Sentinel Command Centre...</span>
          </div>
        </div>
      </div>
    );
  }

  if (!user || user.must_change_password) {
    return null;
  }

  return (
    <div className="flex min-h-screen text-slate-200 soc-grid-bg">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:px-3 focus:py-2 focus:rounded-xl focus:bg-sky-300 focus:text-slate-950 focus:text-xs focus:font-semibold"
      >
        Skip to main content
      </a>
      <Sidebar
        mobileOpen={mobileSidebarOpen}
        onCloseMobile={() => setMobileSidebarOpen(false)}
      />
      <div className="flex-1 flex flex-col min-w-0">
        <TopNav onOpenMobileNav={() => setMobileSidebarOpen(true)} />
        {demoMode && (
          <div
            role="status"
            data-testid="demo-mode-banner"
            className="mx-4 sm:mx-6 mt-3 rounded-2xl bg-amber-500/10 border border-amber-400/30 backdrop-blur-md px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-200"
          >
            <div className="flex items-center gap-2 font-medium">
              <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
              <span>
                <strong>DEMO MODE ACTIVE</strong> — Displaying synthetic sample data only. Real organization telemetry is strictly isolated.
              </span>
            </div>
            <button
              type="button"
              onClick={handleExitDemo}
              disabled={exitingDemo}
              className="px-2.5 py-1 rounded-lg bg-amber-400/15 border border-amber-400/35 hover:bg-amber-400/25 text-amber-200 text-[11px] font-semibold"
            >
              {exitingDemo ? "Exiting..." : "Exit Demo Mode"}
            </button>
          </div>
        )}
        <main id="main-content" className="flex-1 p-4 sm:p-6 overflow-y-auto">
          {children}
        </main>
      </div>

      {/* Floating AI Error Explainer trigger */}
      <button
        type="button"
        onClick={() => setExplainModalOpen(true)}
        title="Ask Sentinel AI Helpdesk to explain an error"
        className="fixed bottom-5 right-5 z-40 flex items-center gap-2 px-3.5 py-2 rounded-full soc-glass-panel text-xs font-medium text-sky-300 hover:border-sky-300/40 transition-all"
      >
        <HelpCircle className="w-4 h-4 text-sky-300" />
        <span className="hidden sm:inline">Explain Error</span>
      </button>

      <ExplainErrorModal
        isOpen={explainModalOpen}
        onClose={() => setExplainModalOpen(false)}
        errorMessage="General SOC Error / Diagnostic Question"
        moduleName="Command Centre"
      />
    </div>
  );
}
