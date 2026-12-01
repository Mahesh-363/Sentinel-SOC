"use client";

import React, { useState } from "react";
import Image from "next/image";
import { Lock, Mail, ArrowRight, Loader2, AlertCircle, ShieldCheck, KeyRound, CheckCircle } from "lucide-react";
import { useAuth } from "../../lib/auth-context";
import { fetchApi } from "../../lib/api";
import { ExplainErrorModal } from "../../components/ExplainErrorModal";
import { ThemeToggle } from "../../components/ui/ThemeToggle";

export default function LoginPage() {
  const { login, verifyMfaLogin, authNotice, clearAuthNotice } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [explainOpen, setExplainOpen] = useState(false);

  // Account recovery state
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [recoveryEmail, setRecoveryEmail] = useState("");
  const [recoveryToken, setRecoveryToken] = useState("");
  const [recoveryNewPass, setRecoveryNewPass] = useState("");
  const [recoveryMsg, setRecoveryMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    clearAuthNotice();
    try {
      if (mfaChallengeToken) {
        await verifyMfaLogin(mfaChallengeToken, mfaCode);
      } else {
        const res = await login(email, password);
        if (res?.mfaRequired && res.challengeToken) {
          setMfaChallengeToken(res.challengeToken);
        }
      }
    } catch (err: any) {
      setError(err.message || "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  const handleRecoveryRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setRecoveryMsg(null);
    try {
      const res = await fetchApi("/auth/recovery/request", {
        method: "POST",
        body: JSON.stringify({ email: recoveryEmail }),
      });
      setRecoveryMsg(res.message);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleRecoveryConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setRecoveryMsg(null);
    try {
      const res = await fetchApi("/auth/recovery/confirm", {
        method: "POST",
        body: JSON.stringify({ token: recoveryToken, new_password: recoveryNewPass }),
      });
      setRecoveryMsg(res.message);
      setRecoveryToken("");
      setRecoveryNewPass("");
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="min-h-screen soc-grid-bg flex items-center justify-center p-4 relative">
      <div className="fixed top-4 right-4 z-20">
        <ThemeToggle />
      </div>
      <div className="w-full max-w-md rounded-2xl soc-glass-panel p-8">
        <div className="flex flex-col items-center text-center">
          <div className="relative w-20 h-20 sm:w-24 sm:h-24 rounded-2xl bg-[#070B14]/90 border border-cyan-500/40 p-2 flex items-center justify-center shadow-xl shadow-cyan-950/60 mb-4 group ring-1 ring-cyan-500/20 backdrop-blur-sm">
            <div className="absolute inset-0 rounded-2xl bg-gradient-to-b from-cyan-500/10 via-transparent to-slate-800/30 pointer-events-none" />
            <Image
              src="/branding/sentinel-logo.png"
              alt="Sentinel SOC Official Emblem"
              width={88}
              height={88}
              className="object-contain drop-shadow-[0_0_12px_rgba(6,182,212,0.35)] transform group-hover:scale-105 transition-transform duration-300"
              priority
            />
          </div>
          <h1 className="text-xl sm:text-2xl font-bold tracking-wider text-slate-100 flex items-center gap-2">
            SENTINEL <span className="text-sky-300 text-xs px-2 py-0.5 rounded bg-cyan-950/90 border border-cyan-800/50 font-mono tracking-normal">SOC</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">AI-Assisted Security Operations Center Platform</p>
        </div>

        {authNotice && !error && (
          <div className="mt-5 p-3 rounded-lg bg-amber-950/40 border border-amber-700/50 text-amber-200 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-amber-400 flex-shrink-0" />
            <span>{authNotice}</span>
          </div>
        )}

        {error && (
          <div className="mt-5 p-3 rounded-lg bg-red-950/40 border border-red-900/50 text-red-300 text-xs flex items-center justify-between">
            <div className="flex items-center gap-2">
              <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0" />
              <span>{error}</span>
            </div>
            <button
              type="button"
              onClick={() => setExplainOpen(true)}
              className="text-[11px] underline text-sky-300 hover:text-sky-300 font-medium ml-2"
            >
              Explain Error
            </button>
          </div>
        )}

        {recoveryMsg && (
          <div className="mt-4 p-3 rounded-lg bg-emerald-950/40 border border-emerald-800/50 text-emerald-300 text-xs flex items-center gap-2">
            <CheckCircle className="w-4 h-4 text-emerald-400 flex-shrink-0" />
            <span>{recoveryMsg}</span>
          </div>
        )}

        {!recoveryOpen ? (
          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            {!mfaChallengeToken ? (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Operator Email</label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="w-full pl-9 pr-3 py-2 text-xs rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-300/60 focus:ring-1 focus:ring-cyan-500"
                      placeholder="analyst@defense.org"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">Security Credential / Password</label>
                  <div className="relative">
                    <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                    <input
                      type="password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full pl-9 pr-3 py-2 text-xs rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-300/60 focus:ring-1 focus:ring-cyan-500"
                      placeholder="••••••••••••"
                    />
                  </div>
                </div>
              </>
            ) : (
              <div>
                <label className="block text-xs font-medium text-sky-300 mb-1 flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4" /> Multi-Factor Verification Code
                </label>
                <input
                  type="text"
                  required
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-900 border border-cyan-700 text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-300/60"
                  placeholder="Enter 6-digit TOTP or backup code"
                />
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => {
                  setRecoveryOpen(true);
                  setError(null);
                }}
                className="text-[11px] text-sky-300 hover:underline flex items-center gap-1"
              >
                <KeyRound className="w-3 h-3" /> Forgot password / Recover account?
              </button>
            </div>

            <div className="pt-1">
              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 px-4 rounded-lg bg-sky-300 hover:bg-sky-200 text-slate-950 font-semibold text-xs tracking-wider uppercase flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
              >
                {loading ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    Authenticating...
                  </>
                ) : (
                  <>
                    {mfaChallengeToken ? "Verify MFA Code" : "Access Sentinel Console"}
                    <ArrowRight className="w-4 h-4" />
                  </>
                )}
              </button>
            </div>
          </form>
        ) : (
          <div className="mt-6 space-y-4 text-xs">
            <form onSubmit={handleRecoveryRequest} className="space-y-2.5 p-3 rounded-lg bg-white/[0.03] border border-white/[0.08]">
              <div className="font-semibold text-slate-200">1. Request Password Recovery Token</div>
              <input
                type="email"
                required
                value={recoveryEmail}
                onChange={(e) => setRecoveryEmail(e.target.value)}
                placeholder="operator@defense.org"
                className="w-full px-3 py-2 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200"
              />
              <button type="submit" className="w-full py-2 rounded bg-slate-800 hover:bg-slate-700 text-sky-300 font-semibold">
                Request Recovery Instructions
              </button>
            </form>

            <form onSubmit={handleRecoveryConfirm} className="space-y-2.5 p-3 rounded-lg bg-white/[0.03] border border-white/[0.08]">
              <div className="font-semibold text-slate-200">2. Confirm Recovery Token</div>
              <input
                type="text"
                required
                value={recoveryToken}
                onChange={(e) => setRecoveryToken(e.target.value)}
                placeholder="Recovery token"
                className="w-full px-3 py-2 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200"
              />
              <input
                type="password"
                required
                value={recoveryNewPass}
                onChange={(e) => setRecoveryNewPass(e.target.value)}
                placeholder="New password (min 12 chars)"
                className="w-full px-3 py-2 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200"
              />
              <button type="submit" className="w-full py-2 rounded bg-sky-300 hover:bg-sky-200 text-slate-950 font-semibold">
                Reset Password
              </button>
            </form>

            <button
              type="button"
              onClick={() => setRecoveryOpen(false)}
              className="w-full text-center text-slate-400 hover:text-sky-300 text-[11px]"
            >
              Back to Sign In
            </button>
          </div>
        )}

        <div className="mt-6 pt-4 border-t border-slate-800/80 text-center text-xs text-slate-400 space-y-2">
          <div>
            New deployment?{" "}
            <a href="/register" className="text-sky-300 hover:underline font-medium">
              Register initial administrator
            </a>
          </div>
          <div className="flex items-center justify-center gap-4 text-[11px] text-slate-500">
            <a href="/privacy" className="hover:text-slate-300">Privacy</a>
            <a href="/terms" className="hover:text-slate-300">Terms</a>
            <a href="/security" className="hover:text-slate-300">Security</a>
          </div>
        </div>
      </div>

      <ExplainErrorModal
        isOpen={explainOpen}
        onClose={() => setExplainOpen(false)}
        errorMessage={error || "Authentication failure"}
        moduleName="Authentication"
        errorCode="AUTH_ERR_401"
      />
    </div>
  );
}
