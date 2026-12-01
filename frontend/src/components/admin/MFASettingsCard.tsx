"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { AlertTriangle, CheckCircle, Copy, Eye, EyeOff, Key, RefreshCw, ShieldCheck, X } from "lucide-react";
import { fetchApi } from "../../lib/api";
import { useAuth } from "../../lib/auth-context";
import { MfaBackupCodesBox } from "./MfaBackupCodesBox";

interface PendingMfaSetup {
  secret: string;
  otpauth_uri: string;
  expires_at?: string;
  expires_in_seconds: number;
}

export function MFASettingsCard({ onStatus }: { onStatus?: (msg: string | null) => void }) {
  const { user, refreshUserData } = useAuth();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const [mfaEnabled, setMfaEnabled] = useState(Boolean(user?.mfa_enabled));
  const [backupRemaining, setBackupRemaining] = useState<number>(user?.backup_codes_remaining ?? 0);
  const [mfaSetup, setMfaSetup] = useState<PendingMfaSetup | null>(null);
  const [secondsRemaining, setSecondsRemaining] = useState<number>(0);
  const [showManualKey, setShowManualKey] = useState(false);
  const [verifyCode, setVerifyCode] = useState("");

  const [reauthMode, setReauthMode] = useState<null | "reenroll" | "regenerate">(null);
  const [reauthPassword, setReauthPassword] = useState("");
  const [reauthCode, setReauthCode] = useState("");

  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");

  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedNotice, setCopiedNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const clearCanvas = useCallback(() => {
    const canvas = canvasRef.current;
    if (canvas) {
      const ctx = canvas.getContext("2d");
      ctx?.clearRect(0, 0, canvas.width, canvas.height);
    }
  }, []);

  const clearPendingSetup = useCallback(() => {
    setMfaSetup(null);
    setShowManualKey(false);
    setVerifyCode("");
    setSecondsRemaining(0);
    clearCanvas();
  }, [clearCanvas]);

  const clearAllSensitiveState = useCallback(() => {
    clearPendingSetup();
    setBackupCodes([]);
    setReauthMode(null);
    setReauthPassword("");
    setReauthCode("");
    setDisablePassword("");
    setDisableCode("");
  }, [clearPendingSetup]);

  const syncProfile = useCallback(async () => {
    try {
      const me = await fetchApi("/auth/me");
      setMfaEnabled(Boolean(me?.mfa_enabled));
      setBackupRemaining(Number(me?.backup_codes_remaining || 0));
    } catch {}
  }, []);

  useEffect(() => {
    syncProfile();
  }, [syncProfile]);

  useEffect(() => {
    return () => clearAllSensitiveState();
  }, [clearAllSensitiveState]);

  useEffect(() => {
    if (!mfaSetup?.otpauth_uri || !canvasRef.current) return;
    let cancelled = false;
    QRCode.toCanvas(
      canvasRef.current,
      mfaSetup.otpauth_uri,
      { width: 208, margin: 2, errorCorrectionLevel: "M", color: { dark: "#0f172a", light: "#ffffff" } },
      (err) => {
        if (!cancelled && err) {
          setErrorMsg("Unable to render local QR code canvas. Use the manual setup key fallback.");
        }
      }
    );
    return () => {
      cancelled = true;
    };
  }, [mfaSetup]);

  useEffect(() => {
    if (!mfaSetup) return;
    const targetMs = mfaSetup.expires_at
      ? Date.parse(mfaSetup.expires_at)
      : Date.now() + (mfaSetup.expires_in_seconds || 600) * 1000;

    const tick = () => {
      const left = Math.max(0, Math.floor((targetMs - Date.now()) / 1000));
      setSecondsRemaining(left);
      if (left <= 0) {
        clearPendingSetup();
        setErrorMsg("Pending MFA enrollment expired after 10 minutes. Start a fresh enrollment.");
      }
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [mfaSetup, clearPendingSetup]);

  const formatTimer = (totalSec: number) => {
    const mins = Math.floor(totalSec / 60);
    const secs = totalSec % 60;
    return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  };

  const copyText = async (value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedNotice(`${label} copied`);
      window.setTimeout(() => setCopiedNotice(null), 2000);
    } catch {
      setErrorMsg("Clipboard access denied; copy manually while displayed.");
    }
  };

  const startFreshEnrollment = async (password?: string, code?: string) => {
    setBusy(true);
    setErrorMsg(null);
    onStatus?.(null);
    try {
      const init: RequestInit = { method: "POST" };
      if (password && code) {
        init.body = JSON.stringify({ password, code });
      }
      const res: PendingMfaSetup = await fetchApi("/auth/mfa/setup", init);
      setBackupCodes([]);
      setReauthMode(null);
      setReauthPassword("");
      setReauthCode("");
      setVerifyCode("");
      setShowManualKey(false);
      setMfaSetup(res);
    } catch (e: any) {
      setErrorMsg(e.message || "Failed to initialize TOTP enrollment");
    } finally {
      setBusy(false);
    }
  };

  const handlePrimaryAction = () => {
    setErrorMsg(null);
    if (mfaEnabled) {
      setReauthPassword("");
      setReauthCode("");
      setReauthMode("reenroll");
    } else {
      startFreshEnrollment();
    }
  };

  const handleReauthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (reauthMode === "reenroll") {
      await startFreshEnrollment(reauthPassword, reauthCode);
      return;
    }
    if (reauthMode === "regenerate") {
      setBusy(true);
      setErrorMsg(null);
      try {
        const res = await fetchApi("/auth/mfa/backup-codes/regenerate", {
          method: "POST",
          body: JSON.stringify({ password: reauthPassword, code: reauthCode }),
        });
        setBackupCodes(res.backup_codes || []);
        setBackupRemaining(Number(res.backup_codes_remaining || 0));
        setReauthMode(null);
        setReauthPassword("");
        setReauthCode("");
        await refreshUserData();
        onStatus?.("Generated fresh backup codes and invalidated previous codes.");
      } catch (e: any) {
        setErrorMsg(e.message || "Backup code regeneration failed");
      } finally {
        setBusy(false);
      }
    }
  };

  const handleEnableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await fetchApi("/auth/mfa/enable", {
        method: "POST",
        body: JSON.stringify({ code: verifyCode.trim() }),
      });
      clearPendingSetup();
      setBackupCodes(res.backup_codes || []);
      setBackupRemaining(Number(res.backup_codes_remaining ?? (res.backup_codes?.length || 0)));
      setMfaEnabled(true);
      await Promise.all([syncProfile(), refreshUserData()]);
      onStatus?.("TOTP MFA enabled. Store your one-time backup codes in a safe location.");
    } catch (e: any) {
      setErrorMsg(e.message || "Invalid verification code");
    } finally {
      setBusy(false);
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      await fetchApi("/auth/mfa/disable", {
        method: "POST",
        body: JSON.stringify({ password: disablePassword, code: disableCode.trim() || undefined }),
      });
      clearAllSensitiveState();
      setMfaEnabled(false);
      setBackupRemaining(0);
      await Promise.all([syncProfile(), refreshUserData()]);
      onStatus?.("MFA disabled on your account.");
    } catch (e: any) {
      setErrorMsg(e.message || "Failed to disable MFA");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="p-5 rounded-2xl soc-glass-panel space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
            <ShieldCheck className={`w-4 h-4 ${mfaEnabled ? "text-emerald-400" : "text-sky-300"}`} />
            Multi-Factor Authentication (TOTP)
          </h3>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Status: <span className={mfaEnabled ? "text-emerald-400 font-semibold" : "text-amber-300 font-semibold"}>{mfaEnabled ? "Enabled" : "Not Enabled"}</span>
            {mfaEnabled && <span className="ml-2 text-slate-500">({backupRemaining} backup codes remaining)</span>}
          </p>
        </div>
        {!mfaSetup && (
          <div className="flex flex-wrap gap-2">
            {mfaEnabled && (
              <button
                type="button"
                disabled={busy}
                onClick={() => { setErrorMsg(null); setReauthPassword(""); setReauthCode(""); setReauthMode("regenerate"); }}
                className="px-2.5 py-1.5 rounded border border-slate-700 hover:border-cyan-600 text-slate-200 font-medium flex items-center gap-1"
              >
                <Key className="w-3.5 h-3.5 text-sky-300" /> Regenerate Backup Codes
              </button>
            )}
            <button
              type="button"
              disabled={busy}
              onClick={handlePrimaryAction}
              className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold flex items-center gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              {mfaEnabled ? "Rotate / Re-enroll TOTP" : "Configure TOTP"}
            </button>
          </div>
        )}
      </div>

      {errorMsg && (
        <div className="p-2.5 rounded-lg bg-red-950/50 border border-red-800/70 text-red-300 flex items-center justify-between gap-2 text-[11px]">
          <span className="flex items-center gap-1.5"><AlertTriangle className="w-3.5 h-3.5 shrink-0" /> {errorMsg}</span>
          <button type="button" onClick={() => setErrorMsg(null)} className="text-red-400 hover:text-red-200"><X className="w-3.5 h-3.5" /></button>
        </div>
      )}

      {copiedNotice && (
        <div className="p-2 rounded bg-emerald-950/50 border border-emerald-800/60 text-emerald-300 flex items-center gap-1.5 text-[11px]">
          <CheckCircle className="w-3.5 h-3.5" /> {copiedNotice}
        </div>
      )}

      {reauthMode && !mfaSetup && (
        <form onSubmit={handleReauthSubmit} className="space-y-3 p-3.5 rounded-lg bg-white/[0.03] border border-white/[0.08]">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-200">
              {reauthMode === "reenroll" ? "Confirm Current Credentials Before Rotating TOTP" : "Confirm Current Credentials to Regenerate Backup Codes"}
            </span>
            <button type="button" onClick={() => { setReauthMode(null); setReauthPassword(""); setReauthCode(""); }} className="text-slate-400 hover:text-slate-200">Cancel</button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input type="password" value={reauthPassword} onChange={(e) => setReauthPassword(e.target.value)} placeholder="Current password" className="px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" required />
            <input value={reauthCode} onChange={(e) => setReauthCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="Current 6-digit TOTP code" className="px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200 font-mono" required />
          </div>
          <button type="submit" disabled={busy} className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
            {reauthMode === "reenroll" ? "Verify & Generate Fresh QR" : "Verify & Regenerate Codes"}
          </button>
        </form>
      )}

      {mfaSetup && (
        <form onSubmit={handleEnableMfa} className="space-y-3 p-3.5 rounded-lg bg-slate-950 border border-cyan-900/60">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-slate-100">Scan QR Code in Google Authenticator / TOTP App</span>
            <span className="font-mono text-[11px] text-amber-300">Expires in {formatTimer(secondsRemaining)}</span>
          </div>
          <div className="flex flex-col sm:flex-row items-center gap-4">
            <div className="p-2.5 rounded-lg bg-white border border-slate-700 shrink-0">
              <canvas ref={canvasRef} aria-label="TOTP Authenticator QR Code" className="block" />
            </div>
            <div className="space-y-2 text-[11px] text-slate-300 flex-1">
              <p>Open your authenticator app, tap <strong className="text-slate-100">+</strong>, and scan this locally generated QR code. Secrets are never cached or sent externally.</p>
              <button type="button" onClick={() => setShowManualKey((v) => !v)} className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-300 underline">
                {showManualKey ? <><EyeOff className="w-3 h-3" /> Hide manual setup key</> : <><Eye className="w-3 h-3" /> Can&apos;t scan? Show manual setup key</>}
              </button>
              {showManualKey && (
                <div className="flex items-center gap-2 p-2 rounded bg-white/[0.04] border border-white/[0.09]">
                  <code className="text-sky-300 font-mono break-all select-all">{mfaSetup.secret}</code>
                  <button type="button" onClick={() => copyText(mfaSetup.secret, "Setup key")} className="p-1 rounded hover:bg-slate-800 text-slate-300" title="Copy setup key"><Copy className="w-3.5 h-3.5" /></button>
                </div>
              )}
            </div>
          </div>
          <div className="flex flex-wrap gap-2 pt-1">
            <input value={verifyCode} onChange={(e) => setVerifyCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="Enter 6-digit code from app" className="flex-1 min-w-[160px] px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200 font-mono" required />
            <button type="submit" disabled={busy} className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-semibold">Verify &amp; Enable</button>
            <button type="button" onClick={() => { clearPendingSetup(); setErrorMsg(null); }} className="px-3 py-1.5 rounded border border-slate-700 text-slate-300 hover:text-white">Cancel</button>
          </div>
        </form>
      )}

      <MfaBackupCodesBox codes={backupCodes} onCopy={copyText} onClear={() => setBackupCodes([])} />

      {mfaEnabled && (
        <form onSubmit={handleDisableMfa} className="flex flex-wrap gap-2 pt-2 border-t border-slate-800">
          <input type="password" value={disablePassword} onChange={(e) => setDisablePassword(e.target.value)} placeholder="Current password" className="flex-1 min-w-[140px] px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" required />
          <input value={disableCode} onChange={(e) => setDisableCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" placeholder="TOTP or backup code" className="w-40 px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200 font-mono" required />
          <button type="submit" disabled={busy} className="px-3 py-1.5 rounded border border-red-800 text-red-400 hover:bg-red-950/40">Disable MFA</button>
        </form>
      )}
    </div>
  );
}
