"use client";

import React, { useState, useEffect, useCallback } from "react";
import { fetchApi } from "../../lib/api";
import { useAuth } from "../../lib/auth-context";
import { formatLocalDateTime } from "../../lib/date";
import { Key, Trash2, UserPlus, Laptop, AlertTriangle, CheckCircle } from "lucide-react";
import { MFASettingsCard } from "./MFASettingsCard";
import { PrivacyRetentionTab } from "./PrivacyRetentionTab";

export function SecurityGovernanceTabs({ activeTab }: { activeTab: "security" | "privacy" }) {
  const { demoMode, setDemoModeState } = useAuth();
  const [sessions, setSessions] = useState<any[]>([]);
  const [secrets, setSecrets] = useState<any[]>([]);
  const [secretProvider, setSecretProvider] = useState("abuseipdb");
  const [secretName, setSecretName] = useState("");
  const [secretValue, setSecretValue] = useState("");
  const [invites, setInvites] = useState<any[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("Analyst");
  const [lastInviteToken, setLastInviteToken] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadSecurityData = useCallback(async () => {
    try {
      const [sess, sec, inv] = await Promise.all([
        fetchApi("/auth/sessions").catch(() => []),
        fetchApi("/secrets").catch(() => []),
        fetchApi("/organizations/invites").catch(() => []),
      ]);
      setSessions(sess || []);
      setSecrets(sec || []);
      setInvites(inv || []);
    } catch {}
  }, []);

  useEffect(() => {
    loadSecurityData();
  }, [loadSecurityData]);

  if (activeTab === "privacy") {
    return <PrivacyRetentionTab />;
  }

  const handleToggleDemo = async () => {
    try {
      const nextState = !demoMode;
      await fetchApi("/demo-mode", { method: "POST", body: JSON.stringify({ enabled: nextState }) });
      setDemoModeState(nextState);
      setStatusMsg(nextState ? "Demo Mode enabled with isolated synthetic telemetry." : "Demo Mode disabled and demo data purged.");
    } catch (e: any) {
      alert(e.message || "Demo Mode toggle failed");
    }
  };

  const handleSaveSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await fetchApi("/secrets", { method: "POST", body: JSON.stringify({ provider: secretProvider, name: secretName, secret_value: secretValue }) });
      setSecretName("");
      setSecretValue("");
      setStatusMsg("Integration secret encrypted and stored securely.");
      loadSecurityData();
    } catch (e: any) {
      alert(e.message);
    }
  };

  const handleCreateInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetchApi("/organizations/invites", { method: "POST", body: JSON.stringify({ email: inviteEmail, role: inviteRole }) });
      setInviteEmail("");
      setLastInviteToken(res.invite_token || null);
      loadSecurityData();
    } catch (e: any) {
      alert(e.message);
    }
  };

  return (
    <div className="space-y-6 text-xs">
      {statusMsg && (
        <div className="p-3 rounded-lg bg-emerald-950/50 border border-emerald-800/60 text-emerald-300 flex items-center gap-2">
          <CheckCircle className="w-4 h-4 text-emerald-400" />
          <span>{statusMsg}</span>
        </div>
      )}

      <div className="p-5 rounded-2xl soc-glass-panel flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" /> Explicit Demo Mode Control
          </h2>
          <p className="text-slate-400 mt-0.5">Keep Real Mode clean for live telemetry. Turn Demo Mode on only for sandbox training.</p>
        </div>
        <button onClick={handleToggleDemo} className={`px-4 py-2 rounded-lg font-semibold ${demoMode ? "bg-amber-500/20 border border-amber-500 text-amber-300" : "bg-sky-300 hover:bg-sky-200 text-slate-950"}`}>
          {demoMode ? "Disable Demo Mode & Purge Samples" : "Enable Demo Mode"}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <MFASettingsCard onStatus={setStatusMsg} />

        <div className="p-5 rounded-2xl soc-glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2"><UserPlus className="w-4 h-4 text-sky-300" /> Invite Organization Member</h3>
          <form onSubmit={handleCreateInvite} className="flex flex-wrap gap-2">
            <input type="email" required value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} placeholder="colleague@company.com" className="flex-1 min-w-[180px] px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" />
            <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value)} className="px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200">
              <option value="Owner">Owner</option>
              <option value="Admin">Admin</option>
              <option value="Analyst">Analyst</option>
              <option value="Viewer">Viewer</option>
            </select>
            <button type="submit" className="px-3 py-1.5 rounded bg-cyan-500 text-slate-950 font-semibold">Send Invite</button>
          </form>
          {lastInviteToken && <div className="p-2.5 rounded bg-slate-950 border border-cyan-800/60 font-mono text-[11px] text-sky-300 break-all">Invite Token: {lastInviteToken}</div>}
          <div className="space-y-1.5 max-h-32 overflow-y-auto">
            {invites.map((inv) => (
              <div key={inv.id} className="flex items-center justify-between p-2 rounded bg-white/[0.03] border border-white/[0.08]">
                <span>{inv.email} ({inv.role})</span>
                <span className="uppercase text-[10px] text-slate-400">{inv.status}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-2xl soc-glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2"><Key className="w-4 h-4 text-sky-300" /> Encrypted Integration Secrets Vault</h3>
          <form onSubmit={handleSaveSecret} className="space-y-2">
            <div className="grid grid-cols-2 gap-2">
              <input value={secretProvider} onChange={(e) => setSecretProvider(e.target.value)} placeholder="Provider" className="px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" required />
              <input value={secretName} onChange={(e) => setSecretName(e.target.value)} placeholder="Secret name" className="px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" required />
            </div>
            <div className="flex gap-2">
              <input type="password" value={secretValue} onChange={(e) => setSecretValue(e.target.value)} placeholder="API key or token (encrypted at rest)" className="flex-1 px-3 py-1.5 rounded bg-white/[0.04] border border-white/[0.09] text-slate-200" required />
              <button type="submit" className="px-3 py-1.5 rounded bg-cyan-500 text-slate-950 font-semibold">Encrypt &amp; Save</button>
            </div>
          </form>
          <div className="space-y-1.5">
            {secrets.map((s) => (
              <div key={s.id} className="flex items-center justify-between p-2 rounded bg-white/[0.03] border border-white/[0.08]">
                <div><span className="font-semibold text-slate-200">{s.name}</span> <span className="text-slate-500">({s.provider})</span> <code className="text-sky-300 ml-1">{s.key_hint}</code></div>
                <button onClick={() => fetchApi(`/secrets/${s.id}`, { method: "DELETE" }).then(loadSecurityData)} className="text-red-400 hover:text-red-300"><Trash2 className="w-3.5 h-3.5" /></button>
              </div>
            ))}
          </div>
        </div>

        <div className="p-5 rounded-2xl soc-glass-panel space-y-3">
          <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2"><Laptop className="w-4 h-4 text-sky-300" /> Active Operator Sessions ({sessions.length})</h3>
          <div className="space-y-1.5 max-h-52 overflow-y-auto">
            {sessions.map((s) => (
              <div key={s.id} className="flex items-center justify-between p-2 rounded bg-white/[0.03] border border-white/[0.08]">
                <div>
                  <div className="text-slate-200 font-mono text-[11px]">{s.ip_address || "Local"} — {s.is_revoked ? "Revoked" : "Active"}</div>
                  <div className="text-slate-500 text-[10px]">Created {formatLocalDateTime(s.created_at)}</div>
                </div>
                {!s.is_revoked && (
                  <button onClick={() => fetchApi(`/auth/sessions/${s.id}`, { method: "DELETE" }).then(loadSecurityData)} className="px-2 py-1 rounded border border-red-800 text-red-400 text-[10px]">Revoke</button>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
