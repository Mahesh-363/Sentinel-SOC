"use client";

import React, { useState, useEffect } from "react";
import { AppShell } from "../../components/layout/AppShell";
import { fetchApi } from "../../lib/api";
import { formatLocalDateTime } from "../../lib/date";
import { Bell, Check, CheckCheck, RefreshCw, AlertTriangle, ShieldAlert, AlertOctagon, Mail, Sliders, Lock } from "lucide-react";

export default function NotificationsPage() {
  const [notifications, setNotifications] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [smtpStatus, setSmtpStatus] = useState<any>(null);
  const [prefs, setPrefs] = useState<any>({
    min_severity: "Medium",
    in_app_enabled: true,
    email_enabled: false,
    recipient_email: "",
    suppression_window_seconds: 300,
  });
  const [savingPrefs, setSavingPrefs] = useState(false);
  const [prefMsg, setPrefMsg] = useState<string | null>(null);

  const loadNotifications = async () => {
    try {
      const [data, prefData, smtpData] = await Promise.all([
        fetchApi("/notifications"),
        fetchApi("/notifications/preferences").catch(() => null),
        fetchApi("/notifications/smtp-status").catch(() => null),
      ]);
      setNotifications(data || []);
      if (prefData) setPrefs(prefData);
      if (smtpData) setSmtpStatus(smtpData);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadNotifications();
  }, []);

  const handleMarkRead = async (id: string) => {
    try {
      await fetchApi(`/notifications/${id}/read`, { method: "PATCH" });
      loadNotifications();
    } catch (e) {}
  };

  const handleMarkAllRead = async () => {
    try {
      await fetchApi("/notifications/mark-all-read", { method: "POST" });
      loadNotifications();
    } catch (e) {}
  };

  const handleSavePrefs = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingPrefs(true);
    setPrefMsg(null);
    try {
      const updated = await fetchApi("/notifications/preferences", {
        method: "PUT",
        body: JSON.stringify({
          min_severity: prefs.min_severity,
          in_app_enabled: Boolean(prefs.in_app_enabled),
          email_enabled: Boolean(prefs.email_enabled),
          recipient_email: prefs.recipient_email || null,
          suppression_window_seconds: Number(prefs.suppression_window_seconds || 300),
        }),
      });
      setPrefs(updated);
      setPrefMsg("Notification preferences saved.");
    } catch (err: any) {
      setPrefMsg(`Failed to save preferences: ${err.message}`);
    } finally {
      setSavingPrefs(false);
    }
  };

  return (
    <AppShell>
      <div className="space-y-6 max-w-4xl">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center gap-2">
              <Bell className="w-5 h-5 text-sky-300" />
              Notifications &amp; Security Broadcasts
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              In-app alerting queue with tenant isolation, storm suppression, and optional TLS SMTP
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={loadNotifications}
              className="p-2 rounded-lg bg-white/[0.04] border border-white/[0.09] text-slate-300 hover:text-sky-300"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              onClick={handleMarkAllRead}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/[0.04] border border-white/[0.09] hover:border-slate-700 text-slate-300 text-xs font-semibold transition-colors"
            >
              <CheckCheck className="w-4 h-4" />
              <span>Mark All as Read</span>
            </button>
          </div>
        </div>

        {/* Optional SMTP Status & Notification Preferences */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="rounded-2xl soc-glass-panel p-4 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                <Mail className="w-4 h-4 text-sky-300" /> Optional SMTP Delivery Status
              </span>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                  smtpStatus?.email_enabled && smtpStatus?.smtp_configured
                    ? "bg-emerald-950/60 text-emerald-300 border-emerald-800"
                    : "bg-slate-900 text-slate-400 border-slate-700"
                }`}
              >
                {smtpStatus?.email_enabled && smtpStatus?.smtp_configured ? "Enabled (TLS)" : "Disabled by Default"}
              </span>
            </div>
            <p className="text-slate-400">
              {smtpStatus?.email_enabled && smtpStatus?.smtp_configured
                ? `Outbound TLS SMTP relay configured (${smtpStatus.smtp_host}:${smtpStatus.smtp_port}).`
                : "Email delivery remains disabled until EMAIL_ENABLED and SMTP_HOST are configured on the server."}
            </p>
            <div className="flex items-center gap-1.5 text-[11px] text-slate-500 pt-1">
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
              <span>Stored SMTP credentials are never exposed to the browser.</span>
            </div>
          </div>

          <form onSubmit={handleSavePrefs} className="rounded-2xl soc-glass-panel p-4 space-y-3 text-xs">
            <div className="font-semibold text-slate-200 flex items-center gap-1.5">
              <Sliders className="w-4 h-4 text-sky-300" /> Notification Preferences
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-slate-400 mb-1">Min Severity</label>
                <select
                  aria-label="Minimum notification severity"
                  value={prefs.min_severity || "Medium"}
                  onChange={(e) => setPrefs({ ...prefs, min_severity: e.target.value })}
                  className="w-full px-2.5 py-1.5 rounded bg-white/[0.04] border border-white/10 text-slate-200"
                >
                  <option value="Informational">Informational</option>
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Suppression (sec)</label>
                <input
                  type="number"
                  min={0}
                  max={86400}
                  aria-label="Suppression window seconds"
                  value={prefs.suppression_window_seconds ?? 300}
                  onChange={(e) => setPrefs({ ...prefs, suppression_window_seconds: Number(e.target.value) })}
                  className="w-full px-2.5 py-1.5 rounded bg-white/[0.04] border border-white/10 text-slate-200"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-1.5 text-slate-300">
                <input
                  type="checkbox"
                  checked={Boolean(prefs.in_app_enabled)}
                  onChange={(e) => setPrefs({ ...prefs, in_app_enabled: e.target.checked })}
                />
                In-App
              </label>
              <label className="inline-flex items-center gap-1.5 text-slate-300">
                <input
                  type="checkbox"
                  checked={Boolean(prefs.email_enabled)}
                  onChange={(e) => setPrefs({ ...prefs, email_enabled: e.target.checked })}
                />
                Email (when SMTP enabled)
              </label>
              <input
                type="email"
                placeholder="Recipient email"
                value={prefs.recipient_email || ""}
                onChange={(e) => setPrefs({ ...prefs, recipient_email: e.target.value })}
                className="flex-1 min-w-[160px] px-2.5 py-1 rounded bg-white/[0.04] border border-white/10 text-slate-200"
              />
              <button
                type="submit"
                disabled={savingPrefs}
                className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold disabled:opacity-50"
              >
                {savingPrefs ? "Saving..." : "Save Preferences"}
              </button>
            </div>
            {prefMsg && <div className="text-[11px] text-sky-300">{prefMsg}</div>}
          </form>
        </div>

        {/* Notifications List */}
        <div className="rounded-2xl soc-glass-panel overflow-hidden shadow-sm divide-y divide-white/[0.06]">
          {notifications.length > 0 ? (
            notifications.map((n) => (
              <div
                key={n.id}
                className={`p-4 flex items-start justify-between gap-4 transition-colors ${
                  n.is_read ? "opacity-75 bg-[#0F172A]" : "bg-slate-900/40"
                }`}
              >
                <div className="flex items-start gap-3">
                  <div className="mt-0.5">
                    {n.severity === "Critical" ? (
                      <AlertOctagon className="w-5 h-5 text-red-500" />
                    ) : n.severity === "High" ? (
                      <ShieldAlert className="w-5 h-5 text-orange-400" />
                    ) : (
                      <AlertTriangle className="w-5 h-5 text-amber-400" />
                    )}
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm text-slate-200">{n.title}</span>
                      {!n.is_read && (
                        <span className="w-2 h-2 rounded-full bg-cyan-400"></span>
                      )}
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{n.message}</p>
                    <div className="flex items-center gap-3 text-[11px] text-slate-500 pt-1">
                      <span>{formatLocalDateTime(n.created_at)}</span>
                      <span>•</span>
                      <span className="uppercase">{n.notification_type}</span>
                      {n.delivery_status && (
                        <>
                          <span>•</span>
                          <span className="font-mono text-slate-400">{n.delivery_status}</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                {!n.is_read && (
                  <button
                    onClick={() => handleMarkRead(n.id)}
                    className="flex-shrink-0 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium flex items-center gap-1"
                  >
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Mark Read</span>
                  </button>
                )}
              </div>
            ))
          ) : (
            <div className="py-12 text-center text-slate-500 text-xs">
              {loading ? "Loading notification broadcasts..." : "No notifications in your inbox."}
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
