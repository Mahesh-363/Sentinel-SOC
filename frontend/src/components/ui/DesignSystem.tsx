"use client";

import React from "react";
import { AlertTriangle, Inbox, Loader2 } from "lucide-react";

export type SemanticTone =
  | "ice"
  | "cyan"
  | "teal"
  | "emerald"
  | "green"
  | "blue"
  | "amber"
  | "red"
  | "slate";

const TONE_CLASSES: Record<SemanticTone, string> = {
  ice: "bg-sky-400/10 text-sky-300 border-sky-300/25",
  cyan: "bg-sky-400/10 text-sky-300 border-sky-300/25",
  teal: "bg-teal-400/10 text-teal-300 border-teal-300/25",
  emerald: "bg-emerald-400/10 text-emerald-300 border-emerald-400/25",
  green: "bg-emerald-400/10 text-emerald-300 border-emerald-400/25",
  blue: "bg-blue-400/10 text-blue-300 border-blue-400/25",
  amber: "bg-amber-400/10 text-amber-300 border-amber-400/25",
  red: "bg-red-500/12 text-red-300 border-red-400/30",
  slate: "bg-white/[0.05] text-slate-300 border-white/10",
};

const ICON_TONE_CLASSES: Record<SemanticTone, string> = {
  ice: "bg-sky-400/10 text-sky-300 border-sky-300/25",
  cyan: "bg-sky-400/10 text-sky-300 border-sky-300/25",
  teal: "bg-teal-400/10 text-teal-300 border-teal-300/25",
  emerald: "bg-emerald-400/10 text-emerald-300 border-emerald-400/25",
  green: "bg-emerald-400/10 text-emerald-300 border-emerald-400/25",
  blue: "bg-blue-400/10 text-blue-300 border-blue-400/25",
  amber: "bg-amber-400/10 text-amber-300 border-amber-400/25",
  red: "bg-red-500/12 text-red-300 border-red-400/25",
  slate: "bg-white/[0.06] text-slate-300 border-white/10",
};

export function GlassPanel({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return <div className={`soc-glass-panel rounded-2xl ${className}`}>{children}</div>;
}

export function GlassCard({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return <div className={`soc-glass-card rounded-2xl ${className}`}>{children}</div>;
}

export function StatusBadge({
  children,
  tone = "slate",
  dot = false,
  className = "",
}: {
  children: React.ReactNode;
  tone?: SemanticTone;
  dot?: boolean;
  className?: string;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border text-[11px] font-medium tracking-tight ${TONE_CLASSES[tone]} ${className}`}
    >
      {dot && <span className="w-1.5 h-1.5 rounded-full bg-current opacity-90" />}
      {children}
    </span>
  );
}

export function PageHeader({
  title,
  subtitle,
  icon,
  moduleCode,
  actions,
}: {
  title: string;
  subtitle?: string;
  icon?: React.ReactNode;
  moduleCode?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-1">
      <div className="flex items-start gap-3.5 min-w-0">
        {icon && (
          <div className="w-10 h-10 rounded-xl bg-sky-400/10 border border-sky-300/25 flex items-center justify-center text-sky-300 shrink-0">
            {icon}
          </div>
        )}
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            {moduleCode && (
              <span className="text-[10px] font-mono font-semibold uppercase tracking-wider px-2 py-0.5 rounded-md bg-sky-400/10 text-sky-300 border border-sky-300/25">
                {moduleCode}
              </span>
            )}
            <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-slate-50 truncate">
              {title}
            </h1>
          </div>
          {subtitle && (
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">{subtitle}</p>
          )}
        </div>
      </div>
      {actions && (
        <div className="flex items-center gap-2.5 flex-wrap shrink-0">{actions}</div>
      )}
    </div>
  );
}

export function KpiCard({
  label,
  value,
  sublabel,
  icon,
  tone = "ice",
  href,
}: {
  label: string;
  value: React.ReactNode;
  sublabel?: string;
  icon?: React.ReactNode;
  tone?: SemanticTone;
  href?: string;
}) {
  const inner = (
    <div className="soc-glass-card rounded-2xl p-5 h-full flex flex-col justify-between">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
          {label}
        </span>
        {icon && (
          <div
            className={`w-8 h-8 rounded-xl border flex items-center justify-center shrink-0 ${ICON_TONE_CLASSES[tone]}`}
          >
            {icon}
          </div>
        )}
      </div>
      <div className="mt-3 text-2xl font-semibold tracking-tight text-slate-50">{value}</div>
      {sublabel && <div className="mt-1.5 text-[11px] text-slate-400 truncate">{sublabel}</div>}
    </div>
  );

  if (href) {
    return (
      <a href={href} className="block focus:outline-none">
        {inner}
      </a>
    );
  }
  return inner;
}

export function ChartCard({
  title,
  subtitle,
  loading = false,
  empty = false,
  emptyMessage = "Insufficient telemetry data for this window.",
  action,
  children,
  className = "",
}: {
  title: string;
  subtitle?: string;
  loading?: boolean;
  empty?: boolean;
  emptyMessage?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <GlassPanel className={`p-5 sm:p-6 flex flex-col ${className}`}>
      <div className="flex items-start justify-between gap-3 mb-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
          {subtitle && <p className="text-[11px] text-slate-400 mt-0.5">{subtitle}</p>}
        </div>
        {action}
      </div>
      {loading ? (
        <div className="flex-1 min-h-[230px] flex items-center justify-center text-xs text-slate-400 gap-2">
          <Loader2 className="w-4 h-4 animate-spin text-sky-300" />
          <span>Loading analytics...</span>
        </div>
      ) : empty ? (
        <div className="flex-1 min-h-[230px] flex flex-col items-center justify-center text-center px-4">
          <Inbox className="w-7 h-7 text-slate-500 mb-2" />
          <p className="text-xs text-slate-400 max-w-xs">{emptyMessage}</p>
        </div>
      ) : (
        <div className="flex-1 min-h-[230px]">{children}</div>
      )}
    </GlassPanel>
  );
}

export function EmptyState({
  title,
  description,
  icon,
  action,
}: {
  title: string;
  description?: string;
  icon?: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="soc-glass-panel rounded-2xl p-8 text-center flex flex-col items-center justify-center">
      <div className="w-11 h-11 rounded-2xl bg-white/[0.05] border border-white/10 flex items-center justify-center text-slate-400 mb-3">
        {icon || <Inbox className="w-5 h-5" />}
      </div>
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      {description && <p className="text-xs text-slate-400 mt-1 max-w-md">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="rounded-2xl bg-red-500/10 border border-red-400/30 backdrop-blur-md p-4 flex items-center justify-between gap-4 text-xs text-red-200"
    >
      <div className="flex items-center gap-2.5">
        <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <button onClick={onRetry} className="soc-btn-secondary text-[11px]">
          Retry
        </button>
      )}
    </div>
  );
}

export function SkeletonBlock({ className = "h-24 w-full" }: { className?: string }) {
  return (
    <div className={`animate-pulse rounded-2xl bg-white/[0.04] border border-white/10 ${className}`} />
  );
}
