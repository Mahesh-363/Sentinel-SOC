"use client";

import React from "react";
import { Copy } from "lucide-react";

interface MfaBackupCodesBoxProps {
  codes: string[];
  onCopy: (text: string, label: string) => void;
  onClear: () => void;
}

export function MfaBackupCodesBox({ codes, onCopy, onClear }: MfaBackupCodesBoxProps) {
  if (codes.length === 0) return null;
  return (
    <div className="p-3.5 rounded-lg bg-amber-950/30 border border-amber-700/60 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-amber-200 font-semibold">One-Time Backup Recovery Codes (Shown Once)</span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onCopy(codes.join("\n"), "Backup codes")}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 border border-amber-700/50 text-amber-200 text-[11px]"
          >
            <Copy className="w-3 h-3" /> Copy
          </button>
          <button
            type="button"
            onClick={onClear}
            className="px-2 py-0.5 rounded border border-slate-700 text-slate-300 text-[11px]"
          >
            Done &amp; Clear
          </button>
        </div>
      </div>
      <div className="font-mono flex flex-wrap gap-2 text-amber-100">
        {codes.map((c) => (
          <span key={c} className="px-2 py-0.5 rounded bg-white/[0.03] border border-white/[0.08]">{c}</span>
        ))}
      </div>
    </div>
  );
}
