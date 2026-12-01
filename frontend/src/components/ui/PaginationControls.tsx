"use client";

import React from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";

interface PaginationControlsProps {
  total: number;
  limit: number;
  offset: number;
  onPageChange: (newOffset: number) => void;
  label?: string;
}

export function PaginationControls({
  total,
  limit,
  offset,
  onPageChange,
  label = "records",
}: PaginationControlsProps) {
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const start = total === 0 ? 0 : offset + 1;
  const end = Math.min(total, offset + limit);

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-t border-slate-800 bg-slate-900/40 text-xs text-slate-400">
      <div>
        Showing <span className="font-mono text-slate-200">{start}–{end}</span> of{" "}
        <span className="font-mono text-slate-200">{total}</span> {label}
      </div>
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => onPageChange(Math.max(0, offset - limit))}
          disabled={offset <= 0}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-500 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
          <span>Previous</span>
        </button>
        <span className="font-mono text-slate-300 px-1">
          Page {currentPage} / {totalPages}
        </span>
        <button
          type="button"
          onClick={() => onPageChange(offset + limit)}
          disabled={offset + limit >= total}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-500 disabled:opacity-40 disabled:cursor-not-allowed"
        >
          <span>Next</span>
          <ChevronRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
