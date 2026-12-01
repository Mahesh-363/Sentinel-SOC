import React from "react";
import { PublicTrustLayout } from "../../components/PublicTrustLayout";

export default function TermsPage() {
  return (
    <PublicTrustLayout
      title="Terms of Service"
      subtitle="Authorized use, network scanning consent, and operational responsibilities."
    >
      {/* M7: Draft notice — owner must review before public commercial launch */}
      <section className="p-3 rounded-lg bg-amber-950/40 border border-amber-700/60 text-amber-200 text-xs mb-2">
        <strong>⚠ DRAFT</strong> — These Terms of Service are a template pending legal review and owner completion. They must be reviewed and approved by a qualified legal professional before public commercial use.
      </section>
      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">1. Authorized Security Operations Only</h2>
        <p>
          You may only deploy Sentinel SOC sensors and execute network discovery or vulnerability assessments on hosts and RFC1918
          private network segments that you own or have explicit written authorization to monitor.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">2. Network Scanning Consent &amp; Scope Guardrails</h2>
        <p>
          Active LAN scanning requires an explicit, time-bounded consent record (`ScanConsent`) and enforces strict private-range scope
          and rate limits. Public internet scanning and unauthorized port probing are prohibited.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">3. No Unverified Guarantees</h2>
        <p>
          Sentinel SOC provides deterministic detection, vulnerability correlation, and human-approved response workflows on an &ldquo;as-is&rdquo; basis.
          No third-party compliance certification (such as SOC 2 or ISO 27001) is claimed unless independently audited and published by the operator.
        </p>
      </section>
    </PublicTrustLayout>
  );
}
