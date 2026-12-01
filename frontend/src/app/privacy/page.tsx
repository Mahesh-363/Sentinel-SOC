import React from "react";
import { PublicTrustLayout } from "../../components/PublicTrustLayout";

export default function PrivacyPage() {
  return (
    <PublicTrustLayout
      title="Privacy Policy & Data Handling"
      subtitle="Transparency on security telemetry, retention, and account data deletion."
    >
      {/* M7: Draft notice — owner must review before public commercial launch */}
      <section className="p-3 rounded-lg bg-amber-950/40 border border-amber-700/60 text-amber-200 text-xs mb-2">
        <strong>⚠ DRAFT</strong> — This privacy policy is a template pending legal review and owner completion. It must be reviewed and approved by a qualified legal professional before public commercial use.
      </section>
      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">1. Telemetry &amp; Security Data Collected</h2>
        <p>
          Sentinel SOC collects only security-relevant telemetry configured by your organization: endpoint host posture
          checks, installed software inventory for vulnerability matching, OS security event logs (Windows Event Log / Linux auth logs),
          active network connection samples, and authorized local-network discovery results.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">2. Ingestion-Time Redaction &amp; Minimization</h2>
        <p>
          Incoming security events undergo automated pattern redaction to strip Bearer tokens, passwords, JWTs, private keys,
          and AWS access keys prior to persistence. Sentinel SOC does not sell personal data or send telemetry to paid third-party advertising networks.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">3. Data Retention &amp; Account Deletion</h2>
        <p>
          Security events are retained for 90 days by default (audit logs for 365 days), except where evidence is preserved under an active
          incident investigation or legal hold. Account holders may export or delete their account data via Privacy settings.
        </p>
      </section>
    </PublicTrustLayout>
  );
}
