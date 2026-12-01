import React from "react";
import { PublicTrustLayout } from "../../components/PublicTrustLayout";

export default function SecurityPage() {
  return (
    <PublicTrustLayout
      title="Security Architecture & Responsible Disclosure"
      subtitle="Account protection, incident response controls, and vulnerability reporting."
    >
      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">1. Account &amp; Tenant Security</h2>
        <p>
          Sentinel SOC enforces bcrypt password hashing, optional TOTP Multi-Factor Authentication with local QR rendering,
          session revocation, login and registration rate limiting, role-based access control (RBAC), and strict organization and Demo Mode isolation.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">2. Approval-Gated Response &amp; Evidence Integrity</h2>
        <p>
          Disruptive response actions require explicit Owner/Administrator approval with 24-hour expiration, single-use replay protection,
          and multi-admin self-approval restrictions. Incident evidence artifacts are integrity-verified using SHA-256 digests.
        </p>
      </section>

      <section className="space-y-2">
        <h2 className="text-base font-semibold text-slate-100">3. Responsible Vulnerability Disclosure</h2>
        <p>
          If you discover a security vulnerability in Sentinel SOC, please report it responsibly to the platform administrator
          at <strong>[OWNER: insert security contact email — e.g. security@yourdomain.com]</strong> with reproduction steps and impact details, and allow reasonable time for remediation before public disclosure.
          Do not test against other tenants&apos; data or perform denial-of-service testing.
        </p>
      </section>
    </PublicTrustLayout>
  );
}
