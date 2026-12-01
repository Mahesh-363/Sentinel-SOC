import type { Metadata } from "next";
import "./globals.css";
import { AuthProvider } from "../lib/auth-context";
import { ThemeProvider } from "../lib/theme-context";

export const metadata: Metadata = {
  title: "Sentinel SOC | Open Security Operations Center",
  description:
    "Monitor. Detect. Investigate. Protect. Self-hostable Security Operations Center covering endpoint telemetry, vulnerability assessment, detection rules, threat intelligence, and evidence-grounded AI triage.",
  keywords: [
    "Security Operations Center",
    "SOC",
    "SIEM",
    "Vulnerability Assessment",
    "Threat Intelligence",
    "Incident Response",
    "Sentinel SOC",
  ],
  openGraph: {
    title: "Sentinel SOC | Open Security Operations Center",
    description:
      "Self-hostable Security Operations Center with endpoint telemetry, CVE/KEV correlation, detection rules, threat intelligence, and evidence-grounded AI Copilot.",
    type: "website",
  },
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "any" },
      { url: "/icon.svg", type: "image/svg+xml" },
      { url: "/favicon-32x32.png", type: "image/png", sizes: "32x32" },
      { url: "/favicon-16x16.png", type: "image/png", sizes: "16x16" },
      { url: "/branding/favicon-source.png", type: "image/png" },
    ],
    apple: [
      { url: "/apple-touch-icon.png", sizes: "180x180", type: "image/png" },
    ],
    shortcut: "/favicon.ico",
  },
  manifest: "/site.webmanifest",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body className="antialiased min-h-screen">
        <ThemeProvider>
          <AuthProvider>{children}</AuthProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
