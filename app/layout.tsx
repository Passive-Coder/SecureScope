import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SecureScope — The AI Security Reviewer",
  description:
    "Autonomous agents that scan every dependency and pull request with full context of your codebase — reachability, secrets, and merge-ready fixes.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
