import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SecureScope | Context-aware security",
  description:
    "Context-aware open-source security analysis, remediation, and continuous feedback.",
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

