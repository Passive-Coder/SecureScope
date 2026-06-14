import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  // Emit a self-contained server bundle for small production Docker images.
  output: "standalone",
  turbopack: {
    root: process.cwd(),
  },
};

export default nextConfig;
