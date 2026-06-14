import type { NextConfig } from "next";

const apiProxyUrl = (
  process.env.API_PROXY_URL ??
  process.env.NEXT_PUBLIC_API_URL ??
  ""
).replace(/\/$/, "");

const nextConfig: NextConfig = {
  reactStrictMode: true,
  // Emit a self-contained server bundle for small production Docker images.
  output: "standalone",
  turbopack: {
    root: process.cwd(),
  },
  async rewrites() {
    if (!apiProxyUrl || apiProxyUrl === "/api") {
      return [];
    }

    return [
      {
        source: "/api/:path*",
        destination: `${apiProxyUrl}/:path*`,
      },
    ];
  },
};

export default nextConfig;
