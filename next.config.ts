import type { NextConfig } from "next";
import withBundleAnalyzer from "@next/bundle-analyzer";
import {
  buildNextSecurityHeaderRules,
  securityHeaderOptionsFromEnv,
} from "./src/lib/security-headers";

const isDockerBuild = process.env.DOCKER_BUILD === "true";

const nextConfig: NextConfig = {
  ...(isDockerBuild ? { output: "standalone" as const } : {}),

  serverExternalPackages: [
    "@grpc/grpc-js",
    "@genkit-ai/core",
    "genkit",
    "@opentelemetry/sdk-node",
    "@opentelemetry/exporter-prometheus",
    "@opentelemetry/exporter-logs-otlp-grpc",
    "@opentelemetry/exporter-trace-otlp-grpc",
    "@opentelemetry/otlp-grpc-exporter-base",
    "express",
    "ioredis",
    "pg",
    "pg-pool",
  ],

  turbopack: {
    resolveAlias: {
      "./threat-intel-feed.js": "./packages/cli/src/threat-intel-feed.ts",
      "./threat-intel-cache.js": "./packages/cli/src/threat-intel-cache.ts",
    },
  },

  // Trace Prisma client artifacts into the standalone output
   outputFileTracingIncludes: {
    "/*": [
      "./node_modules/.prisma/client/**/*",
      // Read at runtime; tracing is disabled at the call site in offline-advisory-matcher.
      "./src/data/advisories/osv-mirror.json",
    ],
    // `/api/openapi` reads the spec off disk at request time so the playground
    // always serves the committed file. Without this the root-level YAML is not
    // part of the deployment and the route 500s in production.
    "/api/openapi": ["./openapi.yaml"],
  },

  // Never ignore TypeScript errors during production build
  typescript: {
    ignoreBuildErrors: false,
  },

  images: {
    remotePatterns: [
      {
        protocol: "https",
        hostname: "placehold.co",
        port: "",
        pathname: "/**",
      },
      {
        protocol: "https",
        hostname: "images.unsplash.com",
        port: "",
        pathname: "/**",
      },
      {
        protocol: "https",
        hostname: "picsum.photos",
        port: "",
        pathname: "/**",
      },
      {
        protocol: "https",
        hostname: "avatars.githubusercontent.com",
        port: "",
        pathname: "/**",
      },
      {
        protocol: "https",
        hostname: "github.com",
        port: "",
        pathname: "/**",
      },
    ],
  },

  async headers() {
    return buildNextSecurityHeaderRules(securityHeaderOptionsFromEnv());
  },
};

const withAnalyzer = withBundleAnalyzer({
  enabled: process.env.ANALYZE === "true",
  openAnalyzer: false,
});

export default withAnalyzer(nextConfig);
