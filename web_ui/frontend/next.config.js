/** @type {import('next').NextConfig} */
const path = require('path');
const { localWebClientRepo } = require('./dev/localWebClient.cjs');

const repo = localWebClientRepo();

let nextConfig = {
  output: 'export',
  basePath: '/view',
  trailingSlash: true,
  images: { unoptimized: true },
  // Pin tracing root to this app so Next.js does not walk the monorepo
  // (wrong root causes huge memory use and OOM / exit 137 in dev containers).
  outputFileTracingRoot: path.join(__dirname),
  // During `pnpm run dev:web-client-link`, look up every bare import in this
  // app's node_modules first, so the linked web-client packages share this
  // app's copies of MUI and Emotion instead of loading their own from the
  // checkout.
  webpack: (config) => {
    if (repo) {
      config.resolve.modules = [
        path.join(__dirname, 'node_modules'),
        ...(config.resolve.modules || ['node_modules']),
      ];
    }
    return config;
  },
};

const withBundleAnalyzer = require('@next/bundle-analyzer')({
  enabled: process.env.ANALYZE === 'true',
});
nextConfig = withBundleAnalyzer(nextConfig);

module.exports = nextConfig;
