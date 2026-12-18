/**
 * pnpm hooks for the web UI frontend.
 *
 * During `pnpm run dev:web-client-link` (see dev/webClientLink.cjs), links the
 * @pelicanplatform/web-client, /components and /hooks packages from a local
 * web-client checkout in place of the published releases. Any other pnpm
 * command installs the published releases.
 */

const { localWebClientPackages } = require('./dev/localWebClient.cjs');

function updateConfig(config) {
  const packages = localWebClientPackages();
  if (packages) {
    const overrides = { ...config.overrides };
    for (const [name, dir] of Object.entries(packages)) {
      overrides[name] = `link:${dir}`;
    }
    config.overrides = overrides;
  }
  return config;
}

module.exports = { hooks: { updateConfig } };
