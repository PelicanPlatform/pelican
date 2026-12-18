/**
 * Locates the packages of a local web-client checkout
 * (https://github.com/PelicanPlatform/web-client) while `pnpm run
 * dev:web-client-link` is running, which sets PELICAN_WEB_CLIENT_LINK. Used by
 * .pnpmfile.cjs to link them and by next.config.js to build against them.
 *
 * The checkout is PELICAN_WEB_CLIENT_REPO when set, otherwise a directory named
 * web-client next to this pelican checkout.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

/** Package name → directory inside the web-client repository. */
const PACKAGES = {
  '@pelicanplatform/web-client': 'packages/web-client',
  '@pelicanplatform/components': 'packages/components',
  '@pelicanplatform/hooks': 'packages/hooks',
};

const DEFAULT_REPO = path.resolve(__dirname, '../../../../web-client');

/** The checkout's real path, or null when linking is off. */
function localWebClientRepo() {
  if (!process.env.PELICAN_WEB_CLIENT_LINK) return null;
  const dir = (process.env.PELICAN_WEB_CLIENT_REPO || DEFAULT_REPO).replace(
    /^~(?=$|\/)/,
    os.homedir()
  );
  if (!fs.existsSync(dir)) {
    throw new Error(
      `No web-client checkout at ${dir}. Clone it there, or set ` +
        'PELICAN_WEB_CLIENT_REPO to the root of your checkout.'
    );
  }
  return fs.realpathSync(dir);
}

/**
 * Package name → absolute directory for each package in the checkout, or null
 * when linking is off.
 */
function localWebClientPackages() {
  const repo = localWebClientRepo();
  if (!repo) return null;
  const packages = {};
  for (const [name, rel] of Object.entries(PACKAGES)) {
    const dir = path.join(repo, rel);
    const manifest = path.join(dir, 'package.json');
    const found = fs.existsSync(manifest)
      ? JSON.parse(fs.readFileSync(manifest, 'utf8')).name
      : undefined;
    if (found !== name) {
      throw new Error(
        `${repo} is not a web-client checkout: expected ${name} in ${dir}`
      );
    }
    packages[name] = dir;
  }
  return packages;
}

module.exports = { localWebClientRepo, localWebClientPackages };
