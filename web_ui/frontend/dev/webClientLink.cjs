/**
 * `pnpm run dev:web-client-link [next dev options]`
 *
 * Runs the dev server against a local web-client checkout instead of the
 * published @pelicanplatform/web-client, /components and /hooks packages, so
 * edits to their source reload in the browser.
 *
 * The checkout defaults to a directory named web-client next to this pelican
 * checkout. To use another one, set PELICAN_WEB_CLIENT_REPO to its root:
 *
 *   export PELICAN_WEB_CLIENT_REPO=~/src/web-client
 *
 * While linked, pnpm-lock.yaml records the local paths. `pnpm run dev` (or any
 * pnpm command outside this script) switches back to the published packages;
 * run `git checkout pnpm-lock.yaml` before committing.
 */

const { spawnSync } = require('child_process');
const { localWebClientPackages } = require('./localWebClient.cjs');

process.env.PELICAN_WEB_CLIENT_LINK = '1';

for (const [name, dir] of Object.entries(localWebClientPackages())) {
  console.log(`Linking ${name} to ${dir}`);
}

function run(command, args) {
  const { status, error } = spawnSync(command, args, { stdio: 'inherit' });
  if (error) throw error;
  if (status !== 0) process.exit(status ?? 1);
}

run('pnpm', ['install']);
run('pnpm', ['run', 'copy-sw']);
run('next', ['dev', ...process.argv.slice(2)]);
