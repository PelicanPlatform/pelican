/***************************************************************
 *
 * Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you
 * may not use this file except in compliance with the License.  You may
 * obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ***************************************************************/

import { Page } from '@playwright/test';

const EXPORTS_URL_PATTERN = '**/api/v1.0/origin_ui/exports**';

export interface ExportsOptions {
  /** The Origin's storage backend; `globus` is the one the rail branches on. */
  type?: 'posix' | 'globus' | 's3' | 'https';
  /** Answer 403 instead, as the server does for a non-admin caller. */
  forbidden?: boolean;
  /** Include an export with archival storage, which the rail branches on. */
  archive?: boolean;
}

/**
 * An export with archival storage, complete enough for the Origin dashboard to
 * draw: the rail reads only its `archive` block.
 */
const archiveExport = {
  status: 'Completed',
  statusDescription: '',
  editUrl: '',
  federationPrefix: '/tape',
  storagePrefix: '/mnt/tape',
  sentinelLocation: '',
  capabilities: {
    PublicRead: false,
    Read: true,
    Write: false,
    Listing: true,
    FallBackRead: false,
  },
  archive: { maxPinnedBytes: 100_000_000_000 },
};

/**
 * Intercepts GET /api/v1.0/origin_ui/exports.
 *
 * Two rail entries read it -- the Origin's Globus row, via
 * `allowedExportTypes`, and its Archival Storage row, which needs an export
 * with an Archive block -- but the rail will not draw until the request has
 * settled for an admin caller, so every Origin navigation test needs it
 * answered one way or the other.
 *
 * The real endpoint is admin-gated and returns storage credentials, which is
 * why `Navigation` skips the fetch entirely for non-admins. `forbidden` is
 * here so a test can reproduce the admin-who-gets-403 case and confirm the
 * rail still resolves instead of waiting forever.
 */
export async function mockExports(
  page: Page,
  { type = 'posix', forbidden = false, archive = false }: ExportsOptions = {}
) {
  await page.unroute(EXPORTS_URL_PATTERN);
  await page.route(EXPORTS_URL_PATTERN, (route) => {
    if (route.request().method() !== 'GET') {
      route.continue();
      return;
    }
    if (forbidden) {
      route.fulfill({
        status: 403,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          status: 'error',
          msg: 'Admin privilege required',
        }),
      });
      return;
    }
    route.fulfill({
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        archive
          ? {
              type,
              status: 'Completed',
              statusDescription: '',
              editUrl: '',
              exports: [archiveExport],
            }
          : { type, exports: [] }
      ),
    });
  });
}

const EXPORT_PREFIXES_URL_PATTERN = '**/api/v1.0/origin_ui/exports/prefixes';

/**
 * Intercepts GET /api/v1.0/origin_ui/exports/prefixes as the server answers a
 * caller who has not signed in: the exports that allow public reads, or 401
 * when there are none.
 *
 * That answer is what tells the UI whether such a caller has anything to
 * browse, which decides if the rail offers them the Object Browser and if its
 * page lets them in. Registered after `mockExports`, whose pattern also
 * matches this URL, so this one takes precedence.
 */
export async function mockAnonymousExportPrefixes(
  page: Page,
  {
    publicReads = false,
    embeddedIssuer = true,
  }: { publicReads?: boolean; embeddedIssuer?: boolean } = {}
) {
  await page.unroute(EXPORT_PREFIXES_URL_PATTERN);
  await page.route(EXPORT_PREFIXES_URL_PATTERN, (route) => {
    if (route.request().method() !== 'GET') {
      route.continue();
      return;
    }
    if (!publicReads) {
      route.fulfill({
        status: 401,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          status: 'error',
          msg: 'Authentication required: this origin has no publicly readable exports',
        }),
      });
      return;
    }
    route.fulfill({
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        prefixes: ['/public'],
        exports: [{ federationPrefix: '/public', publicRead: true }],
        originUrl: '',
        embeddedIssuer,
      }),
    });
  });
}

/**
 * Intercepts GET /api/v1.0/origin_ui/exports/prefixes as the server answers a
 * signed-in caller: every export, or none by default. Registered after
 * `mockExports`, whose pattern also matches this URL, so this one takes
 * precedence.
 */
export async function mockExportPrefixes(
  page: Page,
  {
    exports = [],
    embeddedIssuer = true,
  }: {
    exports?: { federationPrefix: string; publicRead: boolean }[];
    embeddedIssuer?: boolean;
  } = {}
) {
  await page.unroute(EXPORT_PREFIXES_URL_PATTERN);
  await page.route(EXPORT_PREFIXES_URL_PATTERN, (route) =>
    route.fulfill({
      status: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        prefixes: exports.map((e) => e.federationPrefix),
        exports,
        originUrl: '',
        embeddedIssuer,
      }),
    })
  );
}
