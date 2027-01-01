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

import { expect, Page, test } from '@playwright/test';

import { mockWhoami } from '../mocks/api/v1.0/auth/whoami';
import {
  mockArchiveApi,
  mockMyArchiveApi,
} from '../mocks/api/v1.0/origin_ui/archive';
import {
  mockExportPrefixes,
  mockExports,
} from '../mocks/api/v1.0/origin_ui/exports';
import { SidebarPage } from '../shared_pages/SidebarPage';
import { ObjectBrowserPage } from './pages/ObjectBrowserPage';
import {
  PERSONAS,
  registerSettingsAccessTests,
  signIn,
  signedOut,
} from '../shared_tests/navigationTests';

const HOME = './view/origin/';
const servers = ['origin' as const];

/**
 * Origin navigation.
 *
 * The Origin has the most destinations of any module and the widest spread of
 * who may reach them, which makes it the module where the rail agreeing with
 * the pages matters most. Metrics is a regression test for a row that was
 * offered to every signed-in caller and then refused them, because its data
 * endpoint demands the monitoring.query scope. The Object Browser is open to
 * any signed-in caller, so it is offered to every persona that signs in.
 */
test.describe('Origin navigation', () => {
  test.describe('admin', () => {
    test.beforeEach(async ({ page }) => {
      await signIn(page, PERSONAS.admin, { servers });
    });

    test('reaches the Object Browser from the rail @mocked @smoke', async ({
      page,
    }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.follow('Object Browser', '/origin/client/');
    });

    test('reaches Metrics from the rail @mocked @smoke', async ({ page }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.follow('Metrics', '/origin/metrics/');
    });

    test('reaches Downtime from the rail @mocked', async ({ page }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.follow('Downtime', '/origin/downtime/');
    });

    test('reaches both collection views through the submenu @mocked', async ({
      page,
    }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      // Collections is a section, not a destination: it has to be opened
      // before either child is reachable.
      await sidebar.openSection('Collections');
      await sidebar.follow('All Collections', '/origin/collections/');

      await sidebar.openSection('Collections');
      await sidebar.follow('My Collections', '/origin/owned/');
    });

    test('reaches the Issuer from the Access group @mocked', async ({
      page,
    }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.follow('Issuer', '/origin/issuer/');
    });

    test('reaches the server-wide Access destinations @mocked', async ({
      page,
    }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      // Groups and Users sit in every module's rail rather than inside the
      // administration menu, so arriving at one must not depend on having
      // been to Settings first.
      await sidebar.follow('Users', '/users/');

      await sidebar.goto(HOME);
      await sidebar.follow('Groups', '/groups/');
    });

    test('is offered the full Origin rail @mocked', async ({ page }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      await sidebar.expectOffers({
        offered: [
          'Dashboard',
          'Object Browser',
          'Collections',
          'Metrics',
          'Downtime',
          'Groups',
          'Users',
          'Issuer',
          'Administration',
        ],
        // No export here has archival storage.
        withheld: ['Archival Storage'],
      });
    });
  });

  // Rows that depend on the origin's exports, which only an admin's rail
  // reads, or on whether a user may stage from its archival storage. The origin's layout hands the rail over as a serialized copy, so
  // these also guard against deciding whether to read the exports by which
  // rail object is shown: that hid both rows from everyone.
  test.describe('rows that depend on the exports', () => {
    test('offers admins Globus on a Globus origin @mocked', async ({
      page,
    }) => {
      await signIn(page, PERSONAS.admin, { servers });
      await mockExports(page, { type: 'globus' });
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.expectOffers({ offered: ['Globus'] });
    });

    test('withholds Globus elsewhere @mocked', async ({ page }) => {
      await signIn(page, PERSONAS.admin, { servers });
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.expectOffers({
        offered: ['Metrics'],
        withheld: ['Globus'],
      });
    });

    test('offers admins Archival Storage @mocked @smoke', async ({ page }) => {
      await signIn(page, PERSONAS.admin, { servers });
      await mockExports(page, { archive: true });
      await mockArchiveApi(page);
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.follow('Archival Storage', '/origin/archive/');
    });

    test('offers users who may stage their own Archival Storage @mocked', async ({
      page,
    }) => {
      await signIn(page, PERSONAS.user, { servers });
      await mockMyArchiveApi(page);
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.follow('Archival Storage', '/origin/archive/me/');
    });

    for (const [refuse, why] of [
      [403, 'who may not stage'],
      [404, 'on an origin without archival storage'],
    ] as const) {
      test(`withholds Archival Storage from users ${why} @mocked`, async ({
        page,
      }) => {
        await signIn(page, PERSONAS.user, { servers });
        await mockExports(page, { archive: true });
        await mockMyArchiveApi(page, { refuse });
        const sidebar = new SidebarPage(page);
        await sidebar.goto(HOME);
        await sidebar.expectOffers({
          offered: ['Object Browser'],
          withheld: ['Archival Storage'],
        });
      });
    }
  });

  test.describe('signed-in user without privileges', () => {
    test.beforeEach(async ({ page }) => {
      await signIn(page, PERSONAS.user, { servers });
    });

    test('is offered only what it can open @mocked @smoke', async ({
      page,
    }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      await sidebar.expectOffers({
        offered: ['Dashboard', 'Object Browser', 'Collections', 'Groups'],
        // Issuer is an admin-only page; Metrics needs monitoring.query;
        // Users needs server.user_admin. Every one of these was offered to
        // this caller before the rail was taught the page's own gate.
        withheld: ['Metrics', 'Issuer', 'Users', 'Administration'],
      });
    });

    test('reaches its collections from the rail @mocked', async ({ page }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      await sidebar.openSection('Collections');
      await sidebar.follow('My Collections', '/origin/owned/');
    });

    test('reaches the Object Browser from the rail @mocked', async ({
      page,
    }) => {
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);
      await sidebar.follow('Object Browser', '/origin/client/');
    });
  });

  test.describe('user granted monitoring.query', () => {
    test('is offered Metrics and arrives @mocked @smoke', async ({ page }) => {
      await signIn(page, PERSONAS.monitor, { servers });
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      // The scope, not the admin role, is what /prometheus/query checks, so
      // a caller holding it must be offered the dashboards. Withholding the
      // admin-only Issuer in the same breath keeps this honest: the scope
      // buys this one destination and nothing else.
      await sidebar.expectOffers({ withheld: ['Issuer'] });
      await sidebar.follow('Metrics', '/origin/metrics/');
    });
  });

  test.describe('user granted server.user_admin', () => {
    test('is offered Users and arrives @mocked', async ({ page }) => {
      await signIn(page, PERSONAS.userAdmin, { servers });
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      await sidebar.expectOffers({ withheld: ['Administration'] });
      await sidebar.follow('Users', '/users/');
    });
  });

  test.describe('signed-out caller', () => {
    test('is offered the Object Browser when the origin has public reads @mocked', async ({
      page,
    }) => {
      await signedOut(page, { servers, originPublicReads: true });
      const sidebar = new SidebarPage(page);
      await sidebar.goto('./view/origin/client/');

      // The page admits them instead of redirecting to the login page, and
      // the rail offers it while still hiding everything behind a login.
      await expect(
        page.getByRole('heading', { name: 'Object Browser' })
      ).toBeVisible();
      await sidebar.expectOffers({
        offered: ['Object Browser'],
        withheld: ['Collections', 'Groups'],
      });
    });

    test('is sent to log in when the origin has no public reads @mocked', async ({
      page,
    }) => {
      await signedOut(page, { servers });
      await page.goto('./view/origin/client/');
      await expect(page).toHaveURL(/\/login\//);
    });

    test('is sent to log in when the origin cannot be asked @mocked', async ({
      page,
    }) => {
      // The question never gets an answer: the request fails outright, as
      // on a dropped connection. The page must not wait on it forever.
      await signedOut(page, { servers });
      await page.route('**/api/v1.0/origin_ui/exports/prefixes', (route) =>
        route.abort('failed')
      );
      await page.goto('./view/origin/client/');
      await expect(page).toHaveURL(/\/login\//);
    });
  });

  test.describe('Object Browser sign-out', () => {
    test('drops the private exports when the caller logs out @mocked', async ({
      page,
      baseURL,
    }) => {
      // Signed in, the caller is handed a private export beside the public
      // one; signed out, the origin hands them only the public one.
      let signedIn = true;
      await signIn(page, PERSONAS.user, { servers });
      await page.route('**/api/v1.0/origin_ui/exports/prefixes', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            originUrl: '',
            embeddedIssuer: true,
            exports: [
              ...(signedIn
                ? [{ federationPrefix: '/private', publicRead: false }]
                : []),
              { federationPrefix: '/public', publicRead: true },
            ],
          }),
        })
      );
      for (const [url, body] of [
        ['**/api/v1.0/me', { id: 'e2e-user-id', username: 'e2e-user' }],
        ['**/api/v1.0/origin_ui/data-access', []],
      ] as const) {
        await page.route(url, (route) =>
          route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: JSON.stringify(body),
          })
        );
      }
      await page.route('**/api/v1.0/auth/logout', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: '{}',
        })
      );

      // Open the public export, so the browser has no sign-in of its own to
      // start; both exports are on offer.
      await page.goto(
        `./view/origin/client/?url=${encodeURIComponent(
          `pelican://${new URL(baseURL!).host}/public`
        )}`
      );
      await expect(page.getByRole('combobox')).toBeVisible();
      await page.getByRole('combobox').click();
      await expect(
        page.getByRole('option', { name: '/private' })
      ).toBeVisible();
      await page.keyboard.press('Escape');

      // Log out without leaving the page.
      signedIn = false;
      await mockWhoami(page, { authenticated: false, role: '', scopes: [] });
      // The account control renders once per layout; use the one on screen.
      await page.locator('#user-menu-button:visible').click();
      await page.getByRole('menuitem', { name: 'Logout' }).click();

      // The browser starts over for a visitor: the page stays (the origin
      // has public data), but only the public export is left, so there is
      // nothing to choose between.
      await expect(
        page.getByRole('heading', { name: 'Object Browser' })
      ).toBeVisible();
      await expect(
        new ObjectBrowserPage(page).location('/public')
      ).toBeVisible();
      await expect(page.getByRole('combobox')).toHaveCount(0);
    });
  });

  test.describe('origin without the built-in issuer', () => {
    const exports = [
      { federationPrefix: '/private', publicRead: false },
      { federationPrefix: '/public', publicRead: true },
    ];
    const notice = 'This namespace is private.';

    /** Signs in a plain user, on an origin with one export of each kind. */
    const signInWithoutIssuer = async (page: Page) => {
      await signIn(page, PERSONAS.user, { servers });
      await mockExportPrefixes(page, { exports, embeddedIssuer: false });
    };

    for (const path of [HOME, './view/origin/client/']) {
      test(`browses public data and marks the rest private on ${path} @mocked`, async ({
        page,
      }) => {
        await signInWithoutIssuer(page);
        await page.goto(path);

        // It opens on the public namespace, with nothing to sign in for.
        const selector = page.getByRole('combobox');
        await expect(selector).toHaveText('/public');
        await expect(
          new ObjectBrowserPage(page).location('/public')
        ).toBeVisible();
        await expect(page.getByText(notice)).toHaveCount(0);

        await selector.click();
        await page.getByRole('option', { name: '/private' }).click();
        await expect(page.getByText(notice)).toBeVisible();
        await expect(
          new ObjectBrowserPage(page).location('/public')
        ).toHaveCount(0);

        // The choice is in the address, so it survives a reload.
        await page.reload();
        await expect(page.getByText(notice)).toBeVisible();

        await selector.click();
        await page.getByRole('option', { name: '/public' }).click();
        await expect(
          new ObjectBrowserPage(page).location('/public')
        ).toBeVisible();
      });
    }

    test('says so when a link leads into a private namespace @mocked', async ({
      page,
    }) => {
      await signInWithoutIssuer(page);
      await page.goto(
        `./view/origin/client/?url=${encodeURIComponent(
          'pelican://origin.example.org/private/data/alice'
        )}`
      );
      await expect(page.getByRole('combobox')).toHaveText('/private');
      await expect(page.getByText(notice)).toBeVisible();
    });

    test('offers a visitor the public data when a link leads elsewhere @mocked', async ({
      page,
    }) => {
      await signedOut(page, {
        servers,
        originPublicReads: true,
        embeddedIssuer: false,
      });
      await page.goto(
        `./view/origin/client/?url=${encodeURIComponent(
          'pelican://origin.example.org/private/data/alice'
        )}`
      );
      await expect(page.getByText(/may need to sign in/)).toBeVisible();

      // Even the only namespace has to be on offer here.
      await page.getByRole('combobox').click();
      await page.getByRole('option', { name: '/public' }).click();
      await expect(
        new ObjectBrowserPage(page).location('/public')
      ).toBeVisible();
      await expect(page.getByRole('combobox')).toHaveCount(0);
    });

    test('lets a visitor browse the public data @mocked', async ({ page }) => {
      await signedOut(page, {
        servers,
        originPublicReads: true,
        embeddedIssuer: false,
      });
      const sidebar = new SidebarPage(page);
      await sidebar.goto('./view/origin/client/');
      await expect(
        new ObjectBrowserPage(page).location('/public')
      ).toBeVisible();
      await sidebar.expectOffers({ offered: ['Object Browser'], withheld: [] });
    });
  });

  test.describe('collection details', () => {
    /**
     * Signs in a plain user and opens the page of a collection they can see
     * but whose ACLs the server will not list for them.
     */
    const openDetails = async (page: Page, canEdit: boolean) => {
      await signIn(page, PERSONAS.user, { servers });
      const collection = {
        id: 'c-1',
        name: 'Shared With Me',
        description: '',
        namespace: '/test/shared',
        visibility: 'private',
        owner: 'someone-else',
        ownerId: 'other-id',
        canEdit,
      };
      for (const [url, status, body] of [
        ['**/api/v1.0/groups', 200, []],
        ['**/api/v1.0/origin_ui/collections/c-1', 200, collection],
        ['**/api/v1.0/origin_ui/collections/c-1/candidate-owners', 200, []],
        [
          '**/api/v1.0/origin_ui/collections/c-1/acl',
          404,
          { status: 'error', msg: 'collection not found' },
        ],
      ] as const) {
        await page.route(url, (route) =>
          route.fulfill({
            status,
            contentType: 'application/json',
            body: JSON.stringify(body),
          })
        );
      }
      const acls = page.waitForResponse('**/collections/c-1/acl');
      await page.goto('./view/origin/collections/edit/?id=c-1');
      await acls;
      await expect(page.getByRole('textbox', { name: 'Name' })).toHaveValue(
        'Shared With Me'
      );
    };

    test('opens without an error for a caller who can only read it @mocked', async ({
      page,
    }) => {
      await openDetails(page, false);
      await expect(
        page.getByRole('button', { name: 'Save changes' })
      ).toBeVisible();
      await expect(page.getByText('Failed to load ACLs')).toHaveCount(0);
    });

    test('reports a failure to load the ACLs to a caller who can edit it @mocked', async ({
      page,
    }) => {
      await openDetails(page, true);
      await expect(page.getByText('Failed to load ACLs')).toBeVisible();
    });
  });

  test.describe('non-admin home', () => {
    /**
     * Signs in a plain user who can use the data in `collections`, then opens
     * the home on an origin exporting `prefixes`.
     */
    const openHomeWith = async (
      page: Page,
      collections: Record<string, string | boolean>[],
      prefixes = ['/public']
    ) => {
      await signIn(page, PERSONAS.user, { servers });
      await page.route('**/api/v1.0/me', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ id: 'e2e-user-id', username: 'e2e-user' }),
        })
      );
      // Public exports, so the browser opens without a sign-in. The
      // collections sit inside the browser, so without one they are not shown.
      await page.route('**/api/v1.0/origin_ui/exports/prefixes', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            originUrl: '',
            embeddedIssuer: true,
            exports: prefixes.map((federationPrefix) => ({
              federationPrefix,
              publicRead: true,
            })),
          }),
        })
      );
      await page.route('**/api/v1.0/origin_ui/data-access', (route) =>
        route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(collections),
        })
      );
      await page.goto(HOME);
    };
    const cardNames = (page: Page) =>
      page.locator('.MuiCard-root .MuiTypography-subtitle1');

    test("shows the browser beside the caller's collections @mocked", async ({
      page,
    }) => {
      await openHomeWith(page, [
        {
          id: 'c-shared',
          name: 'Shared With Me',
          description: '',
          namespace: '/test/shared',
          visibility: 'private',
          owner: 'someone-else',
          ownerId: 'other-id',
          canRead: true,
          canWrite: true,
        },
        {
          id: 'c-mine',
          name: 'Mine',
          description: 'My data',
          namespace: '/test/mine',
          visibility: 'public',
          owner: 'e2e-user',
          ownerId: 'e2e-user-id',
          canRead: true,
          canWrite: true,
        },
      ]);

      // Owned collections first, each with a way into the browser (the card
      // itself and its Navigate button) and a pointer to its own page. Too
      // few to paginate, so there is no search box.
      await expect(cardNames(page)).toHaveText(['Mine', 'Shared With Me']);
      await expect(page.getByRole('button', { name: /^Browse / })).toHaveCount(
        2
      );
      await expect(page.getByRole('button', { name: 'Navigate' })).toHaveCount(
        2
      );
      await expect(
        page.getByRole('link', { name: 'Details' }).first()
      ).toHaveAttribute('href', /\/origin\/collections\/edit\/\?id=c-mine/);
      await expect(
        page.getByRole('textbox', { name: 'Search collections' })
      ).toHaveCount(0);
    });

    test('offers details only for collections the caller can read @mocked', async ({
      page,
    }) => {
      const collection = { visibility: 'public', ownerId: 'other-id' };
      await openHomeWith(page, [
        // Access to a path that is not a collection.
        {
          name: 'folder',
          namespace: '/public/home/folder',
          canRead: true,
          canWrite: true,
        },
        {
          ...collection,
          id: 'c-readable',
          name: 'readable',
          namespace: '/public/readable',
          canRead: true,
          canWrite: false,
        },
        {
          ...collection,
          id: 'c-write-only',
          name: 'write-only',
          namespace: '/public/write-only',
          canRead: false,
          canWrite: true,
        },
      ]);

      await expect(cardNames(page)).toHaveText([
        'folder',
        'readable',
        'write-only',
      ]);
      const details = page.getByRole('link', { name: 'Details' });
      await expect(details).toHaveCount(1);
      await expect(details).toHaveAttribute('href', /id=c-readable/);

      await page.getByRole('button', { name: 'Browse folder' }).click();
      await expect
        .poll(() => new URL(page.url()).searchParams.get('url') ?? '')
        .toMatch(/\/public\/home\/folder$/);
    });

    test('follows the browser and brings it back to a collection @mocked', async ({
      page,
    }) => {
      const collection = (name: string) => ({
        id: `c-${name}`,
        name,
        description: '',
        namespace: `/public/${name}`,
        visibility: 'public',
        owner: 'someone-else',
        ownerId: 'other-id',
        canRead: true,
        canWrite: true,
      });
      // Two collections in one of two exports, so the browser has a namespace
      // selector to move it elsewhere with.
      await openHomeWith(
        page,
        [collection('alpha'), collection('bravo')],
        ['/public', '/other']
      );
      const card = (name: string) =>
        page.getByRole('button', { name: `Browse ${name}` });
      const browsing = (path: string) =>
        expect
          .poll(() => new URL(page.url()).searchParams.get('url') ?? '')
          .toMatch(new RegExp(`${path}$`));

      await page.getByRole('button', { name: 'Navigate' }).first().click();
      await browsing('/public/alpha');
      await expect(card('alpha')).toHaveAttribute('aria-pressed', 'true');

      // Moving the browser out of the collection by other means unmarks it.
      await page.getByRole('combobox').click();
      await page.getByRole('option', { name: '/other' }).click();
      await browsing('/other');
      await expect(card('alpha')).toHaveAttribute('aria-pressed', 'false');

      // Picking the same collection again brings the browser back to it.
      await page.getByRole('button', { name: 'Navigate' }).first().click();
      await browsing('/public/alpha');
      await expect(card('alpha')).toHaveAttribute('aria-pressed', 'true');

      await card('bravo').click();
      await browsing('/public/bravo');
      await expect(card('bravo')).toHaveAttribute('aria-pressed', 'true');
      await expect(card('alpha')).toHaveAttribute('aria-pressed', 'false');
    });

    test('pages through many collections and searches them @mocked', async ({
      page,
    }) => {
      // Seven collections: more than one page of five.
      await openHomeWith(
        page,
        ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf'].map(
          (name) => ({
            id: `c-${name}`,
            name,
            description: '',
            namespace: `/test/projects/${name}`,
            visibility: 'private',
            owner: 'someone-else',
            ownerId: 'other-id',
            canRead: true,
            canWrite: true,
          })
        )
      );

      await expect(cardNames(page)).toHaveText([
        'alpha',
        'bravo',
        'charlie',
        'delta',
        'echo',
      ]);
      await page.getByRole('button', { name: 'Go to page 2' }).click();
      await expect(cardNames(page)).toHaveText(['foxtrot', 'golf']);

      // Searching narrows the list and starts again from the first page.
      await page
        .getByRole('textbox', { name: 'Search collections' })
        .fill('GOLF');
      await expect(cardNames(page)).toHaveText(['golf']);
      await expect(
        page.getByRole('navigation', { name: 'pagination navigation' })
      ).toHaveCount(0);

      await page
        .getByRole('textbox', { name: 'Search collections' })
        .fill('nothing-like-this');
      await expect(page.getByText(/No collections match/)).toBeVisible();
    });
  });

  test.describe('standalone Origin', () => {
    test('withholds the federation-only Downtime row @mocked', async ({
      page,
    }) => {
      await signIn(page, PERSONAS.admin, {
        servers,
        standaloneOrigin: true,
      });
      const sidebar = new SidebarPage(page);
      await sidebar.goto(HOME);

      // Downtime exists so a Director can route around this server and a
      // Registry can persist the record. A standalone Origin has neither, so
      // the row would be a control that can never take effect.
      await sidebar.expectOffers({
        offered: ['Dashboard', 'Metrics'],
        withheld: ['Downtime'],
      });
    });
  });

  // The Origin's own home sends a signed-out caller to log in.
  registerSettingsAccessTests(servers, './view/origin/downtime/');
});
