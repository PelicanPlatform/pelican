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
import { PERSONAS, signedOut, signIn } from '../shared_tests/navigationTests';

const servers = ['registry' as const];
const QUERY = '?id=7&access_token=e2e-token';

const OWNER = { ...PERSONAS.user, userId: 'e2e-user-id' };

interface MockRegistration {
  id: number;
  prefix: string;
  ownerId?: string;
  status?: string;
  key?: string;
  claimError?: string;
  readError?: string;
  keyError?: string;
}

/**
 * Mocks the login endpoints and a registry. It holds registration 7 plus any
 * `others`, which share its key unless they name another. Like the real one,
 * it answers 401 until the caller logs in, records the caller as owner when
 * they claim a registration, and leaves custom_fields out of the list.
 */
async function mockRegistry(
  page: Page,
  {
    loggedIn = false,
    ownerId = '',
    status = 'Incomplete',
    others = [] as MockRegistration[],
    listFails = false,
  } = {}
) {
  const reads: string[] = [];
  const updates: any[] = [];
  const claims: number[] = [];
  const listRequests: (string | null)[] = [];
  const registrations: MockRegistration[] = [
    { id: 7, prefix: '/origins/e2e.example.com', ownerId, status },
    ...others,
  ];
  const success = { json: { status: 'success', msg: 'success' } };
  const failure = (status: number, msg: string) => ({
    status,
    json: { status: 'error', msg },
  });
  const listed = (registration: MockRegistration) => ({
    id: registration.id,
    prefix: registration.prefix,
    admin_metadata: {
      site_name: 'E2E Site',
      status: registration.status ?? 'Incomplete',
      user_id: registration.ownerId ?? '',
      institution: '',
      security_contact_user_id: '',
    },
  });

  await page.route('**/api/v1.0/auth/oauth', (route) =>
    route.fulfill({ json: { oidc_enabled_servers: ['registry'] } })
  );
  await page.route('**/api/v1.0/auth/login', async (route) => {
    loggedIn = true;
    await mockWhoami(page, OWNER);
    await route.fulfill({ json: { status: 'success', msg: 'Success' } });
  });
  await page.route(
    /\/api\/v1\.0\/registry_ui\/namespaces\/\d+/,
    async (route) => {
      const request = route.request();
      const [, id, action] = new URL(request.url()).pathname.match(
        /namespaces\/(\d+)\/?(\w*)/
      )!;
      const registration = registrations.find((r) => r.id === Number(id))!;
      if (action === 'pubkey') {
        if (registration.keyError) {
          return route.fulfill(failure(500, registration.keyError));
        }
        const x = registration.key ?? 'server-key';
        return route.fulfill({
          json: { keys: [{ kty: 'EC', crv: 'P-256', x, y: 'y' }] },
        });
      }
      if (request.method() === 'GET') {
        reads.push(request.url());
      }
      if (!loggedIn) {
        return route.fulfill(
          failure(401, 'Authentication required to perform this operation')
        );
      }
      if (action === 'claim') {
        if (registration.claimError) {
          return route.fulfill(failure(403, registration.claimError));
        }
        claims.push(registration.id);
        registration.ownerId = OWNER.userId;
        return route.fulfill(success);
      }
      if (request.method() === 'PUT') {
        updates.push(request.postDataJSON());
        registration.status = 'Pending';
        return route.fulfill(success);
      }
      if (registration.readError) {
        return route.fulfill(failure(500, registration.readError));
      }
      return route.fulfill({
        json: {
          ...listed(registration),
          pubkey: '{}',
          custom_fields: { note: `note-${id}` },
        },
      });
    }
  );
  const field = (name: string, displayed_name: string) => ({
    name,
    displayed_name,
    type: 'string',
    required: false,
    options: null,
    description: '',
  });
  await page.route(/\/registry_ui\/namespaces(\?|$)/, (route) => {
    if (route.request().method() === 'OPTIONS') {
      return route.fulfill({
        json: [
          field('admin_metadata.description', 'Description'),
          field('admin_metadata.institution', 'Institution'),
          field('admin_metadata.security_contact_user_id', 'Security Contact'),
        ],
      });
    }
    const status = new URL(route.request().url()).searchParams.get('status');
    listRequests.push(status);
    return route.fulfill(
      listFails
        ? failure(500, 'Database error')
        : {
            json: registrations
              .map(listed)
              .filter(
                ({ admin_metadata }) =>
                  !status || admin_metadata.status === status
              ),
          }
    );
  });

  return { reads, updates, claims, listRequests, registrations };
}

async function passwordLogin(page: Page) {
  await page.getByRole('button', { name: 'Username + password login' }).click();
  await page.getByLabel('Username').fill('e2e-user');
  await page.getByLabel('Password', { exact: true }).fill('password');
  await page.getByRole('button', { name: 'Login', exact: true }).click();
}

const activeStep = (page: Page) =>
  page.locator('.MuiStepLabel-label.Mui-active');

test.describe('Registration link', () => {
  for (const path of ['/view/registry/claim/', '/view/registry/complete/']) {
    test(`${path} offers login in place without an error @mocked`, async ({
      page,
    }) => {
      await signedOut(page, { servers });
      const { reads } = await mockRegistry(page);
      await page.goto(path + QUERY);

      const oauth = page.getByRole('link', { name: 'Login with OAuth' });
      await expect(oauth).toBeVisible();
      await expect(oauth).toHaveAttribute(
        'href',
        `/api/v1.0/auth/oauth/login?nextUrl=${encodeURIComponent(path + QUERY)}`
      );
      await expect(page).toHaveURL(new RegExp(path));
      await expect(page.getByRole('dialog')).toHaveCount(0);
      expect(reads).toEqual([]);
    });
  }

  test('walks from login through ownership and details to the Registry @mocked @smoke', async ({
    page,
  }) => {
    await signedOut(page, { servers });
    const { reads, updates } = await mockRegistry(page);
    await page.goto('/view/registry/claim/' + QUERY);

    await expect(
      page.getByRole('heading', { name: 'New Registration' })
    ).toBeVisible();
    await expect(activeStep(page)).toHaveText('Login');
    // The numbers lose their text and styling if the icons are prerendered.
    const stepNumbers = page.locator('.MuiStepIcon-text');
    await expect(stepNumbers).toHaveText(['1', '2', '3']);
    await expect(stepNumbers.first()).toHaveCSS('font-size', '12px');
    await passwordLogin(page);

    await expect(activeStep(page)).toHaveText('Confirm Ownership');
    await expect(page.getByText('/origins/e2e.example.com')).toBeVisible();
    await expect(page.getByRole('navigation')).toHaveCount(0);
    expect(reads[0]).toContain('access_token=e2e-token');
    await page.getByRole('button', { name: 'Confirm and Continue' }).click();

    await expect(activeStep(page)).toHaveText('Finalize Details');
    await page.getByLabel('Description').fill('An e2e origin');
    await page.getByRole('button', { name: 'Register', exact: true }).click();

    await expect(page).toHaveURL(/\/view\/registry\/$/);
    expect(updates).toHaveLength(1);
    expect(updates[0]).toMatchObject({
      id: 7,
      admin_metadata: {
        user_id: OWNER.userId,
        security_contact_user_id: OWNER.userId,
        description: 'An e2e origin',
      },
    });
  });

  test('an owned registration goes from login straight to the details @mocked', async ({
    page,
  }) => {
    await signedOut(page, { servers });
    const { updates } = await mockRegistry(page, { ownerId: OWNER.userId });
    await page.goto('/view/registry/complete/' + QUERY);

    await expect(activeStep(page)).toHaveText('Login');
    await expect(page.locator('.MuiStep-root')).toHaveCount(2);
    await expect(page.getByRole('navigation')).toHaveCount(0);
    await passwordLogin(page);

    await expect(activeStep(page)).toHaveText('Finalize Details');
    await page.getByLabel('Description').fill('An e2e origin');
    await page.getByRole('button', { name: 'Register', exact: true }).click();

    await expect(page).toHaveURL(/\/view\/registry\/$/);
    expect(updates).toHaveLength(1);
  });

  for (const [fromUrl, destination] of [
    [
      'https://origin.example.com/view/origin/?from_registry=true',
      'https://origin.example.com/view/origin/?from_registry=true',
    ],
    ['javascript:alert(1)', /\/view\/registry\/$/],
    ['not a url', /\/view\/registry\/$/],
  ] as const) {
    test(`finishing a link from "${fromUrl}" leads to the right page @mocked`, async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        others: [{ id: 8, prefix: '/first', ownerId: OWNER.userId }],
      });
      await page.route('https://origin.example.com/**', (route) =>
        route.fulfill({ contentType: 'text/html', body: 'The origin' })
      );
      await page.goto(
        `/view/registry/complete/${QUERY}&fromUrl=${encodeURIComponent(fromUrl)}`
      );
      await page.getByRole('button', { name: 'Register', exact: true }).click();
      await expect(page.getByText('2 of 2')).toBeVisible();
      await page.getByRole('button', { name: 'Register', exact: true }).click();

      await expect(page).toHaveURL(destination);
    });
  }

  for (const path of ['claim', 'complete']) {
    test(`a ${path} link reopened after submitting shows the edit page @mocked`, async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        status: 'Pending',
      });
      await page.goto(`/view/registry/${path}/${QUERY}`);

      await expect(page).toHaveURL(/\/view\/registry\/origin\/edit\/\?id=7/);
      await expect(
        page.getByRole('heading', { name: 'Edit Origin' })
      ).toBeVisible();
      await expect(page.locator('.MuiStep-root')).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Submit' })).toBeVisible();
      await expect(page.getByLabel('Description')).toBeVisible();
    });
  }

  test('resumes at the details step for the owner @mocked', async ({
    page,
  }) => {
    await signIn(page, OWNER, { servers });
    await mockRegistry(page, { loggedIn: true, ownerId: OWNER.userId });
    await page.goto('/view/registry/claim/' + QUERY);

    await expect(activeStep(page)).toHaveText('Finalize Details');
  });

  test('keeps the security contact typed in when the login refreshes @mocked', async ({
    page,
  }) => {
    await signIn(page, OWNER, { servers });
    await mockRegistry(page, { loggedIn: true, ownerId: OWNER.userId });
    // Like the real endpoint, answer with a different CSRF token every time
    let checks = 0;
    await page.route('**/api/v1.0/auth/whoami', async (route) => {
      checks += 1;
      await route.fulfill({
        headers: { 'X-CSRF-Token': `token-${checks}` },
        json: {
          authenticated: true,
          role: 'user',
          user: 'e2e-user',
          user_id: OWNER.userId,
        },
      });
    });
    await page.clock.install();
    await page.goto('/view/registry/complete/' + QUERY);
    const contact = page.getByLabel('Security Contact');
    await expect(contact).toHaveValue(OWNER.userId);

    for (const typed of ['a-colleague', '']) {
      await contact.fill(typed);
      const before = checks;
      await page.clock.runFor(61_000);
      await expect.poll(() => checks).toBeGreaterThan(before);
      // The form has rendered with the refreshed login once a later edit shows
      await page.getByLabel('Description').fill(`after ${typed}`);
      await expect(contact).toHaveValue(typed);
    }
  });

  test('a claim link without a token says what is missing @mocked', async ({
    page,
  }) => {
    await signIn(page, OWNER, { servers });
    await mockRegistry(page, { loggedIn: true });
    await page.route('**/api/v1.0/registry_ui/namespaces/7', (route) =>
      route.fulfill({
        status: 403,
        json: { status: 'error', msg: 'You do not have permissions' },
      })
    );
    await page.goto('/view/registry/claim/?id=7');

    await expect(
      page.getByText("missing the 'access_token' parameter")
    ).toBeVisible();
  });

  test('the edit page does not run a script from its link @mocked', async ({
    page,
  }) => {
    await signIn(page, OWNER, { servers });
    await mockRegistry(page, {
      loggedIn: true,
      ownerId: OWNER.userId,
      status: 'Pending',
    });
    const script = encodeURIComponent('javascript:document.title="ran"');
    await page.goto(`/view/registry/origin/edit/?id=7&fromUrl=${script}`);
    await page.getByRole('button', { name: 'Submit' }).click();

    await expect(page).toHaveURL(/\/view\/registry\/$/);
  });

  test('an admin can finish a registration someone else owns @mocked', async ({
    page,
  }) => {
    await signIn(page, PERSONAS.admin, { servers });
    await mockRegistry(page, { loggedIn: true, ownerId: 'someone-else' });
    await page.goto('/view/registry/claim/' + QUERY);

    await expect(activeStep(page)).toHaveText('Finalize Details');
  });

  for (const status of ['Incomplete', 'Pending']) {
    test(`a ${status} registration owned by another account is refused @mocked`, async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: 'someone-else',
        status,
      });
      await page.goto('/view/registry/claim/' + QUERY);

      await expect(
        page.getByText('already belongs to a different account')
      ).toBeVisible();
      await expect(
        page.getByRole('button', { name: 'Confirm and Continue' })
      ).toHaveCount(0);
    });
  }

  test('an approved registration skips the details step @mocked', async ({
    page,
  }) => {
    await signIn(page, OWNER, { servers });
    await mockRegistry(page, { loggedIn: true, status: 'Approved' });
    await page.goto('/view/registry/claim/' + QUERY);
    await page.getByRole('button', { name: 'Confirm and Continue' }).click();

    await expect(page).toHaveURL(/\/view\/registry\/$/);
  });

  test.describe('for a server with several prefixes', () => {
    const others = (): MockRegistration[] => [
      { id: 8, prefix: '/first' },
      { id: 9, prefix: '/second' },
    ];
    const submit = (page: Page) =>
      page.getByRole('button', { name: 'Register', exact: true }).click();
    // Forms that are not on screen stay in the document
    const field = (page: Page, label: string) =>
      page.getByLabel(label).filter({ visible: true });

    test('claims them together and finalizes each in turn @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      const { claims, updates } = await mockRegistry(page, {
        loggedIn: true,
        others: [
          ...others(),
          { id: 10, prefix: '/another-server', key: 'other-key' },
          { id: 11, prefix: '/taken', ownerId: 'someone-else' },
          { id: 12, prefix: '/finished', status: 'Approved' },
        ],
      });
      await page.goto('/view/registry/claim/' + QUERY);

      await expect(page.getByRole('checkbox')).toHaveCount(3);
      for (const prefix of ['/origins/e2e.example.com', '/first', '/second']) {
        await expect(page.getByLabel(prefix, { exact: true })).toBeChecked();
      }
      await page.getByRole('button', { name: 'Confirm and Continue' }).click();

      await expect(page.getByText('1 of 3')).toBeVisible();
      expect(claims).toEqual([7, 8, 9]);
      await field(page, 'Description').fill('The origin');
      await field(page, 'Institution').fill('E2E University');
      await field(page, 'Security Contact').fill('e2e-contact');
      await submit(page);

      await expect(page.getByText('2 of 3')).toBeVisible();
      await expect(page.getByText('Namespace: /first')).toBeVisible();
      await expect(page).toHaveURL(/[?&]id=8/);
      await expect(field(page, 'Description')).toHaveValue('');
      await expect(field(page, 'Institution')).toHaveValue('E2E University');
      await expect(field(page, 'Security Contact')).toHaveValue('e2e-contact');
      await submit(page);

      await expect(page.getByText('3 of 3')).toBeVisible();
      await submit(page);

      await expect(page).toHaveURL(/\/view\/registry\/$/);
      expect(updates.map(({ id }) => id)).toEqual([7, 8, 9]);
      // Fields the list endpoint omits must survive the update
      expect(updates[1]).toMatchObject({
        prefix: '/first',
        custom_fields: { note: 'note-8' },
        admin_metadata: { institution: 'E2E University' },
      });
    });

    test('leaves out prefixes the user unchecks @mocked', async ({ page }) => {
      await signIn(page, OWNER, { servers });
      const { claims } = await mockRegistry(page, {
        loggedIn: true,
        others: others(),
      });
      await page.goto('/view/registry/claim/' + QUERY);
      await page.getByLabel('/first', { exact: true }).uncheck();
      await page.getByRole('button', { name: 'Confirm and Continue' }).click();

      await expect(page.getByText('1 of 2')).toBeVisible();
      expect(claims).toEqual([7, 9]);
    });

    test('shows which prefix failed and retries only that one @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      const { claims, registrations } = await mockRegistry(page, {
        loggedIn: true,
        others: [
          { id: 8, prefix: '/first', claimError: 'Invalid access token' },
          { id: 9, prefix: '/second' },
        ],
      });
      await page.goto('/view/registry/claim/' + QUERY);
      await page.getByRole('button', { name: 'Confirm and Continue' }).click();

      await expect(page.getByText('Invalid access token')).toBeVisible();
      await expect(activeStep(page)).toHaveText('Confirm Ownership');
      await expect(page.getByLabel('/second (confirmed)')).toBeDisabled();
      expect(claims).toEqual([7, 9]);

      delete registrations.find(({ id }) => id === 8)!.claimError;
      await page.getByRole('button', { name: 'Try Again' }).click();

      await expect(page.getByText('1 of 3')).toBeVisible();
      expect(claims).toEqual([7, 9, 8]);
    });

    for (const [name, back, forward] of [
      [
        'browser',
        (page: Page) => page.goBack(),
        (page: Page) => page.goForward(),
      ],
      [
        'page',
        (page: Page) => page.getByRole('button', { name: 'Back' }).click(),
        (page: Page) =>
          page.getByRole('button', { name: 'Next', exact: true }).click(),
      ],
    ] as const) {
      test(`the ${name}'s back button returns to a submitted one @mocked`, async ({
        page,
      }) => {
        await signIn(page, OWNER, { servers });
        const { updates } = await mockRegistry(page, {
          loggedIn: true,
          others: others(),
        });
        await page.goto('/view/registry/claim/' + QUERY);
        await page
          .getByRole('button', { name: 'Confirm and Continue' })
          .click();
        await field(page, 'Description').fill('The origin');
        await submit(page);
        await expect(page.getByText('2 of 3')).toBeVisible();
        await field(page, 'Description').fill('Half typed');

        await back(page);
        await expect(page.getByText('1 of 3')).toBeVisible();
        await expect(page).toHaveURL(/[?&]id=7/);
        await expect(
          page.getByText('You already registered this').first()
        ).toBeVisible();
        await expect(field(page, 'Description')).toHaveValue('The origin');

        await forward(page);
        await expect(page.getByText('2 of 3')).toBeVisible();
        await expect(field(page, 'Description')).toHaveValue('Half typed');

        await back(page);
        await field(page, 'Description').fill('A better origin');
        await submit(page);
        await expect(page.getByText('2 of 3')).toBeVisible();
        await expect(field(page, 'Description')).toHaveValue('Half typed');
        expect(
          updates.map(({ id, admin_metadata }) => [
            id,
            admin_metadata.description,
          ])
        ).toEqual([
          [7, 'The origin'],
          [7, 'A better origin'],
        ]);
      });
    }

    test('claiming one also covers those the user owns already @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      const { claims } = await mockRegistry(page, {
        loggedIn: true,
        others: [{ id: 8, prefix: '/first', ownerId: OWNER.userId }],
      });
      await page.goto('/view/registry/claim/' + QUERY);
      await expect(page.getByText('/first')).toHaveCount(0);
      await page.getByRole('button', { name: 'Confirm and Continue' }).click();

      await expect(page.getByText('1 of 2')).toBeVisible();
      expect(claims).toEqual([7]);
      await submit(page);
      await expect(page.getByText('Namespace: /first')).toBeVisible();
    });

    test('going back while one is saving stays there @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      const { updates } = await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        others: others().map((r) => ({ ...r, ownerId: OWNER.userId })),
      });
      await page.goto('/view/registry/complete/' + QUERY);
      await submit(page);
      await expect(page.getByText('2 of 3')).toBeVisible();

      let save = () => {};
      const saving = new Promise<void>((resolve) => (save = resolve));
      await page.route(
        '**/api/v1.0/registry_ui/namespaces/8**',
        async (route) => {
          await saving;
          await route.fallback();
        }
      );
      await submit(page);
      await page.getByRole('button', { name: 'Back' }).click();
      await expect(page.getByText('1 of 3')).toBeVisible();
      const register = page.getByRole('button', { name: 'Register' });
      await expect(register).toBeDisabled();
      save();
      await expect(register).toBeEnabled();
      await expect.poll(() => updates.length).toBe(2);

      await page.getByRole('button', { name: 'Next', exact: true }).click();
      await expect(page.getByText('2 of 3')).toBeVisible();
      await expect(
        page.getByText('You already registered this').filter({ visible: true })
      ).toBeVisible();
    });

    test('Next still works after registering an earlier one again @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        others: others().map((r) => ({ ...r, ownerId: OWNER.userId })),
      });
      const back = page.getByRole('button', { name: 'Back' });
      const next = page.getByRole('button', { name: 'Next', exact: true });
      await page.goto('/view/registry/complete/' + QUERY);
      await submit(page);
      await expect(page.getByText('2 of 3')).toBeVisible();
      await submit(page);
      await expect(page.getByText('3 of 3')).toBeVisible();
      await back.click();
      await expect(page.getByText('2 of 3')).toBeVisible();
      await back.click();
      await expect(page.getByText('1 of 3')).toBeVisible();
      await submit(page);
      await expect(page.getByText('2 of 3')).toBeVisible();

      await next.click();
      await expect(page.getByText('3 of 3')).toBeVisible();
      await expect(page).toHaveURL(/[?&]id=9/);
      await back.click();
      await expect(page.getByText('2 of 3')).toBeVisible();
    });

    test('one that cannot be read does not block the linked one @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        others: [
          {
            id: 8,
            prefix: '/first',
            ownerId: OWNER.userId,
            readError: 'Error getting namespace',
          },
        ],
      });
      await page.goto('/view/registry/complete/' + QUERY);

      await expect(page.getByText("Couldn't check whether")).toBeVisible();
      await expect(field(page, 'Description')).toBeVisible();
    });

    test('back from the Registry opens the last submitted one @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        others: [{ id: 8, prefix: '/first', ownerId: OWNER.userId }],
      });
      await page.goto('/view/registry/complete/' + QUERY);
      await submit(page);
      await expect(page.getByText('2 of 2')).toBeVisible();
      await submit(page);
      await expect(page).toHaveURL(/\/view\/registry\/$/);
      await page.goBack();

      await expect(page).toHaveURL(/[?&]id=8/);
      await expect(field(page, 'Description')).toBeVisible();
    });

    test('says what kind of registration each one is @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        others: [
          {
            id: 8,
            prefix: '/caches/cache.example.com',
            ownerId: OWNER.userId,
          },
          { id: 9, prefix: '/second', ownerId: OWNER.userId },
        ],
      });
      await page.goto('/view/registry/complete/' + QUERY);

      for (const [kind, prefix] of [
        ['Origin', 'e2e.example.com'],
        ['Cache', 'cache.example.com'],
        ['Namespace', '/second'],
      ]) {
        await expect(
          page.getByRole('heading', { name: `${kind}: ${prefix}`, exact: true })
        ).toBeVisible();
        await submit(page);
      }
    });

    test('a reload returns to the registration on screen @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      await mockRegistry(page, {
        loggedIn: true,
        ownerId: OWNER.userId,
        others: others().map((r) => ({ ...r, ownerId: OWNER.userId })),
      });
      await page.goto('/view/registry/complete/' + QUERY);
      await expect(page.getByText('1 of 3')).toBeVisible();
      await submit(page);
      await expect(page.getByText('2 of 3')).toBeVisible();
      await page.reload();

      await expect(page.getByText('1 of 2')).toBeVisible();
      await expect(page.getByText('Namespace: /first')).toBeVisible();
    });

    test('warns when it cannot tell whose a prefix is @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      const { listRequests } = await mockRegistry(page, {
        loggedIn: true,
        others: [
          { id: 8, prefix: '/first', keyError: 'no publishable keys' },
          { id: 9, prefix: '/second' },
        ],
      });
      await page.goto('/view/registry/claim/' + QUERY);

      await expect(page.getByText("Couldn't check whether")).toBeVisible();
      await expect(page.getByRole('checkbox')).toHaveCount(2);
      // The other statuses can be numerous and are not needed
      expect(new Set(listRequests)).toEqual(new Set(['Incomplete']));
    });

    test('a failed search still lets the linked one be claimed @mocked', async ({
      page,
    }) => {
      await signIn(page, OWNER, { servers });
      const { claims } = await mockRegistry(page, {
        loggedIn: true,
        others: others(),
        listFails: true,
      });
      await page.goto('/view/registry/claim/' + QUERY);

      await expect(page.getByText("Couldn't check whether")).toBeVisible();
      await page.getByRole('button', { name: 'Confirm and Continue' }).click();
      await expect(activeStep(page)).toHaveText('Finalize Details');
      expect(claims).toEqual([7]);
    });
  });

  test('the login page still returns the user to where they were @mocked', async ({
    page,
  }) => {
    await signedOut(page, { servers });
    await mockRegistry(page);
    const returnURL = encodeURIComponent('/view/registry/claim/' + QUERY);
    await page.goto(`/view/login/?returnURL=${returnURL}`);

    await expect(
      page.getByRole('link', { name: 'Login with OAuth' })
    ).toHaveAttribute(
      'href',
      `/api/v1.0/auth/oauth/login?nextUrl=${returnURL}`
    );

    await passwordLogin(page);

    await expect(page).toHaveURL(/\/view\/registry\/claim\/\?id=7/);
    await expect(
      page.getByRole('button', { name: 'Confirm and Continue' })
    ).toBeVisible();
  });
});
