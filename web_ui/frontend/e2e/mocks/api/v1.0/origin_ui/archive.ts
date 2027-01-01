/***************************************************************
 *
 * Copyright (C) 2027, Pelican Project, Morgridge Institute for Research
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

import { Page, Request, Route } from '@playwright/test';

import {
  ArchiveAdminUsage,
  ArchiveMyUsage,
  ArchiveRequestList,
  ArchiveRequestStatus,
} from '@/helpers/api/Archive';

const now = Math.floor(Date.now() / 1000);
const GB = 1_000_000_000;

export const mockArchiveUsage: ArchiveAdminUsage = {
  exports: [
    {
      path: '/tape',
      limits: {
        maxPinnedBytes: 100 * GB,
        maxPinnedBytesPerUser: 20 * GB,
        maxPinnedObjectsPerUser: 1000,
      },
      pinnedBytes: 15 * GB,
      pinnedObjects: 42,
      heldBytes: 5 * GB,
      heldObjects: 3,
      users: [
        {
          id: 'user-alice',
          username: 'alice',
          displayName: 'Alice Archer',
          pinnedBytes: 12 * GB,
          pinnedObjects: 40,
          heldBytes: 5 * GB,
          heldObjects: 3,
        },
        {
          id: 'user-bob',
          username: 'bob',
          displayName: '',
          pinnedBytes: 3 * GB,
          pinnedObjects: 2,
          heldBytes: 0,
          heldObjects: 0,
        },
      ],
    },
    {
      path: '/glacier',
      limits: {},
      pinnedBytes: 0,
      pinnedObjects: 0,
      heldBytes: 0,
      heldObjects: 0,
      users: [],
    },
  ],
};

export const ALICE_REQUEST = 'aaaaaaaa-0000-4000-8000-000000000001';
export const BOB_REQUEST = 'bbbbbbbb-0000-4000-8000-000000000002';
export const OLD_REQUEST = 'cccccccc-0000-4000-8000-000000000003';

export const mockArchiveRequests: ArchiveRequestList['requests'] = [
  {
    id: ALICE_REQUEST,
    createdAt: now - 600,
    startedAt: now - 590,
    files: { COMPLETED: 1, STARTED: 1, SUBMITTED: 1 },
    owner: { id: 'user-alice', username: 'alice', displayName: 'Alice Archer' },
  },
  {
    id: BOB_REQUEST,
    createdAt: now - 1200,
    startedAt: now - 1190,
    onRead: true,
    files: { STARTED: 2 },
    owner: { id: 'user-bob', username: 'bob', displayName: '' },
  },
  {
    id: OLD_REQUEST,
    createdAt: now - 86400,
    startedAt: now - 86300,
    completedAt: now - 86000,
    files: { COMPLETED: 1, FAILED: 1 },
    owner: { id: 'user-alice', username: 'alice', displayName: 'Alice Archer' },
  },
];

export const mockAliceRequestStatus: ArchiveRequestStatus = {
  id: ALICE_REQUEST,
  createdAt: now - 600,
  startedAt: now - 590,
  files: [
    {
      path: '/tape/run1/a.dat',
      state: 'COMPLETED',
      startedAt: now - 590,
      finishedAt: now - 300,
    },
    { path: '/tape/run1/b.dat', state: 'STARTED', startedAt: now - 590 },
    { path: '/tape/run1/c.dat', state: 'SUBMITTED' },
  ],
};

export const mockOldRequestStatus: ArchiveRequestStatus = {
  id: OLD_REQUEST,
  createdAt: now - 86400,
  startedAt: now - 86300,
  completedAt: now - 86000,
  files: [
    {
      path: '/tape/old/ok.dat',
      state: 'COMPLETED',
      startedAt: now - 86300,
      finishedAt: now - 86100,
    },
    {
      path: '/tape/old/bad.dat',
      state: 'FAILED',
      error: 'the archive has no copy of this object',
      startedAt: now - 86300,
      finishedAt: now - 86000,
    },
  ],
};

const ARCHIVE_URL_PATTERN = '**/api/v1.0/origin_ui/archive/**';

const json = (body: unknown, status = 200) => ({
  status,
  contentType: 'application/json',
  body: JSON.stringify(body),
});

const problem = (status: number, title: string, detail: string) => ({
  status,
  contentType: 'application/problem+json',
  body: JSON.stringify({ title, status, detail }),
});

/** Alice's usage, as the user API reports it to her. */
export const mockMyArchiveUsage: ArchiveMyUsage = {
  exports: [
    {
      path: '/tape',
      limits: {
        maxPinnedBytes: 100 * GB,
        maxPinnedBytesPerUser: 20 * GB,
        maxPinnedObjectsPerUser: 1000,
      },
      pinnedBytes: 12 * GB,
      pinnedObjects: 40,
      heldBytes: 5 * GB,
      heldObjects: 3,
      exportPinnedBytes: 15 * GB,
    },
    {
      path: '/glacier',
      limits: {},
      pinnedBytes: 0,
      pinnedObjects: 0,
      heldBytes: 0,
      heldObjects: 0,
      exportPinnedBytes: 0,
    },
  ],
  filesWaiting: 3,
  maxFilesWaiting: 100_000,
};

/** What the mocked API was asked to do, in order. */
export interface ArchiveApiCalls {
  requests: Request[];
}

/**
 * Answers the routes for stage requests under rest, the path after the API's
 * base, as the origin answers them for requests, the ones the caller can
 * reach.
 */
const serveRequests = (
  route: Route,
  rest: string,
  requests: ArchiveRequestList['requests'],
  deleted: Set<string>
) => {
  const request = route.request();
  const url = new URL(request.url());
  const method = request.method();
  const statuses: Record<string, ArchiveRequestStatus> = {
    [ALICE_REQUEST]: mockAliceRequestStatus,
    [OLD_REQUEST]: mockOldRequestStatus,
  };
  const reachable = (id: string) =>
    !deleted.has(id) && requests.some((r) => r.id === id);

  if (method === 'GET' && rest === 'requests') {
    const active = url.searchParams.get('active');
    const user = url.searchParams.get('user');
    return route.fulfill(
      json({
        requests: requests.filter(
          (r) =>
            !deleted.has(r.id) &&
            (active === null || (active === 'true') === !r.completedAt) &&
            (!user || r.owner?.id === user)
        ),
      })
    );
  }

  const match = rest.match(/^requests\/([^/]+)(?:\/(cancel|release))?$/);
  if (!match) {
    return route.fulfill(problem(404, 'Not found', 'No such route'));
  }
  const [, id, action] = match;
  if (!reachable(id) || !statuses[id]) {
    return route.fulfill(
      problem(404, 'Not found', `There is no stage request ${id}`)
    );
  }
  if (method === 'GET' && !action) {
    return route.fulfill(json(statuses[id]));
  }
  if (method === 'POST' && action) {
    return route.fulfill({ status: 200, body: '' });
  }
  if (method === 'DELETE' && !action) {
    deleted.add(id);
    return route.fulfill({ status: 200, body: '' });
  }
  return route.fulfill(problem(405, 'Method not allowed', method));
};

/**
 * Intercepts the origin's archive administration API as an origin with two
 * exports with archival storage answers it:
 *   - GET    usage                  -> mockArchiveUsage
 *   - GET    requests[?active&user] -> mockArchiveRequests, filtered
 *   - GET    requests/{id}          -> that request's status, or 404
 *   - POST   requests/{id}/cancel   -> 200
 *   - POST   requests/{id}/release  -> 200
 *   - DELETE requests/{id}          -> 200, after which GET answers 404
 * The live origin the tests run against has no archival storage, so every
 * populated view has to be mocked; the live 404 is tested separately. The
 * user API under me/ is left to mockMyArchiveApi.
 */
export async function mockArchiveApi(page: Page): Promise<ArchiveApiCalls> {
  const calls: ArchiveApiCalls = { requests: [] };
  const deleted = new Set<string>();

  await page.route(ARCHIVE_URL_PATTERN, (route) => {
    const request = route.request();
    const rest = new URL(request.url()).pathname.replace(
      /^.*\/origin_ui\/archive\//,
      ''
    );
    if (rest.startsWith('me/')) {
      return route.fallback();
    }
    calls.requests.push(request);
    if (request.method() === 'GET' && rest === 'usage') {
      return route.fulfill(json(mockArchiveUsage));
    }
    return serveRequests(route, rest, mockArchiveRequests, deleted);
  });

  return calls;
}

/**
 * Intercepts the archive's user API (me/) as the origin answers it for alice,
 * signed in and allowed to stage: her usage, and her own requests, without
 * owners. refuse instead answers every route with 404, as an origin with no
 * archival storage does, or 403, as it does for a user who may not stage.
 */
export async function mockMyArchiveApi(
  page: Page,
  { refuse }: { refuse?: 403 | 404 } = {}
): Promise<ArchiveApiCalls> {
  const calls: ArchiveApiCalls = { requests: [] };
  const deleted = new Set<string>();
  const mine = mockArchiveRequests
    .filter((r) => r.owner?.id === 'user-alice')
    .map((r) => ({ ...r, owner: undefined }));

  await page.route(ARCHIVE_URL_PATTERN, (route) => {
    const request = route.request();
    const rest = new URL(request.url()).pathname.replace(
      /^.*\/origin_ui\/archive\//,
      ''
    );
    if (!rest.startsWith('me/')) {
      return route.fallback();
    }
    calls.requests.push(request);
    if (refuse === 404) {
      return route.fulfill(
        problem(
          404,
          'Not found',
          'This origin has no exports with archival storage'
        )
      );
    }
    if (refuse === 403) {
      return route.fulfill(
        problem(
          403,
          'Forbidden',
          'your account may not stage files in any export with archival storage'
        )
      );
    }
    const mineRest = rest.slice('me/'.length);
    if (request.method() === 'GET' && mineRest === 'usage') {
      return route.fulfill(json(mockMyArchiveUsage));
    }
    return serveRequests(route, mineRest, mine, deleted);
  });

  return calls;
}
