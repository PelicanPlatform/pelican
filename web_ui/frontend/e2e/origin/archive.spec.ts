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

import { expect, test } from '@playwright/test';

import { ArchivePage } from './pages/ArchivePage';
import {
  ALICE_REQUEST,
  BOB_REQUEST,
  OLD_REQUEST,
  mockArchiveApi,
} from '../mocks/api/v1.0/origin_ui/archive';

// The origin these tests run against has no export with archival storage, so
// the live test checks what the pages make of the real API's answer to that,
// through the real login and administrator checks. Everything that needs
// archival storage -- usage, requests and the actions on them -- is mocked.

test.describe('Archival storage (live API)', () => {
  test('says the origin has no archival storage @smoke', async ({ page }) => {
    const archive = new ArchivePage(page);
    await archive.goto();
    await expect(archive.noArchive).toBeVisible();
    await expect(archive.requestTable).not.toBeVisible();
  });
});

test.describe('Archival storage (mocked)', () => {
  test('shows each export’s usage against its quotas @mocked', async ({
    page,
  }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.goto();

    const tape = archive.exportCard('/tape');
    await expect(tape).toContainText('15 GB of 100 GB in 42 objects');
    await expect(tape).toContainText('Waiting for room: 5 GB in 3 objects');
    // An account with a display name is shown by it, then by its username.
    await expect(
      archive.userRow('/tape', 'Alice Archer (alice)')
    ).toContainText('12 GB of 20 GB');
    await expect(archive.userRow('/tape', 'bob')).toContainText('2 of 1,000');

    const glacier = archive.exportCard('/glacier');
    await expect(glacier).toContainText('Per-user quota: none');
    await expect(glacier).toContainText(
      'No one has files pinned or waiting here.'
    );
  });

  test('lists unfinished requests, then finished ones @mocked', async ({
    page,
  }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.goto();

    await expect(archive.requestRow(ALICE_REQUEST)).toBeVisible();
    await expect(archive.requestRow(BOB_REQUEST)).toContainText('On read');
    await expect(archive.requestRow(ALICE_REQUEST)).toContainText(
      'Recalling 1'
    );
    await expect(archive.requestRow(OLD_REQUEST)).not.toBeVisible();

    await archive.showRequests('Finished');
    await expect(archive.requestRow(OLD_REQUEST)).toContainText('Failed 1');
    await expect(archive.requestRow(ALICE_REQUEST)).not.toBeVisible();

    await archive.showRequests('All');
    await expect(archive.requestRow(ALICE_REQUEST)).toBeVisible();
    await expect(archive.requestRow(OLD_REQUEST)).toBeVisible();
  });

  test('lists one user’s requests from their usage @mocked', async ({
    page,
  }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.goto();

    const listed = page.waitForRequest(
      (r) =>
        r.url().includes('/origin_ui/archive/requests') &&
        new URL(r.url()).searchParams.get('user') === 'user-bob'
    );
    await archive
      .userRow('/tape', 'bob')
      .getByRole('button', { name: 'Requests' })
      .click();
    await listed;

    await expect(archive.userFilter).toContainText('bob');
    await expect(archive.requestRow(BOB_REQUEST)).toBeVisible();
    await expect(archive.requestRow(ALICE_REQUEST)).not.toBeVisible();

    // Clearing the filter lists everyone's again.
    await archive.userFilter.locator('svg').click();
    await expect(archive.userFilter).not.toBeVisible();
    await expect(archive.requestRow(ALICE_REQUEST)).toBeVisible();
  });

  test('shows a request’s files and cancels the unfinished ones @mocked', async ({
    page,
  }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.goto();
    await archive.openRequest(ALICE_REQUEST);

    await expect(archive.fileRow('/tape/run1/a.dat')).toContainText('Online');
    await expect(archive.fileRow('/tape/run1/b.dat')).toContainText(
      'Recalling'
    );
    await expect(archive.fileRow('/tape/run1/c.dat')).toContainText('Waiting');

    const cancelled = page.waitForRequest(
      (r) =>
        r.method() === 'POST' &&
        r.url().endsWith(`/origin_ui/archive/requests/${ALICE_REQUEST}/cancel`)
    );
    await archive.confirmAction('Cancel unfinished files');
    const request = await cancelled;
    expect(request.postDataJSON()).toEqual({
      paths: ['/tape/run1/b.dat', '/tape/run1/c.dat'],
    });
  });

  test('releases every file of a request @mocked', async ({ page }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.gotoRequest(ALICE_REQUEST);

    const released = page.waitForRequest(
      (r) =>
        r.method() === 'POST' &&
        r.url().endsWith(`/origin_ui/archive/requests/${ALICE_REQUEST}/release`)
    );
    await archive.confirmAction('Release all files');
    const request = await released;
    expect(request.postDataJSON()).toEqual({
      paths: ['/tape/run1/a.dat', '/tape/run1/b.dat', '/tape/run1/c.dat'],
    });
  });

  test('deletes a request and returns to the list @mocked', async ({
    page,
  }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.gotoRequest(ALICE_REQUEST);

    const deleted = page.waitForRequest(
      (r) =>
        r.method() === 'DELETE' &&
        r.url().endsWith(`/origin_ui/archive/requests/${ALICE_REQUEST}`)
    );
    await archive.confirmAction('Delete request');
    await deleted;

    await expect(archive.heading).toBeVisible();
    await expect(archive.requestRow(BOB_REQUEST)).toBeVisible();
    await expect(archive.requestRow(ALICE_REQUEST)).not.toBeVisible();
  });

  test('shows why a file failed, and offers no cancel once finished @mocked', async ({
    page,
  }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.gotoRequest(OLD_REQUEST);

    await expect(archive.fileRow('/tape/old/bad.dat')).toContainText(
      'the archive has no copy of this object'
    );
    await expect(
      page.getByRole('button', { name: 'Release all files' })
    ).toBeVisible();
    await expect(
      page.getByRole('button', { name: 'Cancel unfinished files' })
    ).not.toBeVisible();
  });

  test('says when a request does not exist @mocked', async ({ page }) => {
    await mockArchiveApi(page);
    const archive = new ArchivePage(page);
    await archive.gotoRequest('dddddddd-0000-4000-8000-000000000004');
    await expect(
      page.getByText('There is no such stage request.', { exact: false })
    ).toBeVisible();
  });
});
