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
  mockMyArchiveApi,
} from '../mocks/api/v1.0/origin_ui/archive';
import { PERSONAS, signIn } from '../shared_tests/navigationTests';

// A signed-in user's own archival storage. The live origin has no archival
// storage, so the user API is mocked: as the origin answers alice, who may
// stage, or refuses.

test.describe('Your archival storage (mocked)', () => {
  test.beforeEach(async ({ page }) => {
    await signIn(page, PERSONAS.user);
  });

  test('shows your usage against your quotas @mocked', async ({ page }) => {
    await mockMyArchiveApi(page);
    const archive = new ArchivePage(page, { mine: true });
    await archive.goto();

    await expect(archive.filesWaiting).toContainText('3 of 100,000');
    const tape = archive.exportCard('/tape');
    await expect(tape).toContainText('12 GB of 20 GB in 40 of 1,000 objects');
    await expect(tape).toContainText('Waiting for room: 5 GB in 3 objects');
    await expect(tape).toContainText('Pinned by everyone: 15 GB of 100 GB');
    const glacier = archive.exportCard('/glacier');
    await expect(glacier).toContainText('Pinned: 0 B in 0 objects');
    await expect(glacier).not.toContainText('Pinned by everyone');
  });

  test('lists only your requests, without owners @mocked', async ({ page }) => {
    await mockMyArchiveApi(page);
    const archive = new ArchivePage(page, { mine: true });
    await archive.goto();

    await expect(archive.requestRow(ALICE_REQUEST)).toBeVisible();
    await expect(archive.requestRow(BOB_REQUEST)).toHaveCount(0);
    await expect(
      archive.requestTable.getByRole('columnheader', { name: 'Owner' })
    ).toHaveCount(0);
    await expect(archive.userFilter).toHaveCount(0);

    await archive.showRequests('Finished');
    await expect(archive.requestRow(OLD_REQUEST)).toBeVisible();
    await expect(archive.requestRow(ALICE_REQUEST)).toHaveCount(0);
  });

  test('cancels your unfinished files through the user API @mocked', async ({
    page,
  }) => {
    await mockMyArchiveApi(page);
    const archive = new ArchivePage(page, { mine: true });
    await archive.goto();
    await archive.openRequest(ALICE_REQUEST);
    await expect(page).toHaveURL(/\/origin\/archive\/me\/request\//);

    const cancelled = page.waitForRequest(
      (r) =>
        r.method() === 'POST' &&
        r
          .url()
          .endsWith(`/origin_ui/archive/me/requests/${ALICE_REQUEST}/cancel`)
    );
    await archive.confirmAction('Cancel unfinished files');
    expect((await cancelled).postDataJSON()).toEqual({
      paths: ['/tape/run1/b.dat', '/tape/run1/c.dat'],
    });
  });

  test('deletes your request and returns to your page @mocked', async ({
    page,
  }) => {
    await mockMyArchiveApi(page);
    const archive = new ArchivePage(page, { mine: true });
    await archive.gotoRequest(ALICE_REQUEST);
    await expect(
      page.getByRole('link', { name: 'Archival Storage' }).first()
    ).toHaveAttribute('href', /\/origin\/archive\/me\/?$/);

    await archive.confirmAction('Delete request');
    await expect(page).toHaveURL(/\/origin\/archive\/me\/?$/);
    await expect(archive.requestRow(ALICE_REQUEST)).toHaveCount(0);
  });

  test('does not find someone else’s request @mocked', async ({ page }) => {
    await mockMyArchiveApi(page);
    const archive = new ArchivePage(page, { mine: true });
    await archive.gotoRequest(BOB_REQUEST);
    await expect(
      page.getByText(
        'There is no such stage request. It may have been deleted.'
      )
    ).toBeVisible();
  });

  test('says when your account may not stage here @mocked', async ({
    page,
  }) => {
    await mockMyArchiveApi(page, { refuse: 403 });
    const archive = new ArchivePage(page, { mine: true });
    await archive.goto();
    await expect(archive.noStaging).toBeVisible();
    await expect(archive.requestTable).toHaveCount(0);
  });

  test('says when the origin has no archival storage @mocked', async ({
    page,
  }) => {
    await mockMyArchiveApi(page, { refuse: 404 });
    const archive = new ArchivePage(page, { mine: true });
    await archive.goto();
    await expect(archive.noArchive).toBeVisible();
    await expect(archive.requestTable).toHaveCount(0);
  });
});
