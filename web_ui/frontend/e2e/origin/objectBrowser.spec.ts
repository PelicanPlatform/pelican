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

import fs from 'fs';
import { test, expect } from '@playwright/test';
import { ObjectBrowserPage } from './pages/ObjectBrowserPage';

/**
 * End-to-end tests for the Origin Object Browser on a private export.
 *
 * These exercise the real data path: the client signs in to the embedded
 * issuer and uses the token it gets to list, upload and download through the
 * Origin's data endpoint. They need an Origin set up as described in
 * e2e/README.md (Object Browser), and fail on one that is not.
 */

/** The private export, and the part of it the signed-in user may read. */
const NAMESPACE = '/test/github-actions';
const HOME = `${NAMESPACE}/admin`;

// The project sends the web UI token as a header with every request, which
// would replace the one the client got from the issuer on its data requests.
// The login cookie is what signs the client in, so send only that.
test.use({ extraHTTPHeaders: {} });

test.describe('Origin Object Browser', () => {
  test.describe('signed in', () => {
    let browser: ObjectBrowserPage;

    test.beforeEach(async ({ page }) => {
      browser = new ObjectBrowserPage(page);
    });

    test('lists a private export from the page itself @smoke @federation', async ({
      page,
    }) => {
      await browser.goto();
      await browser.expectAuthorized();
      await expect(browser.heading).toBeVisible();
      await expect(browser.location(NAMESPACE)).toBeVisible();

      await browser.enterFileView();
      await expect(browser.fileRow('listing')).toBeVisible();
    });

    test('lists a private directory opened by a link @smoke @federation', async () => {
      await browser.gotoPath(`${HOME}/listing`, await browser.dataHost());
      await browser.expectAuthorized();

      // The listing arrives by itself once the client has signed in.
      await expect(browser.fileRow('hello.txt')).toBeVisible();
      await expect(browser.emptyDirectory).toHaveCount(0);

      // A directory opens rather than downloading.
      await browser.fileRow('nested').click();
      await expect(browser.fileRow('deep.txt')).toBeVisible();
    });

    test('uploads a file and shows it in the listing @mutating @slow @federation', async () => {
      const fileName = `e2e-upload-${Date.now()}.txt`;
      const contents = `pelican object-browser upload test\n${fileName}\n`;
      const localPath = test.info().outputPath(fileName);
      fs.writeFileSync(localPath, contents);

      await browser.goto();
      await browser.expectAuthorized();
      await browser.enterFileView();
      await browser.uploadFile(localPath);

      await expect(browser.fileRow(fileName)).toBeVisible({ timeout: 15000 });
    });

    test('downloads an uploaded file with matching contents @mutating @slow @federation', async () => {
      const fileName = `e2e-roundtrip-${Date.now()}.txt`;
      const contents = `pelican object-browser round-trip test\n${fileName}\n`;
      const localPath = test.info().outputPath(fileName);
      fs.writeFileSync(localPath, contents);

      // Upload, then confirm it is listed before downloading it back.
      await browser.goto();
      await browser.expectAuthorized();
      await browser.enterFileView();
      await browser.uploadFile(localPath);
      await expect(browser.fileRow(fileName)).toBeVisible({ timeout: 15000 });

      const download = await browser.downloadFile(fileName);
      const downloadedPath = await download.path();
      expect(downloadedPath).not.toBeNull();

      const downloaded = fs.readFileSync(downloadedPath!, 'utf-8');
      expect(downloaded).toBe(contents);
    });
  });

  test.describe('signed out', () => {
    test.use({ storageState: { cookies: [], origins: [] } });

    test('is asked to log in for a link into a private export @smoke @federation', async ({
      page,
      baseURL,
    }) => {
      const browser = new ObjectBrowserPage(page);
      await browser.gotoPath(`${HOME}/listing`, new URL(baseURL!).host);
      await expect(page).toHaveURL(/\/login\//);
    });
  });
});
