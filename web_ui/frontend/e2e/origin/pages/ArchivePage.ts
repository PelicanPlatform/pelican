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

import { Locator, Page, expect } from '@playwright/test';

/**
 * Page Object Model for the Origin's archival storage pages: the
 * administrators' overview (/view/origin/archive/) with usage and everyone's
 * stage requests, the signed-in user's own (/view/origin/archive/me/, with
 * mine), and a request's page under each (request/?id=).
 */
export class ArchivePage {
  readonly page: Page;
  readonly pageUrl: string;

  readonly heading: Locator;
  readonly noArchive: Locator;
  readonly noStaging: Locator;
  readonly filesWaiting: Locator;
  readonly requestTable: Locator;
  readonly userFilter: Locator;

  constructor(page: Page, { mine = false }: { mine?: boolean } = {}) {
    this.page = page;
    this.pageUrl = mine
      ? './view/origin/archive/me/'
      : './view/origin/archive/';
    this.heading = page.getByRole('heading', { name: 'Archival Storage' });
    this.noArchive = page.getByText(
      'This origin has no exports with archival storage.'
    );
    this.noStaging = page.getByText(
      'Your account may not stage objects from archival storage on this origin.'
    );
    this.filesWaiting = page.getByTestId('archive-files-waiting');
    this.requestTable = page.getByRole('table', { name: 'Stage requests' });
    this.userFilter = page.getByTestId('archive-user-filter');
  }

  async goto() {
    await this.page.goto(this.pageUrl);
    await expect(this.heading).toBeVisible();
  }

  /** The card of the export with this federation prefix. */
  exportCard(path: string): Locator {
    return this.page
      .getByTestId('archive-export')
      .filter({ has: this.page.getByRole('heading', { name: path }) });
  }

  /** The row of a user in an export's usage table, by how it names them. */
  userRow(path: string, label: string): Locator {
    return this.exportCard(path)
      .getByRole('row')
      .filter({
        has: this.page.getByRole('cell', { name: label, exact: true }),
      });
  }

  /** Lists unfinished, finished or all requests. */
  async showRequests(which: 'Unfinished' | 'Finished' | 'All') {
    await this.page.getByRole('button', { name: which, exact: true }).click();
  }

  /** The request table's row for the request with this id. */
  requestRow(id: string): Locator {
    return this.requestTable
      .getByRole('row')
      .filter({ hasText: id.substring(0, 8) });
  }

  async openRequest(id: string) {
    await this.requestRow(id)
      .getByRole('link', { name: id.substring(0, 8) })
      .click();
    await expect(
      this.page.getByRole('heading', { name: 'Stage request' })
    ).toBeVisible();
  }

  /** Opens a request's page directly by URL. */
  async gotoRequest(id: string) {
    await this.page.goto(
      `${this.pageUrl}request/?id=${encodeURIComponent(id)}`
    );
    await expect(
      this.page.getByRole('heading', { name: 'Stage request' })
    ).toBeVisible();
  }

  /** The row of a file on a request's page. */
  fileRow(path: string): Locator {
    return this.page
      .getByRole('table', { name: 'Files of the stage request' })
      .getByRole('row')
      .filter({ hasText: path });
  }

  /**
   * Runs one of a request's actions, which ask for a second click to
   * confirm rather than opening a dialog.
   */
  async confirmAction(
    name: 'Cancel unfinished files' | 'Release all files' | 'Delete request'
  ) {
    await this.page.getByRole('button', { name }).click();
    await this.page.getByRole('button', { name: 'Confirm' }).click();
  }
}
