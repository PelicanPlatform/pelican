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

import { ArchiveUser } from '@/helpers/api/Archive';

/** A time the archive API gives in seconds since the epoch, or a dash. */
export const formatEpoch = (seconds?: number): string =>
  seconds ? new Date(seconds * 1000).toLocaleString() : '—';

/** An account by name, falling back to its id for one with no username. */
export const userLabel = (user?: ArchiveUser): string => {
  if (!user) return '—';
  const name = user.username || user.id;
  return user.displayName && user.displayName !== user.username
    ? `${user.displayName} (${name})`
    : name;
};

/** An amount against an optional limit: "3 GB of 10 GB", or just "3 GB". */
export const ofLimit = (value: string, limit?: string): string =>
  limit ? `${value} of ${limit}` : value;

/** Where the administration pages live. */
export const ARCHIVE_PAGE = '/origin/archive/';

/** The administration page of one stage request. */
export const archiveRequestPage = (id: string): string =>
  `/origin/archive/request/?id=${encodeURIComponent(id)}`;

/** Where the signed-in user's own pages live. */
export const MY_ARCHIVE_PAGE = '/origin/archive/me/';

/** The signed-in user's page of one of their stage requests. */
export const myArchiveRequestPage = (id: string): string =>
  `/origin/archive/me/request/?id=${encodeURIComponent(id)}`;
