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

import { CollectionUserCard } from '@/helpers/api/Collection';

// Types for the origin's archive APIs in the web UI: administration at
// /api/v1.0/origin_ui/archive (origin_archive.RegisterAdminRoutes) and each
// signed-in user's own staging at /api/v1.0/origin_ui/archive/me
// (origin_archive.RegisterUserRoutes). They mirror the Go types in the
// archive package: usage.go for usage and request listings, taperest.go for a
// request's status.

/** The state of one file in a stage request (archive.FileState). */
export type ArchiveFileState =
  | 'SUBMITTED'
  | 'STARTED'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED';

export const ARCHIVE_FILE_STATES: ArchiveFileState[] = [
  'SUBMITTED',
  'STARTED',
  'COMPLETED',
  'FAILED',
  'CANCELLED',
];

/** Whether a file in this state will change no further. */
export const isTerminalState = (state: ArchiveFileState): boolean =>
  state === 'COMPLETED' || state === 'FAILED' || state === 'CANCELLED';

/** An export's pin quotas; an absent limit means none. */
export interface ArchiveExportLimits {
  maxPinnedBytesPerUser?: number;
  maxPinnedObjectsPerUser?: number;
  maxPinnedBytes?: number;
}

/**
 * What pins cost: pinned objects count against the quotas, held ones are
 * waiting to be admitted against them.
 */
export interface ArchiveUsage {
  pinnedBytes: number;
  pinnedObjects: number;
  heldBytes: number;
  heldObjects: number;
}

/**
 * A Pelican account, as the administration API names one.  It is the
 * server's UserCard; username and displayName are empty for an account the
 * origin no longer knows.
 */
export type ArchiveUser = CollectionUserCard;

export interface ArchiveUserUsage extends ArchiveUser, ArchiveUsage {}

/**
 * One export's usage. Its pinned totals count an object pinned for several
 * users once, as maxPinnedBytes does; its held totals are summed over users.
 */
export interface ArchiveExportUsage extends ArchiveUsage {
  path: string;
  limits: ArchiveExportLimits;
  users: ArchiveUserUsage[];
}

/** GET /origin_ui/archive/usage */
export interface ArchiveAdminUsage {
  exports: ArchiveExportUsage[];
}

/** One export's usage by the signed-in user. */
export interface ArchiveMyExportUsage extends ArchiveUsage {
  path: string;
  limits: ArchiveExportLimits;
  /**
   * What all users together count against maxPinnedBytes; near that limit,
   * files wait however little the user has pinned.
   */
  exportPinnedBytes: number;
}

/** GET /origin_ui/archive/me/usage */
export interface ArchiveMyUsage {
  exports: ArchiveMyExportUsage[];
  /**
   * How many of the user's files, on every export, are not yet online,
   * failed or cancelled; a request taking it past maxFilesWaiting is refused.
   */
  filesWaiting: number;
  maxFilesWaiting: number;
}

/** A stage request without its files. Times are seconds since the epoch. */
export interface ArchiveRequestSummary {
  id: string;
  createdAt: number;
  startedAt?: number;
  completedAt?: number;
  /** The request was made by a read that asked for a recall. */
  onRead?: boolean;
  /** The request's files counted by state. */
  files: Partial<Record<ArchiveFileState, number>>;
  owner?: ArchiveUser;
}

/** GET .../requests: a page of requests, newest first. */
export interface ArchiveRequestList {
  requests: ArchiveRequestSummary[];
  /** Pass as `before` to fetch the following page. */
  next?: string;
}

export interface ArchiveFileStatus {
  path: string;
  state: ArchiveFileState;
  error?: string;
  startedAt?: number;
  finishedAt?: number;
}

/** GET .../requests/{id} */
export interface ArchiveRequestStatus {
  id: string;
  createdAt: number;
  startedAt?: number;
  completedAt?: number;
  files: ArchiveFileStatus[];
}

/** Which requests to list. */
export interface ArchiveRequestQuery {
  /** true: unfinished requests only; false: finished ones only. */
  active?: boolean;
  /** Only this account's requests, by its id (administration only). */
  user?: string;
  /** The `next` of the previous page. */
  before?: string;
  limit?: number;
}
