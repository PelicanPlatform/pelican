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

import { secureFetch } from '@/helpers/login';
import { API_V1_BASE_URL } from '../constants';
import {
  ArchiveAdminUsage,
  ArchiveMyUsage,
  ArchiveRequestList,
  ArchiveRequestQuery,
  ArchiveRequestStatus,
} from './types';

const ARCHIVE_URL = `${API_V1_BASE_URL}/origin_ui/archive`;

/**
 * A refusal from an archive API of the web UI. The archive service answers
 * with RFC 7807 problem documents, while the login and administrator checks in
 * front of it answer with Pelican's usual `{ status, msg }`; message is
 * whichever of the two explains the refusal.
 */
export class ArchiveApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ArchiveApiError';
    this.status = status;
  }
}

/**
 * Whether an error says the origin has no exports with archival storage: the
 * usage and listing routes answer 404 for nothing else.
 */
export const isNoArchiveError = (e: unknown): boolean =>
  e instanceof ArchiveApiError && e.status === 404;

/**
 * Whether an error from the user API's usage or listing says the user may not
 * stage in any export with archival storage.
 */
export const isNoStagingError = (e: unknown): boolean =>
  e instanceof ArchiveApiError && e.status === 403;

const refusal = async (response: Response): Promise<ArchiveApiError> => {
  let message = response.statusText || `HTTP ${response.status}`;
  try {
    const body = await response.json();
    message = body?.detail || body?.title || body?.msg || message;
  } catch {
    // The body was not JSON; the status text will do.
  }
  return new ArchiveApiError(response.status, message);
};

const get = async <T>(url: string): Promise<T> => {
  const response = await fetch(url);
  if (!response.ok) {
    throw await refusal(response);
  }
  return (await response.json()) as T;
};

const act = async (
  url: string,
  method: 'POST' | 'DELETE',
  paths?: string[]
): Promise<void> => {
  const response = await secureFetch(url, {
    method,
    ...(paths
      ? {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ paths }),
        }
      : {}),
  });
  if (!response.ok) {
    throw await refusal(response);
  }
};

/**
 * The routes for stage requests, the same under the administration API, where
 * they reach every request, and under the user API, where they reach the
 * signed-in user's own.
 */
export interface ArchiveRequestsApi {
  /** Tells the request caches of the two APIs apart. */
  readonly id: string;
  listRequests: (query?: ArchiveRequestQuery) => Promise<ArchiveRequestList>;
  getRequest: (id: string) => Promise<ArchiveRequestStatus>;
  /** Stops recalling the given files; files already finished are untouched. */
  cancel: (id: string, paths: string[]) => Promise<void>;
  /**
   * Drops the request's pins on the given files, cancelling any still waiting
   * to come online.
   */
  release: (id: string, paths: string[]) => Promise<void>;
  /** Cancels the request and forgets it, with its pins. */
  remove: (id: string) => Promise<void>;
}

const requestsApi = (id: string, base: string): ArchiveRequestsApi => {
  const requestUrl = (requestId: string) =>
    `${base}/requests/${encodeURIComponent(requestId)}`;
  return {
    id,
    listRequests: (query = {}) => {
      const params = new URLSearchParams();
      if (query.active !== undefined)
        params.set('active', String(query.active));
      if (query.user) params.set('user', query.user);
      if (query.before) params.set('before', query.before);
      if (query.limit) params.set('limit', String(query.limit));
      const qs = params.toString();
      return get<ArchiveRequestList>(`${base}/requests${qs ? `?${qs}` : ''}`);
    },
    getRequest: (requestId) => get<ArchiveRequestStatus>(requestUrl(requestId)),
    cancel: (requestId, paths) =>
      act(`${requestUrl(requestId)}/cancel`, 'POST', paths),
    release: (requestId, paths) =>
      act(`${requestUrl(requestId)}/release`, 'POST', paths),
    remove: (requestId) => act(requestUrl(requestId), 'DELETE'),
  };
};

/** The origin's archive administration API. Every route needs an admin. */
const ArchiveService = {
  ...requestsApi('Archive', ARCHIVE_URL),

  getUsage: (): Promise<ArchiveAdminUsage> =>
    get<ArchiveAdminUsage>(`${ARCHIVE_URL}/usage`),
} as const;

/**
 * The signed-in user's own staging: their usage and their requests. Every
 * route needs a login, and storage.stage among what the origin's issuer would
 * grant the user.
 */
export const MyArchiveService = {
  ...requestsApi('MyArchive', `${ARCHIVE_URL}/me`),

  getUsage: (): Promise<ArchiveMyUsage> =>
    get<ArchiveMyUsage>(`${ARCHIVE_URL}/me/usage`),
} as const;

export default ArchiveService;
