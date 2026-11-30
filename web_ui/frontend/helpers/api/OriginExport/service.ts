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

import { fetchApi } from '@/helpers/api';
import { API_V1_BASE_URL } from '../constants';
import { ApiService } from '../types';
import { OriginExportPrefixes } from './types';

type OriginExportApiService = ApiService & {
  getPrefixes: () => Promise<OriginExportPrefixes>;
  hasPublicReads: () => Promise<boolean>;
};

const OriginExportService = {
  id: 'OriginExport',
  // Anyone may call this: signed-in callers get every export, anonymous
  // callers only the public-read ones (401 when there are none). The full
  // /origin_ui/exports response is admin-only because it carries storage
  // details and registry edit tokens.
  getPrefixes: async (): Promise<OriginExportPrefixes> => {
    const response = await fetchApi(() =>
      fetch(`${API_V1_BASE_URL}/origin_ui/exports/prefixes`)
    );
    return await response.json();
  },
  // Whether this origin has an export a caller who has not signed in can
  // browse. Asked of the exports endpoint itself, which answers an anonymous
  // caller with the public-read exports or, when there are none, 401. Any
  // other failure, a network error or a body that cannot be read included,
  // also reads as "no", so the caller is sent to log in rather than left
  // waiting on an answer that will not come.
  hasPublicReads: async (): Promise<boolean> => {
    try {
      const response = await fetch(
        `${API_V1_BASE_URL}/origin_ui/exports/prefixes`
      );
      if (!response.ok) {
        return false;
      }
      const prefixes: OriginExportPrefixes = await response.json();
      return prefixes.exports.some((e) => e.publicRead);
    } catch {
      return false;
    }
  },
} as const satisfies OriginExportApiService;

export default OriginExportService;
