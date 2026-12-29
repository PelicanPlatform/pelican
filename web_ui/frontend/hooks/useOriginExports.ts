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

import useSWR from 'swr';

import { OriginExportService } from '@/helpers/api/OriginExport';
import { getUser } from '@/helpers/login';

/**
 * The origin's exports as the current caller may see them, and a key naming
 * that caller. The endpoint answers signed-in and anonymous callers
 * differently, so the exports are cached per caller. `caller` is undefined
 * until it is known who they are.
 */
const useOriginExports = () => {
  const { data: user, error: userError } = useSWR('getUser', getUser);
  const caller =
    user === undefined && userError === undefined
      ? undefined
      : user?.authenticated
        ? `user:${user.user_id ?? user.user ?? ''}`
        : 'anonymous';
  const { data, error } = useSWR(
    caller ? ['OriginExport', 'getPrefixes', caller] : null,
    () => OriginExportService.getPrefixes()
  );
  return { caller, data, error };
};

export default useOriginExports;
