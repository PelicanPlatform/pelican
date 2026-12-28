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

import { useCallback } from 'react';
import useSWR from 'swr';

import { UserService } from '@/helpers/api';
import useServiceSWR from '@/hooks/useServiceSWR';
import { getUser } from '@/helpers/login';
import { hasScope } from '@/index';
import { UserCard } from '@/types';

export type UserLookup = (id?: string) => UserCard | undefined;

// useUserLookup resolves a stored User.ID to a UserCard so the UI can show a
// name instead of an opaque ID.
//
// Only user admins can list users. Everyone else can resolve themselves
// and nobody else; callers fall back to the raw ID for the rest.
const useUserLookup = (): UserLookup => {
  const { data: session } = useSWR('getUser', getUser);
  const canListUsers = hasScope(session, 'server.user_admin');
  // Same service call as other user pickers (e.g. the registry form), so
  // SWR shares one cached request between them
  const { data: users } = useServiceSWR(
    'Could not fetch users.',
    canListUsers ? UserService : null,
    'getAll',
    []
  );

  return useCallback(
    (id?: string) => {
      if (!id) {
        return undefined;
      }
      const match = users?.find((u) => u.id === id);
      if (match) {
        return {
          id: match.id,
          username: match.username,
          displayName: match.displayName ?? '',
        };
      }
      if (session?.user && id === session.user_id) {
        return {
          id,
          username: session.user,
          displayName: session.displayName ?? '',
        };
      }
      return undefined;
    },
    [users, session]
  );
};

export default useUserLookup;
