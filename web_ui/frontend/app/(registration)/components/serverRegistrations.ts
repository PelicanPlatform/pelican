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

import { RegistryNamespace } from '@/index';
import { getNamespacePubkey, getNamespaces } from '@/helpers/api';

// How many public keys are requested at a time
const KEY_BATCH_SIZE = 10;

interface ServerRegistrations {
  registrations: RegistryNamespace[];
  /** False if some registration's key could not be read to compare it */
  allChecked: boolean;
}

/**
 * Finds the other Incomplete registrations made by the server behind a
 * registration, limited to those that nobody or the given user owns.
 *
 * A server signs all of its registrations with the same key, so they are
 * matched by public key. The result is only a suggestion of what to claim: the
 * registry verifies the access token against each registration's key.
 *
 * The results come from the list endpoint, which omits fields such as
 * custom_fields. Fetch a registration by ID before editing it.
 */
export const findServerRegistrations = async (
  registration: RegistryNamespace,
  userId?: string
): Promise<ServerRegistrations> => {
  const response = await getNamespaces('Incomplete');
  const incomplete: RegistryNamespace[] = await response.json();
  const candidates = incomplete.filter(
    ({ id, admin_metadata: { user_id: owner } }) =>
      id !== registration.id && (!owner || owner === userId)
  );
  if (candidates.length === 0) {
    return { registrations: [], allChecked: true };
  }

  const serverKeys = new Set(await getKeys(registration.id));
  const matches: RegistryNamespace[] = [];
  let allChecked = true;
  for (let i = 0; i < candidates.length; i += KEY_BATCH_SIZE) {
    const batch = candidates.slice(i, i + KEY_BATCH_SIZE);
    const batchKeys = await Promise.all(
      batch.map(({ id }) =>
        getKeys(id).catch((e) => {
          console.error(e);
          allChecked = false;
          return [];
        })
      )
    );
    matches.push(
      ...batch.filter((_, j) => batchKeys[j].some((key) => serverKeys.has(key)))
    );
  }
  return { registrations: matches, allChecked };
};

// Identifies each key by its public parameters
const getKeys = async (id: number): Promise<string[]> => {
  const response = await getNamespacePubkey(id);
  const { keys }: { keys: Record<string, string | undefined>[] } =
    await response.json();
  return keys.map(({ kty, crv, x, y, n, e }) =>
    JSON.stringify([kty, crv, x, y, n, e])
  );
};
