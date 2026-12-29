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

'use client';

import { useState } from 'react';
import {
  Alert,
  Box,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
} from '@mui/material';
import {
  OriginClientBody,
  OriginClientProvider,
} from '@pelicanplatform/components';
import type { OriginNamespaceConfig } from '@pelicanplatform/hooks';

import PelicanClientRegistrar from '@/components/PelicanClientRegistrar';

interface PublicObjectBrowserProps {
  originBaseUrl: string;
  /** The host of the browser's pelican:// URLs. */
  originHost: string;
  /** The namespaces on offer; at least one. */
  namespaces: OriginNamespaceConfig[];
}

/**
 * The prefix to open on: that of the namespace the page's ?url= points into, or
 * '' if it is none of these. Without a ?url=, a public namespace if there is
 * one.
 */
const startingPrefix = (namespaces: OriginNamespaceConfig[]) => {
  const url = new URLSearchParams(window.location.search).get('url');
  if (!url) {
    return (namespaces.find((ns) => !ns.requireToken) ?? namespaces[0]).prefix;
  }
  const path = url.replace(/^pelican:\/\/[^/]*/, '');
  const linked = namespaces
    .filter(
      ({ prefix }) =>
        path === prefix || path.startsWith(`${prefix.replace(/\/$/, '')}/`)
    )
    .sort((a, b) => b.prefix.length - a.prefix.length)[0];
  return linked?.prefix ?? '';
};

/**
 * The object browser of an origin without the built-in token issuer, where the
 * page has no way to get a token. Namespaces that allow public reads are
 * browsed as usual; for one that needs a token it says the namespace is
 * private. A link that leads into none of the namespaces leaves the selector
 * blank, to pick one from.
 */
const PublicObjectBrowser = ({
  originBaseUrl,
  originHost,
  namespaces,
}: PublicObjectBrowserProps) => {
  const [prefix, setPrefix] = useState(() => startingPrefix(namespaces));
  const selected = namespaces.find((ns) => ns.prefix === prefix);

  const select = (next: string) => {
    // The client opens at the address's ?url=, so it has to name the new
    // namespace before the client for it mounts.
    const params = new URLSearchParams({
      url: `pelican://${originHost}${next}`,
    });
    window.history.replaceState(window.history.state, '', `?${params}`);
    setPrefix(next);
  };

  return (
    <Box maxWidth={800}>
      {(namespaces.length > 1 || !selected) && (
        <FormControl fullWidth sx={{ mb: 2 }}>
          <InputLabel id={'namespace-label'}>Select Namespace</InputLabel>
          <Select
            labelId={'namespace-label'}
            label={'Select Namespace'}
            value={selected?.prefix ?? ''}
            onChange={(e) => select(e.target.value)}
          >
            {namespaces.map((ns) => (
              <MenuItem key={ns.prefix} value={ns.prefix}>
                {ns.prefix}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
      )}
      {!selected ? (
        <Alert severity={'info'}>
          This location isn&apos;t available. It may not exist, or you may need
          to sign in to view it.
        </Alert>
      ) : selected.requireToken ? (
        <Alert severity={'info'}>This namespace is private.</Alert>
      ) : (
        <>
          <PelicanClientRegistrar />
          {/* Given only the selected namespace, the client shows no selector
              of its own. */}
          <OriginClientProvider
            key={selected.prefix}
            originBaseUrl={originBaseUrl}
            originHost={originHost}
            namespaces={[selected]}
          >
            <OriginClientBody autoLogin={false} />
          </OriginClientProvider>
        </>
      )}
    </Box>
  );
};

export default PublicObjectBrowser;
