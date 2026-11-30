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

import { ReactNode, useMemo } from 'react';
import { Alert, Box, Skeleton } from '@mui/material';
import {
  OriginClientBody,
  OriginClientProvider,
} from '@pelicanplatform/components';
import type { OriginNamespaceConfig } from '@pelicanplatform/hooks';

import PelicanClientRegistrar from '@/components/PelicanClientRegistrar';
import { OriginExportService } from '@/helpers/api/OriginExport';
import useServiceSWR from '@/hooks/useServiceSWR';
import { errorToString } from '@/helpers/util';

interface OriginObjectBrowserProps {
  /**
   * A panel shown beside the browser, given the origin's host for building
   * pelican:// URLs. It renders inside the client's context, so it can follow
   * and move the browser with usePelicanClient.
   */
  aside?: (originHost: string) => ReactNode;
}

/**
 * Loads the Origin's exports and data endpoint (from the non-admin
 * /origin_ui/exports/prefixes endpoint), then mounts the Origin-local client from
 * @pelicanplatform/components. The client brings its own namespace selector
 * and file browser, and keeps every request local to this Origin (no
 * director). The browser takes the room it has up to 800px, with the aside
 * right next to it; the two stack on narrow screens.
 *
 * Namespace mapping (per the OriginClient guidance):
 *   prefix       <- export.federationPrefix
 *   issuer       <- this Origin's embedded per-namespace issuer, so silent
 *                   login stays same-origin with the UI
 *   requireToken <- !export.publicRead
 *
 * The client's login uses the page it is on as its OIDC redirect URI, so any
 * page that renders this component must also be listed in
 * webUIObjectBrowserPages (launchers/origin_serve.go), which registers those
 * pages with the embedded issuer. An unlisted page fails to sign in with a
 * redirect_uri mismatch.
 */
const OriginObjectBrowser = ({ aside }: OriginObjectBrowserProps) => {
  const { data, error } = useServiceSWR(
    'Failed to load origin exports',
    OriginExportService,
    'getPrefixes',
    []
  );

  const namespaces: OriginNamespaceConfig[] | undefined = useMemo(() => {
    if (!data) {
      return undefined;
    }
    const seen = new Set<string>();
    const result: OriginNamespaceConfig[] = [];
    data.exports.forEach((e) => {
      if (!e.federationPrefix || seen.has(e.federationPrefix)) {
        return;
      }
      seen.add(e.federationPrefix);
      result.push({
        prefix: e.federationPrefix,
        issuer: `${window.location.origin}/api/v1.0/issuer/ns${e.federationPrefix}`,
        requireToken: !e.publicRead,
      });
    });
    return result.sort((a, b) => a.prefix.localeCompare(b.prefix));
  }, [data]);

  // Only computed once data has arrived, which is always in the browser: the
  // static export prerenders this component where there is no `window`.
  const originBaseUrl = data
    ? data.originUrl || window.location.origin
    : undefined;

  if (error) {
    return <Alert severity={'error'}>{errorToString(error)}</Alert>;
  }

  if (namespaces === undefined || originBaseUrl === undefined) {
    return (
      <Box maxWidth={800}>
        <Skeleton variant={'rectangular'} height={400} width={'100%'} />
      </Box>
    );
  }

  if (namespaces.length === 0) {
    return (
      <Alert severity={'info'}>This origin has no exports to browse.</Alert>
    );
  }

  const originHost = new URL(originBaseUrl).host;

  return (
    <>
      <PelicanClientRegistrar />
      <OriginClientProvider
        originBaseUrl={originBaseUrl}
        originHost={originHost}
        namespaces={namespaces}
      >
        <Box
          display={'flex'}
          flexDirection={{ xs: 'column', lg: 'row' }}
          alignItems={'flex-start'}
          gap={3}
        >
          <Box flex={'1 1 0'} minWidth={0} maxWidth={800} width={'100%'}>
            <OriginClientBody />
          </Box>
          {aside && (
            <Box flexShrink={0} width={{ xs: '100%', lg: 320 }}>
              {aside(originHost)}
            </Box>
          )}
        </Box>
      </OriginClientProvider>
    </>
  );
};

export default OriginObjectBrowser;
