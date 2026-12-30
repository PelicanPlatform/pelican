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
import PublicObjectBrowser from '@/components/PublicObjectBrowser';
import { errorToString } from '@/helpers/util';
import useOriginExports from '@/hooks/useOriginExports';

interface OriginObjectBrowserProps {
  /**
   * Whether the client sends the caller to the issuer to sign in as soon as
   * a namespace needs it. Off for anonymous visitors to an origin with public
   * reads, who came to browse and should not be bounced to a login.
   */
  autoLogin?: boolean;
  /**
   * A panel shown beside the browser, given the origin's host for building
   * pelican:// URLs. It renders inside the client's context, so it can follow
   * and move the browser with usePelicanClient.
   */
  aside?: (originHost: string) => ReactNode;
}

/**
 * Loads the Origin's exports and data endpoint (from
 * /origin_ui/exports/prefixes, which needs no admin role and, for public-read
 * exports, no login), then mounts the Origin-local client from
 * @pelicanplatform/components. The client brings its own namespace selector
 * and file browser, and keeps every request local to this Origin (no
 * director). The browser takes the room it has up to 800px, with the aside
 * right next to it; the two stack on narrow screens.
 *
 * An origin without the built-in token issuer gets PublicObjectBrowser instead,
 * and no aside, since the aside's collections need a token.
 *
 * Namespace mapping (per the OriginClient guidance):
 *   prefix       <- export.federationPrefix
 *   issuer       <- this Origin's embedded per-namespace issuer, so silent
 *                   login stays same-origin with the UI
 *   requireToken <- !export.publicRead
 *
 * Both the exports and the client's tokens belong to whoever is signed in: the
 * endpoint hands a caller who has not signed in only the public exports, and
 * a token is only good for the session it came from. So the exports are
 * cached per caller, and the client is remounted when the caller changes,
 * signing in or out without a page load. On mount it renews any token it
 * still holds (refreshOnMount), dropping one whose session has ended.
 *
 * The client's login uses the page it is on as its OIDC redirect URI, so any
 * page that renders this component must also be listed in
 * webUIObjectBrowserPages (launchers/origin_serve.go), which registers those
 * pages with the embedded issuer. An unlisted page fails to sign in with a
 * redirect_uri mismatch.
 */
const OriginObjectBrowser = ({
  autoLogin = true,
  aside,
}: OriginObjectBrowserProps) => {
  // Who the exports and tokens belong to; undefined until /whoami answers.
  const { caller, data, error } = useOriginExports();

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

  // The client signs in through the origin's built-in issuer, so without one
  // only the namespaces that need no token can be browsed here.
  if (!data?.embeddedIssuer) {
    return (
      <PublicObjectBrowser
        key={caller}
        originBaseUrl={originBaseUrl}
        originHost={originHost}
        namespaces={namespaces}
      />
    );
  }

  return (
    <>
      <PelicanClientRegistrar />
      <OriginClientProvider
        key={caller}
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
            <OriginClientBody autoLogin={autoLogin} />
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
