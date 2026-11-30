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

import useSWR from 'swr';
import { Box, Skeleton, Typography } from '@mui/material';

import AuthenticatedContent from '@/components/layout/AuthenticatedContent';
import OriginBrowserWithCollections from '@/components/OriginBrowserWithCollections';
import { OriginExportService } from '@/helpers/api/OriginExport';
import { getUser } from '@/helpers/login';

export default function Page() {
  // On an origin with a public-read export the browser has something to show
  // a caller who has not signed in, so they are let in rather than sent to
  // the login page; the exports endpoint then hands them only the public
  // namespaces. Only a caller who has not signed in asks, and they wait for
  // the answer, so they are not redirected to log in while it is on its way.
  const { data: user, error: userError } = useSWR('getUser', getUser);
  const anonymous = user !== undefined && !user.authenticated;
  const { data: publicReads } = useSWR(
    anonymous ? 'OriginExport.hasPublicReads' : null,
    OriginExportService.hasPublicReads
  );

  if (
    (user === undefined && userError === undefined) ||
    (anonymous && publicReads === undefined)
  ) {
    return <Skeleton variant={'rounded'} height={'80vh'} width={'100%'} />;
  }

  return (
    <AuthenticatedContent redirect={true} allowAnonymous={!!publicReads}>
      <Box width={'100%'}>
        <Typography variant={'h4'} mb={2}>
          Object Browser
        </Typography>
        {/* A visitor who has not signed in has no collections to list. */}
        <OriginBrowserWithCollections
          showCollections={!!user?.authenticated}
          autoLogin={!!user?.authenticated}
        />
      </Box>
    </AuthenticatedContent>
  );
}
