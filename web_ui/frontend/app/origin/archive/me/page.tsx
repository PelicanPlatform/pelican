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

'use client';

// The signed-in user's own archival storage: what their pins cost on each
// export with archival storage, and their stage requests. Each request opens a
// page of its own (./request/) to cancel, release or delete it.

import { useState } from 'react';
import { Alert, Box, Skeleton, Typography } from '@mui/material';
import useSWR from 'swr';

import AuthenticatedContent from '@/components/layout/AuthenticatedContent';
import MyArchiveUsagePanel from '@/components/Archive/MyArchiveUsagePanel';
import ArchiveRequestTable, {
  ArchiveRequestFilter,
} from '@/components/Archive/ArchiveRequestTable';
import { myArchiveRequestPage } from '@/components/Archive/format';
import {
  isNoArchiveError,
  isNoStagingError,
  MyArchiveService,
} from '@/helpers/api/Archive';

/** How often usage refreshes while the tab is visible. */
const USAGE_POLL_INTERVAL_MS = 30_000;

export default function MyArchivePage() {
  const [filter, setFilter] = useState<ArchiveRequestFilter>('active');

  const { data: usage, error } = useSWR(
    'MyArchive.getUsage',
    MyArchiveService.getUsage,
    {
      refreshInterval: USAGE_POLL_INTERVAL_MS,
      // Neither having no archival storage nor being refused it changes on
      // a retry.
      shouldRetryOnError: (e: unknown) =>
        !isNoArchiveError(e) && !isNoStagingError(e),
    }
  );

  return (
    <AuthenticatedContent redirect={true}>
      <Box width='100%'>
        <Typography variant='h4' mb={2}>
          Archival Storage
        </Typography>

        {isNoArchiveError(error) ? (
          <Alert severity='info'>
            This origin has no exports with archival storage.
          </Alert>
        ) : isNoStagingError(error) ? (
          <Alert severity='info'>
            Your account may not stage objects from archival storage on this
            origin.
          </Alert>
        ) : (
          <>
            <Typography variant='body2' color='text.secondary' mb={2}>
              Objects in archival storage must be staged before they can be
              read. Stage them with <code>pelican archive stage</code>, or with{' '}
              <code>pelican object get --stage</code>; your requests appear
              below.
            </Typography>
            <Typography variant='h5' mb={1}>
              Your usage
            </Typography>
            {error ? (
              <Alert severity='error' sx={{ mb: 2 }}>
                {error instanceof Error ? error.message : String(error)}
              </Alert>
            ) : usage ? (
              <MyArchiveUsagePanel usage={usage} />
            ) : (
              <Skeleton variant='rectangular' height={160} />
            )}

            <Typography variant='h5' mt={4} mb={1}>
              Your stage requests
            </Typography>
            <ArchiveRequestTable
              api={MyArchiveService}
              requestPage={myArchiveRequestPage}
              filter={filter}
              onFilterChange={setFilter}
            />
          </>
        )}
      </Box>
    </AuthenticatedContent>
  );
}
