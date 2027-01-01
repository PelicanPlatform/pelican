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

// The origin's archival storage, for its administrators: what pins cost on
// each export with archival storage, by user, and everyone's stage requests.
// Each request opens a page of its own (./request/) to cancel, release or
// delete it.

import { useState } from 'react';
import { Alert, Box, Skeleton, Typography } from '@mui/material';
import useSWR from 'swr';

import AuthenticatedContent from '@/components/layout/AuthenticatedContent';
import ArchiveUsagePanel from '@/components/Archive/ArchiveUsagePanel';
import ArchiveRequestTable, {
  ArchiveRequestFilter,
} from '@/components/Archive/ArchiveRequestTable';
import { archiveRequestPage } from '@/components/Archive/format';
import {
  ArchiveService,
  ArchiveUser,
  isNoArchiveError,
} from '@/helpers/api/Archive';

/** How often usage refreshes while the tab is visible. */
const USAGE_POLL_INTERVAL_MS = 30_000;

export default function ArchivePage() {
  const [filter, setFilter] = useState<ArchiveRequestFilter>('active');
  const [user, setUser] = useState<ArchiveUser | undefined>();

  const { data: usage, error } = useSWR(
    'Archive.getUsage',
    ArchiveService.getUsage,
    {
      refreshInterval: USAGE_POLL_INTERVAL_MS,
      // A 404 means this origin has no archival storage, which a retry
      // will not change.
      shouldRetryOnError: (e: unknown) => !isNoArchiveError(e),
    }
  );

  const noArchive = isNoArchiveError(error);

  return (
    <AuthenticatedContent redirect={true} allowedRoles={['admin']}>
      <Box width='100%'>
        <Typography variant='h4' mb={2}>
          Archival Storage
        </Typography>

        {noArchive ? (
          <Alert severity='info'>
            This origin has no exports with archival storage.
          </Alert>
        ) : (
          <>
            <Typography variant='h5' mb={1}>
              Usage
            </Typography>
            {error ? (
              <Alert severity='error' sx={{ mb: 2 }}>
                {error instanceof Error ? error.message : String(error)}
              </Alert>
            ) : usage ? (
              <ArchiveUsagePanel
                exports={usage.exports}
                onSelectUser={(u) => {
                  setUser(u);
                  setFilter('all');
                }}
              />
            ) : (
              <Skeleton variant='rectangular' height={160} />
            )}

            <Typography variant='h5' mt={4} mb={1}>
              Stage requests
            </Typography>
            <ArchiveRequestTable
              api={ArchiveService}
              requestPage={archiveRequestPage}
              showOwner
              filter={filter}
              onFilterChange={setFilter}
              user={user}
              onClearUser={() => setUser(undefined)}
            />
          </>
        )}
      </Box>
    </AuthenticatedContent>
  );
}
