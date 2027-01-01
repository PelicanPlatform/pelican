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

// One stage request, for an administrator, who may act on any request. The
// request's id is in the query string (?id=), since the web UI is exported
// statically and has no dynamic routes.

import { Suspense } from 'react';
import {
  Alert,
  Box,
  Breadcrumbs,
  Link as MuiLink,
  Typography,
} from '@mui/material';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';

import AuthenticatedContent from '@/components/layout/AuthenticatedContent';
import ArchiveRequestView from '@/components/Archive/ArchiveRequestView';
import { ARCHIVE_PAGE } from '@/components/Archive/format';
import { ArchiveService } from '@/helpers/api/Archive';

const RequestPage = () => {
  const id = useSearchParams().get('id');
  return (
    <AuthenticatedContent redirect={true} allowedRoles={['admin']}>
      <Box width='100%'>
        <Breadcrumbs sx={{ mb: 2 }}>
          <MuiLink component={Link} href={ARCHIVE_PAGE}>
            Archival Storage
          </MuiLink>
          <Typography color='text.primary'>Stage request</Typography>
        </Breadcrumbs>
        <Typography variant='h4' mb={2}>
          Stage request
        </Typography>
        {id ? (
          <ArchiveRequestView
            id={id}
            api={ArchiveService}
            listPage={ARCHIVE_PAGE}
          />
        ) : (
          <Alert severity='info'>No stage request was named.</Alert>
        )}
      </Box>
    </AuthenticatedContent>
  );
};

export default function Page() {
  return (
    <Suspense>
      <RequestPage />
    </Suspense>
  );
}
