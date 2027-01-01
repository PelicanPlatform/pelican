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

// One stage request, for an administrator: its files and their progress,
// which refresh until every file has finished, and the actions an
// administrator may take on any request. The request's id is in the query
// string (?id=), since the web UI is exported statically and has no dynamic
// routes.

import { Suspense, useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Breadcrumbs,
  Link as MuiLink,
  Paper,
  Skeleton,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TablePagination,
  TableRow,
  Typography,
} from '@mui/material';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import useSWR from 'swr';

import AuthenticatedContent from '@/components/layout/AuthenticatedContent';
import InlineConfirmButton from '@/components/InlineConfirmButton';
import {
  FileStateChip,
  FileStateChips,
} from '@/components/Archive/FileStateChips';
import { ARCHIVE_PAGE, formatEpoch } from '@/components/Archive/format';
import {
  ArchiveApiError,
  ArchiveFileState,
  ArchiveService,
  isTerminalState,
} from '@/helpers/api/Archive';

/** How often an unfinished request refreshes while the tab is visible. */
const POLL_INTERVAL_MS = 5_000;
const ROWS_PER_PAGE = 100;

const RequestView = ({ id }: { id: string }) => {
  const router = useRouter();
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [page, setPage] = useState(0);

  const { data, error, mutate } = useSWR(
    ['Archive.getRequest', id],
    () => ArchiveService.getRequest(id),
    {
      // Poll only while something can still change.
      refreshInterval: (latest) =>
        latest && latest.files.every((f) => isTerminalState(f.state))
          ? 0
          : POLL_INTERVAL_MS,
      shouldRetryOnError: (e: unknown) =>
        !(e instanceof ArchiveApiError && e.status === 404),
    }
  );

  const counts = useMemo(() => {
    const c: Partial<Record<ArchiveFileState, number>> = {};
    data?.files.forEach((f) => (c[f.state] = (c[f.state] ?? 0) + 1));
    return c;
  }, [data]);

  const unfinished = useMemo(
    () =>
      data?.files.filter((f) => !isTerminalState(f.state)).map((f) => f.path) ??
      [],
    [data]
  );

  const run = async (action: () => Promise<void>, after?: () => void) => {
    setBusy(true);
    setActionError(null);
    try {
      await action();
      if (after) {
        after();
      } else {
        await mutate();
      }
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (error) {
    return (
      <Alert severity={error.status === 404 ? 'info' : 'error'}>
        {error.status === 404
          ? 'There is no such stage request. It may have been deleted.'
          : error.message}
      </Alert>
    );
  }
  if (!data) {
    return <Skeleton variant='rectangular' height={200} />;
  }

  const files = data.files.slice(
    page * ROWS_PER_PAGE,
    (page + 1) * ROWS_PER_PAGE
  );

  return (
    <Box>
      <Paper sx={{ p: 2, mb: 2 }}>
        <Typography variant='body2' fontFamily='monospace' gutterBottom>
          {data.id}
        </Typography>
        <Typography variant='body2'>
          Made {formatEpoch(data.createdAt)} · started{' '}
          {formatEpoch(data.startedAt)} · finished{' '}
          {formatEpoch(data.completedAt)}
        </Typography>
        <Box mt={1}>
          <FileStateChips files={counts} />
        </Box>
        <Stack direction='row' spacing={2} mt={2} flexWrap='wrap' useFlexGap>
          {unfinished.length > 0 && (
            <InlineConfirmButton
              variant='outlined'
              color='warning'
              disabled={busy}
              onConfirm={() =>
                run(() => ArchiveService.cancel(data.id, unfinished))
              }
            >
              Cancel unfinished files
            </InlineConfirmButton>
          )}
          <InlineConfirmButton
            variant='outlined'
            disabled={busy}
            onConfirm={() =>
              run(() =>
                ArchiveService.release(
                  data.id,
                  data.files.map((f) => f.path)
                )
              )
            }
          >
            Release all files
          </InlineConfirmButton>
          <InlineConfirmButton
            variant='outlined'
            color='error'
            disabled={busy}
            onConfirm={() =>
              run(
                () => ArchiveService.remove(data.id),
                () => router.push(ARCHIVE_PAGE)
              )
            }
          >
            Delete request
          </InlineConfirmButton>
        </Stack>
        {actionError && (
          <Alert severity='error' sx={{ mt: 2 }}>
            {actionError}
          </Alert>
        )}
      </Paper>

      <TableContainer component={Paper}>
        <Table size='small' aria-label='Files of the stage request'>
          <TableHead>
            <TableRow>
              <TableCell>Path</TableCell>
              <TableCell>State</TableCell>
              <TableCell>Started</TableCell>
              <TableCell>Finished</TableCell>
              <TableCell>Error</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {files.map((f) => (
              <TableRow key={f.path}>
                <TableCell
                  sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}
                >
                  {f.path}
                </TableCell>
                <TableCell>
                  <FileStateChip state={f.state} />
                </TableCell>
                <TableCell>{formatEpoch(f.startedAt)}</TableCell>
                <TableCell>{formatEpoch(f.finishedAt)}</TableCell>
                <TableCell>
                  {f.error ? (
                    <Typography variant='body2' color='error'>
                      {f.error}
                    </Typography>
                  ) : (
                    '—'
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {data.files.length > ROWS_PER_PAGE && (
          <TablePagination
            component='div'
            count={data.files.length}
            page={page}
            onPageChange={(_, p) => setPage(p)}
            rowsPerPage={ROWS_PER_PAGE}
            rowsPerPageOptions={[ROWS_PER_PAGE]}
          />
        )}
      </TableContainer>
    </Box>
  );
};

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
          <RequestView id={id} />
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
