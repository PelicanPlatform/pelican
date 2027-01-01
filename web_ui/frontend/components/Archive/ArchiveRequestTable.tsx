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

import {
  Alert,
  Box,
  Button,
  Chip,
  Link as MuiLink,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from '@mui/material';
import Link from 'next/link';
import useSWRInfinite from 'swr/infinite';

import {
  ArchiveRequestList,
  ArchiveRequestsApi,
  ArchiveUser,
} from '@/helpers/api/Archive';
import { FileStateChips } from './FileStateChips';
import { formatEpoch, userLabel } from './format';

/** Which requests the table lists. */
export type ArchiveRequestFilter = 'active' | 'finished' | 'all';

const activeParam = (filter: ArchiveRequestFilter): boolean | undefined =>
  filter === 'all' ? undefined : filter === 'active';

/** How often the table refreshes while the tab is visible. */
const POLL_INTERVAL_MS = 10_000;
const PAGE_SIZE = 50;

/**
 * The stage requests that api reaches, newest first, a page at a time:
 * unfinished ones by default. Each row opens the request's page.
 *
 * For administrators, api reaches everyone's requests: each row names its
 * owner (showOwner), and user, when given, narrows the list to one account's,
 * shown as a chip that onClearUser removes. A user's own list needs neither.
 */
const ArchiveRequestTable = ({
  api,
  requestPage,
  filter,
  onFilterChange,
  showOwner = false,
  user,
  onClearUser,
}: {
  api: ArchiveRequestsApi;
  requestPage: (id: string) => string;
  filter: ArchiveRequestFilter;
  onFilterChange: (filter: ArchiveRequestFilter) => void;
  showOwner?: boolean;
  user?: ArchiveUser;
  onClearUser?: () => void;
}) => {
  const columns = showOwner ? 6 : 5;
  const { data, error, isLoading, isValidating, size, setSize } =
    useSWRInfinite<ArchiveRequestList>(
      (index, previous: ArchiveRequestList | null) => {
        if (previous && !previous.next) return null;
        return [
          `${api.id}.listRequests`,
          filter,
          user?.id ?? '',
          index === 0 ? '' : previous?.next ?? '',
        ];
      },
      ([, which, userId, before]: [
        string,
        ArchiveRequestFilter,
        string,
        string,
      ]) =>
        api.listRequests({
          active: activeParam(which),
          user: userId || undefined,
          before: before || undefined,
          limit: PAGE_SIZE,
        }),
      { refreshInterval: POLL_INTERVAL_MS }
    );

  const requests = data?.flatMap((page) => page.requests) ?? [];
  const more = !!data?.[data.length - 1]?.next;

  return (
    <Box>
      <Stack
        direction='row'
        spacing={2}
        alignItems='center'
        mb={2}
        flexWrap='wrap'
        useFlexGap
      >
        <ToggleButtonGroup
          size='small'
          exclusive
          value={filter}
          onChange={(_, value: ArchiveRequestFilter | null) =>
            value && onFilterChange(value)
          }
          aria-label='Which requests to list'
        >
          <ToggleButton value='active'>Unfinished</ToggleButton>
          <ToggleButton value='finished'>Finished</ToggleButton>
          <ToggleButton value='all'>All</ToggleButton>
        </ToggleButtonGroup>
        {user && (
          <Chip
            label={`User: ${userLabel(user)}`}
            onDelete={onClearUser}
            data-testid='archive-user-filter'
          />
        )}
      </Stack>

      {error && (
        <Alert severity='error' sx={{ mb: 2 }}>
          {error instanceof Error ? error.message : String(error)}
        </Alert>
      )}

      <TableContainer component={Paper}>
        <Table size='small' aria-label='Stage requests'>
          <TableHead>
            <TableRow>
              <TableCell>Request</TableCell>
              {showOwner && <TableCell>Owner</TableCell>}
              <TableCell>Made</TableCell>
              <TableCell>Started</TableCell>
              <TableCell>Finished</TableCell>
              <TableCell>Files</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {isLoading ? (
              <TableRow>
                <TableCell colSpan={columns} align='center'>
                  Loading...
                </TableCell>
              </TableRow>
            ) : requests.length === 0 ? (
              <TableRow>
                <TableCell colSpan={columns} align='center'>
                  No stage requests.
                </TableCell>
              </TableRow>
            ) : (
              requests.map((r) => (
                <TableRow key={r.id} hover>
                  <TableCell>
                    <MuiLink
                      component={Link}
                      href={requestPage(r.id)}
                      fontFamily='monospace'
                      variant='body2'
                    >
                      {r.id.substring(0, 8)}
                    </MuiLink>
                  </TableCell>
                  {showOwner && <TableCell>{userLabel(r.owner)}</TableCell>}
                  <TableCell>
                    <Stack direction='row' spacing={1} alignItems='center'>
                      <Typography variant='body2'>
                        {formatEpoch(r.createdAt)}
                      </Typography>
                      {r.onRead && (
                        <Chip size='small' variant='outlined' label='On read' />
                      )}
                    </Stack>
                  </TableCell>
                  <TableCell>{formatEpoch(r.startedAt)}</TableCell>
                  <TableCell>{formatEpoch(r.completedAt)}</TableCell>
                  <TableCell>
                    <FileStateChips files={r.files} />
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </TableContainer>

      {more && (
        <Box mt={2} display='flex' justifyContent='center'>
          <Button
            variant='outlined'
            disabled={isValidating}
            onClick={() => setSize(size + 1)}
          >
            Load more
          </Button>
        </Box>
      )}
    </Box>
  );
};

export default ArchiveRequestTable;
