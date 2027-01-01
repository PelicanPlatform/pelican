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
  Box,
  Button,
  LinearProgress,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';

import {
  ArchiveExportUsage,
  ArchiveUser,
  ArchiveUserUsage,
} from '@/helpers/api/Archive';
import { toBytesString } from '@/helpers/bytes';
import { userLabel } from './format';

/** An amount against an optional limit: "3 GB of 10 GB", or just "3 GB". */
const ofLimit = (value: string, limit?: string): string =>
  limit ? `${value} of ${limit}` : value;

const bytes = (n: number) => toBytesString(n);

const ExportQuota = ({ usage }: { usage: ArchiveExportUsage }) => {
  const max = usage.limits.maxPinnedBytes;
  const percent = max ? Math.min(100, (usage.pinnedBytes / max) * 100) : 0;
  return (
    <Box mb={2}>
      <Typography variant='body2'>
        Pinned:{' '}
        {ofLimit(bytes(usage.pinnedBytes), max ? bytes(max) : undefined)} in{' '}
        {usage.pinnedObjects.toLocaleString()} objects
      </Typography>
      {max ? (
        <LinearProgress
          variant='determinate'
          value={percent}
          color={percent >= 90 ? 'warning' : 'primary'}
          sx={{ my: 0.5, maxWidth: 400 }}
          aria-label={`${usage.path} pinned bytes against the export's quota`}
        />
      ) : null}
      <Typography variant='body2'>
        Waiting for room: {bytes(usage.heldBytes)} in{' '}
        {usage.heldObjects.toLocaleString()} objects
      </Typography>
      <Typography variant='body2' color='text.secondary'>
        Per-user quota:{' '}
        {[
          usage.limits.maxPinnedBytesPerUser
            ? bytes(usage.limits.maxPinnedBytesPerUser)
            : null,
          usage.limits.maxPinnedObjectsPerUser
            ? `${usage.limits.maxPinnedObjectsPerUser.toLocaleString()} objects`
            : null,
        ]
          .filter(Boolean)
          .join(', ') || 'none'}
      </Typography>
    </Box>
  );
};

const UserRow = ({
  user,
  usage,
  onSelectUser,
}: {
  user: ArchiveUserUsage;
  usage: ArchiveExportUsage;
  onSelectUser: (user: ArchiveUser) => void;
}) => {
  const { maxPinnedBytesPerUser, maxPinnedObjectsPerUser } = usage.limits;
  return (
    <TableRow>
      <TableCell>{userLabel(user)}</TableCell>
      <TableCell align='right'>
        {ofLimit(
          bytes(user.pinnedBytes),
          maxPinnedBytesPerUser ? bytes(maxPinnedBytesPerUser) : undefined
        )}
      </TableCell>
      <TableCell align='right'>
        {ofLimit(
          user.pinnedObjects.toLocaleString(),
          maxPinnedObjectsPerUser?.toLocaleString()
        )}
      </TableCell>
      <TableCell align='right'>{bytes(user.heldBytes)}</TableCell>
      <TableCell align='right'>{user.heldObjects.toLocaleString()}</TableCell>
      <TableCell align='right'>
        <Button
          size='small'
          onClick={() =>
            onSelectUser({
              id: user.id,
              username: user.username,
              displayName: user.displayName,
            })
          }
        >
          Requests
        </Button>
      </TableCell>
    </TableRow>
  );
};

/**
 * Each export with archival storage: what its pins cost against its quotas,
 * and the same for each user with pins or waiting files there.
 */
const ArchiveUsagePanel = ({
  exports,
  onSelectUser,
}: {
  exports: ArchiveExportUsage[];
  onSelectUser: (user: ArchiveUser) => void;
}) => (
  <Stack spacing={2}>
    {exports.map((usage) => (
      <Paper key={usage.path} sx={{ p: 2 }} data-testid='archive-export'>
        <Typography variant='h6' fontFamily='monospace' gutterBottom>
          {usage.path}
        </Typography>
        <ExportQuota usage={usage} />
        {usage.users.length === 0 ? (
          <Typography variant='body2' color='text.secondary'>
            No one has files pinned or waiting here.
          </Typography>
        ) : (
          <TableContainer>
            <Table size='small' aria-label={`Usage of ${usage.path} by user`}>
              <TableHead>
                <TableRow>
                  <TableCell>User</TableCell>
                  <TableCell align='right'>Pinned</TableCell>
                  <TableCell align='right'>Pinned objects</TableCell>
                  <TableCell align='right'>Waiting</TableCell>
                  <TableCell align='right'>Waiting objects</TableCell>
                  <TableCell />
                </TableRow>
              </TableHead>
              <TableBody>
                {usage.users.map((user) => (
                  <UserRow
                    key={user.id}
                    user={user}
                    usage={usage}
                    onSelectUser={onSelectUser}
                  />
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        )}
      </Paper>
    ))}
  </Stack>
);

export default ArchiveUsagePanel;
