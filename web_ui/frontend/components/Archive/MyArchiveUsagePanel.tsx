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

import { Box, LinearProgress, Paper, Stack, Typography } from '@mui/material';

import { ArchiveMyExportUsage, ArchiveMyUsage } from '@/helpers/api/Archive';
import { toBytesString } from '@/helpers/bytes';
import { ofLimit } from './format';

const bytes = (n: number) => toBytesString(n);

const ExportCard = ({ usage }: { usage: ArchiveMyExportUsage }) => {
  const { maxPinnedBytesPerUser, maxPinnedObjectsPerUser, maxPinnedBytes } =
    usage.limits;
  const percent = maxPinnedBytesPerUser
    ? Math.min(100, (usage.pinnedBytes / maxPinnedBytesPerUser) * 100)
    : 0;
  return (
    <Paper sx={{ p: 2 }} data-testid='archive-export'>
      <Typography variant='h6' fontFamily='monospace' gutterBottom>
        {usage.path}
      </Typography>
      <Typography variant='body2'>
        Pinned:{' '}
        {ofLimit(
          bytes(usage.pinnedBytes),
          maxPinnedBytesPerUser ? bytes(maxPinnedBytesPerUser) : undefined
        )}{' '}
        in{' '}
        {ofLimit(
          usage.pinnedObjects.toLocaleString(),
          maxPinnedObjectsPerUser?.toLocaleString()
        )}{' '}
        objects
      </Typography>
      {maxPinnedBytesPerUser ? (
        <LinearProgress
          variant='determinate'
          value={percent}
          color={percent >= 90 ? 'warning' : 'primary'}
          sx={{ my: 0.5, maxWidth: 400 }}
          aria-label={`${usage.path} pinned bytes against your quota`}
        />
      ) : null}
      <Typography variant='body2'>
        Waiting for room: {bytes(usage.heldBytes)} in{' '}
        {usage.heldObjects.toLocaleString()} objects
      </Typography>
      {maxPinnedBytes ? (
        <Typography variant='body2' color='text.secondary'>
          Pinned by everyone:{' '}
          {ofLimit(bytes(usage.exportPinnedBytes), bytes(maxPinnedBytes))}
        </Typography>
      ) : null}
    </Paper>
  );
};

/**
 * What the signed-in user's pins cost on each export with archival storage,
 * against their quotas there, and how many of their files are waiting to come
 * online.
 */
const MyArchiveUsagePanel = ({ usage }: { usage: ArchiveMyUsage }) => (
  <Box>
    <Typography variant='body2' mb={2} data-testid='archive-files-waiting'>
      Files waiting to come online:{' '}
      {ofLimit(
        usage.filesWaiting.toLocaleString(),
        usage.maxFilesWaiting
          ? usage.maxFilesWaiting.toLocaleString()
          : undefined
      )}
    </Typography>
    <Stack spacing={2}>
      {usage.exports.map((u) => (
        <ExportCard key={u.path} usage={u} />
      ))}
    </Stack>
  </Box>
);

export default MyArchiveUsagePanel;
