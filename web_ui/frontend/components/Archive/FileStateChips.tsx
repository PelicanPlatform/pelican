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

import { Chip, ChipProps, Stack } from '@mui/material';

import { ARCHIVE_FILE_STATES, ArchiveFileState } from '@/helpers/api/Archive';

/** How each file state reads to an administrator. */
export const FILE_STATE_LABEL: Record<ArchiveFileState, string> = {
  SUBMITTED: 'Waiting',
  STARTED: 'Recalling',
  COMPLETED: 'Online',
  FAILED: 'Failed',
  CANCELLED: 'Cancelled',
};

const FILE_STATE_COLOR: Record<ArchiveFileState, ChipProps['color']> = {
  SUBMITTED: 'default',
  STARTED: 'primary',
  COMPLETED: 'success',
  FAILED: 'error',
  CANCELLED: 'warning',
};

export const FileStateChip = ({ state }: { state: ArchiveFileState }) => (
  <Chip
    size='small'
    label={FILE_STATE_LABEL[state]}
    color={FILE_STATE_COLOR[state]}
  />
);

/** One chip per state a request has files in, with the count. */
export const FileStateChips = ({
  files,
}: {
  files: Partial<Record<ArchiveFileState, number>>;
}) => (
  <Stack direction='row' spacing={0.5} flexWrap='wrap' useFlexGap>
    {ARCHIVE_FILE_STATES.filter((s) => (files[s] ?? 0) > 0).map((s) => (
      <Chip
        key={s}
        size='small'
        label={`${FILE_STATE_LABEL[s]} ${files[s]}`}
        color={FILE_STATE_COLOR[s]}
      />
    ))}
  </Stack>
);
