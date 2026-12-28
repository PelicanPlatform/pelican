/***************************************************************
 *
 * Copyright (C) 2024, Pelican Project, Morgridge Institute for Research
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

import { getErrorMessage } from '@/helpers/util';
import {
  Box,
  Button,
  Paper,
  Skeleton,
  Tooltip,
  Typography,
} from '@mui/material';
import { CheckCircle, Warning } from '@mui/icons-material';

import { ReactElement } from 'react';
import useSWR from 'swr';
import { ValueLabel } from './DataExportTable';

interface GlobusExport {
  uuid: string;
  displayName: string;
  federationPrefix: string;
  storagePrefix: string;
  status: 'Activated' | 'Inactive';
  description: undefined | string;
  httpsServer: string;
}

const getGlobusExports = async (): Promise<GlobusExport[]> => {
  let response = await fetch('/api/v1.0/origin_ui/globus/exports');
  if (response.ok) {
    const responseData = await response.json();
    return responseData;
  } else {
    throw new Error(await getErrorMessage(response));
  }
};

// Activation applies to a whole collection, so show the exports of a collection together
const groupByCollection = (exports: GlobusExport[]): GlobusExport[][] => {
  const collections = new Map<string, GlobusExport[]>();
  exports.forEach((e) => {
    collections.set(e.uuid, [...(collections.get(e.uuid) ?? []), e]);
  });
  return Array.from(collections.values());
};

const activateBaseUrl = '/api/v1.0/origin_ui/globus/auth/login';

const GlobusRecord = ({
  exports,
}: {
  exports: GlobusExport[];
}): ReactElement => {
  // The exports share everything about the collection except, possibly, its name
  const collection = exports[0];
  const names = Array.from(new Set(exports.map((e) => e.displayName)));

  return (
    <Paper elevation={3} sx={{ mb: 2, pr: '1em', minWidth: 600 }}>
      <Box display={'flex'} alignItems={'center'}>
        <Box flexGrow={1}>
          <ValueLabel
            label='Globus Collection Name'
            value={names.filter(Boolean).join(', ')}
          />
        </Box>
        <Box ml={4}>
          {collection.status === 'Activated' ? (
            <Tooltip title="The collection is activated and it's ready to serve files">
              <Button color='success' startIcon={<CheckCircle />}>
                Activated
              </Button>
            </Tooltip>
          ) : (
            <Tooltip title='You need to activate the collection before Pelican can serve files from this collection'>
              <Button
                color={'warning'}
                variant='contained'
                startIcon={<Warning />}
                onClick={() => {
                  const redirectURL = activateBaseUrl + '/' + collection.uuid;
                  window.location.href = redirectURL;
                }}
              >
                Activate
              </Button>
            </Tooltip>
          )}
        </Box>
      </Box>

      <Box mt={2}>
        <ValueLabel label='Globus Collection UUID' value={collection.uuid} />
        <ValueLabel label='Https Server' value={collection.httpsServer} />
      </Box>

      {exports.map((e) => (
        <Box key={e.federationPrefix} mt={2} display={'flex'} gap={4}>
          <ValueLabel label='Federation Prefix' value={e.federationPrefix} />
          <ValueLabel label='Storage Prefix' value={e.storagePrefix} />
        </Box>
      ))}
    </Paper>
  );
};

export const GlobusExportTable = () => {
  const { data, error } = useSWR('getGlobusExport', getGlobusExports);

  if (error) {
    return (
      <Box p={1}>
        <Typography sx={{ color: 'red' }} variant={'subtitle2'}>
          {error.toString()}
        </Typography>
      </Box>
    );
  }

  return (
    <Box>
      {data ? (
        groupByCollection(data).map((exports) => (
          <GlobusRecord exports={exports} key={exports[0].uuid} />
        ))
      ) : (
        <Skeleton variant={'rectangular'} height={200} width={'100%'} />
      )}
    </Box>
  );
};
