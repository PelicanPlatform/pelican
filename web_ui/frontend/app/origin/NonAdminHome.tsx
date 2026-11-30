'use client';

import { Box } from '@mui/material';

import OriginBrowserWithCollections from '@/components/OriginBrowserWithCollections';
import ServerName from '@/components/ServerName';

/**
 * The Origin home for a signed-in caller who is not an admin: the object
 * browser beside the collections they can see. The admin dashboard's status,
 * exports and registration panels are about running the origin; what a user
 * comes here for is the data, so the data is the page.
 */
const NonAdminHome = () => (
  <Box width={'100%'}>
    <Box mb={3}>
      <ServerName defaultName={'Origin'} />
    </Box>
    <OriginBrowserWithCollections />
  </Box>
);

export default NonAdminHome;
