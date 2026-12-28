/***************************************************************
 *
 * Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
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

import { Box, Container } from '@mui/material';

import { Header } from '@/components/layout/Header';

/**
 * Shell for the registration flows. They live outside app/registry so that they
 * do not inherit the Registry navigation; the steps are the only way
 * through the page.
 */
export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <Box
      sx={{
        minHeight: '100vh',
        display: 'flex',
        flexDirection: 'column',
        bgcolor: 'grey.50',
      }}
    >
      <Header text={'Pelican Platform'} />
      <Container
        component={'main'}
        maxWidth={'md'}
        sx={{ py: { xs: 3, sm: 6 } }}
      >
        {children}
      </Container>
    </Box>
  );
}
