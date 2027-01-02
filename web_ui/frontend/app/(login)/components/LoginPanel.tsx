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

'use client';

import {
  Button,
  Collapse,
  Divider,
  Skeleton,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import { ExpandLess, ExpandMore } from '@mui/icons-material';
import { ReactNode, useContext, useMemo, useState } from 'react';
import useSWR from 'swr';

import AuthPanel from './AuthPanel';
import LoadingButton from './LoadingButton';
import PasswordInput from './PasswordInput';
import { getUser } from '@/helpers/login';
import { ServerType } from '@/index';
import {
  alertOnError,
  getEnabledServers,
  getOauthEnabledServers,
} from '@/helpers/util';
import { login } from '@/helpers/api';
import { AlertDispatchContext } from '@/components/AlertProvider';

/**
 * Username + password sign-in.
 *
 * `collapsible` is true when OAuth is the primary route for this server, in
 * which case the form is folded behind a link so the page leads with the
 * button most callers want.
 */
const PasswordLogin = ({
  collapsible,
  onLogin,
}: {
  collapsible: boolean;
  onLogin?: () => void;
}) => {
  const dispatch = useContext(AlertDispatchContext);

  const { mutate } = useSWR('getUser', getUser);

  const [username, setUsername] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [toggled, setToggled] = useState(false);

  async function submit(username: string, password: string) {
    setLoading(true);

    const response = await alertOnError(
      async () => await login(password, username),
      'Could not login',
      dispatch
    );
    if (response) {
      await mutate(getUser);

      if (onLogin) {
        // Stay in the loading state while the caller navigates away.
        onLogin();
        return;
      }
    }
    setLoading(false);
  }

  function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    submit(username, password);
  }

  const form = (
    <form onSubmit={onSubmit} action='#'>
      <Stack spacing={2}>
        <TextField
          label='Username'
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete='username'
          fullWidth
        />
        <PasswordInput
          TextFieldProps={{
            label: 'Password',
            onChange: (e) => setPassword(e.target.value),
          }}
        />
        <LoadingButton
          variant='contained'
          size='large'
          fullWidth
          type={'submit'}
          loading={loading}
        >
          <span>Login</span>
        </LoadingButton>
      </Stack>
    </form>
  );

  if (!collapsible) {
    return form;
  }

  return (
    <Stack spacing={1.5}>
      <Divider>
        <Typography variant={'caption'} color={'text.secondary'}>
          or
        </Typography>
      </Divider>
      <Button
        size={'small'}
        variant={'text'}
        onClick={() => setToggled(!toggled)}
        aria-expanded={toggled}
        endIcon={
          toggled ? (
            <ExpandLess fontSize={'small'} />
          ) : (
            <ExpandMore fontSize={'small'} />
          )
        }
        sx={{ alignSelf: 'center' }}
      >
        Username + password login
      </Button>
      <Collapse in={toggled}>{form}</Collapse>
    </Stack>
  );
};

type LoginPanelProps = {
  title?: string;
  description?: ReactNode;
  /** Same-origin path, including "/view", that OAuth sends the caller to. */
  returnUrl?: string;
  /**
   * Called after a successful password login. The cached user is refreshed
   * first, so a panel shown in place of gated content can omit this.
   */
  onLogin?: () => void;
};

/**
 * The sign-in card: OAuth when an enabled server supports it, plus username
 * and password.
 */
const LoginPanel = ({
  title = 'Login',
  description,
  returnUrl = '/',
  onLogin,
}: LoginPanelProps) => {
  const dispatch = useContext(AlertDispatchContext);

  const { data: enabledServers } = useSWR<ServerType[] | undefined>(
    'getEnabledServers',
    async () =>
      await alertOnError(
        getEnabledServers,
        'Could not get enabled servers',
        dispatch
      )
  );
  const { data: oauthServers } = useSWR<ServerType[] | undefined>(
    'getOauthEnabledServers',
    async () =>
      await alertOnError(
        getOauthEnabledServers,
        'Could not determine if the active server had OAuth enabled',
        dispatch
      ),
    { fallbackData: [] }
  );

  const serverIntersect = useMemo(() => {
    if (enabledServers && oauthServers) {
      return enabledServers.filter((server) => oauthServers.includes(server));
    }
  }, [enabledServers, oauthServers]);

  // OAuth is offered whenever any enabled server has it configured. The
  // password form yields to it -- folding away behind a link -- only on the
  // servers whose accounts are ordinarily OAuth-backed; a director keeps the
  // form open because its local admin account is the usual way in.
  const oauthEnabled =
    !!serverIntersect &&
    (['registry', 'origin', 'cache', 'director'] as ServerType[]).some((s) =>
      serverIntersect.includes(s)
    );
  const passwordCollapsible =
    !!serverIntersect &&
    (['registry', 'origin', 'cache'] as ServerType[]).some((s) =>
      serverIntersect.includes(s)
    );

  return (
    <AuthPanel title={title} description={description}>
      {!serverIntersect && (
        <Stack spacing={2} aria-busy={true} aria-label={'Loading sign-in'}>
          <Skeleton variant={'rounded'} height={48} />
          <Skeleton variant={'rounded'} height={48} />
        </Stack>
      )}
      {serverIntersect && (
        <Stack spacing={2}>
          {oauthEnabled && (
            <Button
              size={'large'}
              fullWidth
              href={`/api/v1.0/auth/oauth/login?nextUrl=${encodeURIComponent(returnUrl)}`}
              variant={'contained'}
            >
              Login with OAuth
            </Button>
          )}
          <PasswordLogin collapsible={passwordCollapsible} onLogin={onLogin} />
        </Stack>
      )}
    </AuthPanel>
  );
};

export default LoginPanel;
