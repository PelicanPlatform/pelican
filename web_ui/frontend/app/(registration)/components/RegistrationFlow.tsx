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
  Alert,
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  Paper,
  Skeleton,
  Stack,
  Step,
  StepLabel,
  Stepper,
  Typography,
} from '@mui/material';
import { ArrowBack, ArrowForward } from '@mui/icons-material';
import React, {
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import { useRouter } from 'next/navigation';
import useSWR from 'swr';

import AuthenticatedContent from '@/components/layout/AuthenticatedContent';
import { RegistryNamespace } from '@/index';
import { AlertDispatchContext } from '@/components/AlertProvider';
import { NamespaceIcon, userOwnsNamespace } from '@/components/Namespace';
import Form from '@/app/registry/components/Form';
import { RegistrationKind } from '@/app/registry/components';
import {
  completionUrl,
  namespaceToCache,
  namespaceToOrigin,
} from '@/app/registry/components/util';
import { alertOnError, errorToString, ErrorWithCause } from '@/helpers/util';
import {
  claimNamespace,
  getNamespace,
  putGeneralNamespace,
} from '@/helpers/api';
import { getUser } from '@/helpers/login';
import { findServerRegistrations } from './serverRegistrations';

const MISSING_TOKEN_MESSAGE =
  "This link is missing the 'access_token' parameter that proves you run the server. Copy the most recent registration link from your server's log.";

interface RegistrationFlowProps {
  /**
   * Include the step that makes the user the owner. For links to a
   * registration nobody owns yet.
   */
  confirmOwnership?: boolean;
}

/**
 * Walks an operator through their server's registrations one step at a time:
 *
 *  - Login, Confirm Ownership, Finalize Details with `confirmOwnership`
 *  - Login, Finalize Details without it
 *
 * A server makes one registration per prefix. The link names one of them, and
 * the flow covers the server's other unfinished registrations along with it.
 *
 * Which steps apply is fixed by the page rather than read from the
 * registration, because the API only returns that after login.
 *
 * The active step follows from who is logged in and who owns the
 * registration, so reloading the page or returning from an OAuth provider
 * resumes where the operator left off.
 */
const RegistrationFlow = ({
  confirmOwnership = false,
}: RegistrationFlowProps) => {
  const { data: user } = useSWR('getUser', getUser);
  // The registrations to finalize, known once ownership is settled
  const [queue, setQueue] = useState<RegistryNamespace[] | undefined>(
    undefined
  );

  const steps = confirmOwnership
    ? ['Login', 'Confirm Ownership', 'Finalize Details']
    : ['Login', 'Finalize Details'];

  const loggedIn = !!user?.authenticated && !user.requiresAup;

  let activeStep = steps.length - 1;
  if (!loggedIn) {
    activeStep = 0;
  } else if (confirmOwnership && queue === undefined) {
    activeStep = 1;
  }

  return (
    <Stack spacing={4}>
      <Typography variant={'h4'} component={'h1'} textAlign={'center'}>
        {confirmOwnership ? 'New Registration' : 'Complete Registration'}
      </Typography>
      {/*
        Drawn only once the user is known, so no step is wrongly marked active
        while loading. That also keeps the step icons out of the prerendered
        HTML, where the style tag Emotion puts inside their SVG breaks
        hydration.
      */}
      {user === undefined ? (
        <Skeleton variant={'rounded'} width={'100%'} height={60} />
      ) : (
        <Stepper activeStep={activeStep} alternativeLabel>
          {steps.map((label) => (
            <Step key={label}>
              <StepLabel>{label}</StepLabel>
            </Step>
          ))}
        </Stepper>
      )}
      <AuthenticatedContent promptLogin boxProps={{ width: '100%' }}>
        <RegistrationSteps
          confirmOwnership={confirmOwnership}
          queue={queue}
          setQueue={setQueue}
        />
      </AuthenticatedContent>
    </Stack>
  );
};

interface RegistrationStepsProps {
  confirmOwnership: boolean;
  queue?: RegistryNamespace[];
  setQueue: (queue: RegistryNamespace[]) => void;
}

// The steps that follow login. The registration is fetched on mount, which
// the API only allows for a logged-in user, so this must be rendered inside
// AuthenticatedContent.
const RegistrationSteps = ({
  confirmOwnership,
  queue,
  setQueue,
}: RegistrationStepsProps) => {
  const dispatch = useContext(AlertDispatchContext);
  const router = useRouter();
  const { data: user } = useSWR('getUser', getUser);
  const userId = user?.user_id;
  const isAdmin = user?.role === 'admin';

  // The registration the link names
  const [linked, setLinked] = useState<RegistryNamespace | undefined>(
    undefined
  );
  const [unowned, setUnowned] = useState<RegistryNamespace[] | undefined>(
    undefined
  );
  // The server's other unfinished registrations that the user owns, which are
  // finalized along with the ones claimed here
  const [alreadyOwned, setAlreadyOwned] = useState<RegistryNamespace[]>([]);
  const [searchFailed, setSearchFailed] = useState<boolean>(false);
  const [accessToken, setAccessToken] = useState<string | undefined>(undefined);

  const alertInvalidLink = useCallback(
    (message: string) =>
      dispatch({
        type: 'openAlert',
        payload: {
          title: 'Invalid registration link',
          message,
          onClose: () => dispatch({ type: 'closeAlert' }),
        },
      }),
    [dispatch]
  );

  const load = useCallback(
    async (id: number, accessToken?: string) => {
      let response: Response;
      try {
        response = await getNamespace(id, accessToken);
      } catch (e) {
        // Only an owner or administrator can read it without a token
        if (confirmOwnership && !accessToken) {
          alertInvalidLink(MISSING_TOKEN_MESSAGE);
          return;
        }
        throw e;
      }
      const registration: RegistryNamespace = await response.json();

      // A link can be reopened after the details were submitted. Changes from
      // then on are made on the regular edit page by those allowed to.
      const { user_id: owner, status } = registration.admin_metadata;
      const canEdit = !!owner && (owner === userId || isAdmin);
      if (canEdit && status !== 'Incomplete') {
        router.replace(
          `/registry/${registrationKind(registration.prefix)}/edit/${window.location.search}`
        );
        return;
      }

      const needsOwner = confirmOwnership && !owner;
      let unownedOthers: RegistryNamespace[] = [];
      let ownedOthers: RegistryNamespace[] = [];
      if (needsOwner || (owner && owner === userId)) {
        try {
          const { registrations: others, allChecked } =
            await findServerRegistrations(registration, userId);
          setSearchFailed(!allChecked);
          unownedOthers = others.filter(
            (other) => !other.admin_metadata.user_id
          );
          ownedOthers = await fetchRegistrations(
            others.filter((other) => other.admin_metadata.user_id)
          );
        } catch (e) {
          // The registration the link names can be finished without the others
          console.error(e);
          setSearchFailed(true);
        }
      }

      if (needsOwner) {
        setUnowned([registration, ...unownedOthers]);
        setAlreadyOwned(ownedOthers);
      } else {
        setQueue([registration, ...ownedOthers]);
      }
      setLinked(registration);
    },
    [alertInvalidLink, confirmOwnership, isAdmin, router, setQueue, userId]
  );

  useEffect(() => {
    const urlParams = new URLSearchParams(window.location.search);
    const id = parseInt(urlParams.get('id') ?? '');
    const accessTokenParam = urlParams.get('access_token') || undefined;

    if (isNaN(id)) {
      alertInvalidLink(
        "This link needs an 'id' parameter holding the number of the registration. Copy the most recent registration link from your server's log."
      );
      return;
    }

    setAccessToken(accessTokenParam);
    alertOnError(
      async () => await load(id, accessTokenParam),
      "Couldn't get namespace",
      dispatch
    );
  }, [alertInvalidLink, dispatch, load]);

  if (linked === undefined) {
    return <Skeleton variant={'rounded'} width={'100%'} height={300} />;
  }

  // An administrator may edit a registration on its owner's behalf.
  if (
    linked.admin_metadata.user_id &&
    !userOwnsNamespace(user, linked) &&
    !isAdmin
  ) {
    return (
      <Alert severity={'warning'}>
        {linked.prefix} already belongs to a different account. Log in with that
        account to continue, or ask its owner or a federation administrator to
        transfer it to you.
      </Alert>
    );
  }

  return (
    <>
      {searchFailed && (
        <Alert severity={'warning'} sx={{ mb: 2 }}>
          Couldn&apos;t check whether this server has other registrations to
          finish. You can continue without them.
        </Alert>
      )}
      {queue === undefined ? (
        <ConfirmOwnership
          registrations={unowned ?? []}
          siteName={linked.admin_metadata.site_name}
          accessToken={accessToken}
          onMissingToken={() => alertInvalidLink(MISSING_TOKEN_MESSAGE)}
          onConfirmed={(claimed) => {
            // An approved registration has no details left to finalize.
            const unfinished = [
              ...claimed.filter(
                ({ admin_metadata }) => admin_metadata.status !== 'Approved'
              ),
              ...alreadyOwned,
            ];
            if (unfinished.length === 0) {
              router.push('/registry/');
              return;
            }
            setQueue(unfinished);
          }}
        />
      ) : (
        <FinalizeDetails registrations={queue} />
      )}
    </>
  );
};

interface ConfirmOwnershipProps {
  registrations: RegistryNamespace[];
  siteName?: string;
  accessToken?: string;
  onMissingToken: () => void;
  /** Called with the full registrations once every selected one is claimed */
  onConfirmed: (claimed: RegistryNamespace[]) => void;
}

const ConfirmOwnership = ({
  registrations,
  siteName,
  accessToken,
  onMissingToken,
  onConfirmed,
}: ConfirmOwnershipProps) => {
  const dispatch = useContext(AlertDispatchContext);
  const [selected, setSelected] = useState<number[]>(
    registrations.map(({ id }) => id)
  );
  const [claimed, setClaimed] = useState<number[]>([]);
  const [errors, setErrors] = useState<Record<number, string>>({});
  const [claiming, setClaiming] = useState<boolean>(false);

  const multiple = registrations.length > 1;
  const failed = Object.keys(errors).length > 0;

  const toggle = (id: number) => {
    setSelected((prev) =>
      prev.includes(id) ? prev.filter((other) => other !== id) : [...prev, id]
    );
    setErrors(({ [id]: _, ...rest }) => rest);
  };

  const claimSelected = async () => {
    if (accessToken === undefined) {
      onMissingToken();
      return;
    }
    setClaiming(true);

    const nowClaimed = [...claimed];
    const newErrors: Record<number, string> = {};
    for (const id of selected) {
      if (nowClaimed.includes(id)) {
        continue;
      }
      try {
        await claimNamespace(id, accessToken);
        nowClaimed.push(id);
      } catch (e) {
        newErrors[id] = errorToString(e as ErrorWithCause);
      }
    }
    setClaimed(nowClaimed);
    setErrors(newErrors);

    if (Object.keys(newErrors).length === 0) {
      await alertOnError(
        async () =>
          onConfirmed(
            await fetchRegistrations(
              registrations.filter(({ id }) => nowClaimed.includes(id))
            )
          ),
        "Couldn't get the claimed registrations",
        dispatch
      );
    }
    setClaiming(false);
  };

  return (
    <Paper variant={'outlined'} sx={{ p: { xs: 2, sm: 4 }, borderRadius: 3 }}>
      <Typography variant={'h5'} component={'h2'} pb={1}>
        Confirm Ownership
      </Typography>
      <Typography variant={'body1'} pb={3}>
        {multiple
          ? `A Pelican server registered ${registrations.length} prefixes with this federation that need an owner. Confirming makes your account the owner of the ones you select so you can complete and manage them.`
          : 'A Pelican server registered itself with this federation and needs an owner. Confirming makes your account the owner of this registration so you can complete and manage it.'}
      </Typography>
      {!multiple && registrations[0]?.admin_metadata.status === 'Approved' && (
        <Alert severity={'info'} sx={{ mb: 3 }}>
          This registration is already approved, so there are no details left to
          finalize.
        </Alert>
      )}
      <Box pb={3}>
        <Typography variant={'subtitle2'}>Site Name</Typography>
        <Typography variant={'body1'} pb={1}>
          {siteName || '—'}
        </Typography>
        <Typography variant={'subtitle2'}>
          {multiple ? 'Prefixes' : 'Prefix'}
        </Typography>
        {registrations.map(({ id, prefix }) => (
          <Box key={id}>
            {multiple ? (
              <FormControlLabel
                control={
                  <Checkbox
                    size={'small'}
                    checked={selected.includes(id)}
                    disabled={claiming || claimed.includes(id)}
                    onChange={() => toggle(id)}
                  />
                }
                label={claimed.includes(id) ? `${prefix} (confirmed)` : prefix}
              />
            ) : (
              <Typography variant={'body1'}>{prefix}</Typography>
            )}
            {errors[id] && (
              <Alert severity={'error'} sx={{ whiteSpace: 'pre-line' }}>
                {errors[id]}
              </Alert>
            )}
          </Box>
        ))}
      </Box>
      {failed && (
        <Typography variant={'body2'} pb={2}>
          {multiple
            ? 'Some prefixes could not be confirmed. Try again, or uncheck them to continue without them.'
            : 'This prefix could not be confirmed.'}{' '}
          If the link has expired, copy the most recent one from your
          server&apos;s log.
        </Typography>
      )}
      <Button
        variant={'contained'}
        disabled={claiming || selected.length === 0}
        onClick={claimSelected}
      >
        {failed ? 'Try Again' : 'Confirm and Continue'}
      </Button>
    </Paper>
  );
};

const KIND_DETAILS: Record<
  RegistrationKind,
  { label: string; description: string }
> = {
  origin: {
    label: 'Origin',
    description: 'The server that makes your data available to the federation.',
  },
  cache: {
    label: 'Cache',
    description:
      'A server that keeps copies of data from the federation close to where it is used.',
  },
  namespace: {
    label: 'Namespace',
    description: 'The path that your data is found under in the federation.',
  },
};

// Shows the details form for each registration in turn. Each one has its own
// browser history entry, so the back and forward buttons move between them.
const FinalizeDetails = ({
  registrations,
}: {
  registrations: RegistryNamespace[];
}) => {
  const dispatch = useContext(AlertDispatchContext);
  const [index, setIndex] = useState<number>(0);
  // The registrations reached so far, as their forms started out
  const [opened, setOpened] = useState<RegistryNamespace[]>([registrations[0]]);
  const [submitted, setSubmitted] = useState<number[]>([]);
  const submitting = useRef<boolean>(false);
  const [saving, setSaving] = useState<boolean>(false);

  const total = registrations.length;

  useEffect(() => {
    window.history.replaceState(
      window.history.state,
      '',
      registrationUrl(registrations[0].id)
    );
  }, [registrations]);

  useEffect(() => {
    const showRegistrationInUrl = () => {
      const id = new URLSearchParams(window.location.search).get('id');
      const target = opened.findIndex((other) => String(other.id) === id);
      if (target !== -1) {
        setIndex(target);
      } else if (
        /\/registry\/(claim|complete)\//.test(window.location.pathname)
      ) {
        // Submitted before the page was last loaded
        window.location.reload();
      }
    };
    window.addEventListener('popstate', showRegistrationInUrl);
    return () => window.removeEventListener('popstate', showRegistrationInUrl);
  }, [opened]);

  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [index]);

  // Adds a history entry instead of going forward, because registering again
  // after going back discards the entries ahead.
  const showNext = () => {
    window.history.pushState(
      null,
      '',
      registrationUrl(registrations[index + 1].id)
    );
    setIndex(index + 1);
  };

  const submit = async (data: Partial<RegistryNamespace>) => {
    // A second click must not submit twice and skip the next registration
    if (submitting.current) {
      return;
    }
    submitting.current = true;
    setSaving(true);
    const { id, prefix } = registrations[index];
    const response = await alertOnError(
      async () =>
        await updateRegistration(
          registrationKind(prefix),
          data as RegistryNamespace
        ),
      'Failed to update namespace',
      dispatch
    );
    submitting.current = false;
    setSaving(false);
    if (!response) {
      return;
    }

    setSubmitted((prev) => [...prev.filter((other) => other !== id), id]);
    if (opened.length === index + 1 && index + 1 < total) {
      setOpened([...opened, withSharedDetails(registrations[index + 1], data)]);
    }
    // Stay put if the user went to another registration while this one saved
    if (window.location.href !== registrationUrl(id).toString()) {
      return;
    }
    if (index + 1 === total) {
      window.location.href = completionUrl(getFromUrl());
      return;
    }
    showNext();
  };

  return (
    <Paper variant={'outlined'} sx={{ p: { xs: 2, sm: 4 }, borderRadius: 3 }}>
      {total > 1 && (
        <Box
          display={'flex'}
          justifyContent={'space-between'}
          alignItems={'center'}
          minHeight={36}
          pb={2}
        >
          <Box flex={1}>
            {index > 0 && (
              <Button
                size={'small'}
                startIcon={<ArrowBack />}
                onClick={() => window.history.back()}
              >
                Back
              </Button>
            )}
          </Box>
          <Typography variant={'body2'} color={'text.secondary'}>
            {index + 1} of {total}
          </Typography>
          <Box flex={1} textAlign={'right'}>
            {index + 1 < opened.length && (
              <Button
                size={'small'}
                endIcon={<ArrowForward />}
                onClick={() => showNext()}
              >
                Next
              </Button>
            )}
          </Box>
        </Box>
      )}
      {/* Forms already reached stay mounted so they keep what was typed */}
      {opened.map((registration, i) => {
        const kind = registrationKind(registration.prefix);
        const { label, description } = KIND_DETAILS[kind];
        return (
          <Box key={registration.id} hidden={i !== index}>
            <Box
              display={'flex'}
              alignItems={'center'}
              bgcolor={'grey.100'}
              borderRadius={2}
              p={2}
              mb={3}
            >
              <NamespaceIcon serverType={kind} size={'large'} />
              <Box ml={1} minWidth={0}>
                <Typography
                  variant={'body1'}
                  component={'h2'}
                  fontWeight={'bold'}
                  sx={{ overflowWrap: 'anywhere' }}
                >
                  {label}: {displayPrefix(registration.prefix)}
                </Typography>
                <Typography variant={'body2'} color={'text.secondary'}>
                  {description}
                </Typography>
              </Box>
            </Box>
            {submitted.includes(registration.id) && (
              <Alert severity={'success'} sx={{ mb: 3 }}>
                You already registered this. To change it, edit the details and
                register again.
              </Alert>
            )}
            <Form
              kind={kind}
              namespace={registration}
              onSubmit={submit}
              submitLabel={'Register'}
              submitDisabled={saving}
            />
          </Box>
        );
      })}
    </Paper>
  );
};

// The current URL, naming the given registration so a reload returns to it
const registrationUrl = (id: number): URL => {
  const url = new URL(window.location.href);
  url.searchParams.set('id', String(id));
  return url;
};

// The page the link came from, if the URL names a valid one
const getFromUrl = (): URL | undefined => {
  const fromUrl = new URLSearchParams(window.location.search).get('fromUrl');
  try {
    return fromUrl ? new URL(fromUrl) : undefined;
  } catch {
    return undefined;
  }
};

// Fills in the blank details that a server's registrations usually share from
// the one submitted before it. The description is specific to each prefix.
const withSharedDetails = (
  registration: RegistryNamespace,
  previous: Partial<RegistryNamespace>
): RegistryNamespace => {
  const { institution, security_contact_user_id } = registration.admin_metadata;
  return {
    ...registration,
    admin_metadata: {
      ...registration.admin_metadata,
      institution: institution || previous.admin_metadata?.institution || '',
      security_contact_user_id:
        security_contact_user_id ||
        previous.admin_metadata?.security_contact_user_id ||
        '',
    },
  };
};

// Gets the full registrations for entries of the list endpoint. The user must
// own them.
const fetchRegistrations = async (
  registrations: RegistryNamespace[]
): Promise<RegistryNamespace[]> =>
  Promise.all(
    registrations.map(async ({ id }) => (await getNamespace(id)).json())
  );

// The API returns the raw registration, whose prefix says which kind it is.
const registrationKind = (prefix: string): RegistrationKind => {
  if (prefix.startsWith('/caches/')) {
    return 'cache';
  }
  if (prefix.startsWith('/origins/')) {
    return 'origin';
  }
  return 'namespace';
};

// The prefix without the part that only marks its kind
const displayPrefix = (prefix: string): string =>
  prefix.replace(/^\/(origins|caches)\//, '');

// Keeps the prefix of a server registration under the path for its kind.
const updateRegistration = (
  kind: RegistrationKind,
  data: RegistryNamespace
) => {
  if (kind === 'origin') {
    return putGeneralNamespace(namespaceToOrigin(structuredClone(data)));
  }
  if (kind === 'cache') {
    return putGeneralNamespace(namespaceToCache(structuredClone(data)));
  }
  return putGeneralNamespace(data);
};

export default RegistrationFlow;
