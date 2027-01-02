import { Alert, Autocomplete, Box, Button, TextField } from '@mui/material';
import React, {
  Dispatch,
  SetStateAction,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import useSWR from 'swr';

import { RegistryNamespace } from '@/index';
import type { NamespaceAuthState } from '@/types';
import CustomRegistrationField from '@/app/registry/components/CustomRegistrationField/index';
import {
  calculateKeys,
  deleteKey,
  getValue,
  populateKey,
} from '@/app/registry/components/util';
import { CustomRegistrationFieldProps } from './CustomRegistrationField';
import type { RegistrationKind } from '@/app/registry/components';
import { alertOnError } from '@/helpers/util';
import { optionsNamespaceRegistrationFields, UserService } from '@/helpers/api';
import useServiceSWR from '@/hooks/useServiceSWR';
import { AlertDispatchContext } from '@/components/AlertProvider';
import { getUser } from '@/helpers/login';
import { userOwnsNamespace } from '@/components/Namespace';

interface FormProps {
  kind: RegistrationKind;
  namespace?: RegistryNamespace;
  onSubmit: (data: Partial<RegistryNamespace>) => Promise<void>;
  submitLabel?: string;
  submitDisabled?: boolean;
}

// The fields the owner of an Approved registration may still change. The
// registry pins every other field to its stored value for non-admin edits so
// the administrator's approval keeps meaning what was reviewed.
const OWNER_EDITABLE_APPROVED_FIELDS = [
  'admin_metadata.description',
  'admin_metadata.institution',
  'admin_metadata.security_contact_user_id',
  'auth_state',
];

type FieldValue = string | number | boolean | NamespaceAuthState | null;

const onChange = (
  name: string,
  value: FieldValue | undefined,
  setData: Dispatch<SetStateAction<Partial<RegistryNamespace | undefined>>>
) => {
  setData((prevData) => {
    // If the value is undefined delete this key from the data dictionary
    if (value === undefined) {
      let newData = structuredClone(prevData);
      deleteKey(newData, calculateKeys(name));
      return newData;
    }

    // Otherwise populate the key in the data dictionary
    let newData = structuredClone(prevData);
    populateKey(newData, calculateKeys(name), value);
    return newData;
  });
};

const Form = ({
  kind,
  namespace,
  onSubmit,
  submitLabel = 'Submit',
  submitDisabled = false,
}: FormProps) => {
  const dispatch = useContext(AlertDispatchContext);

  const [formNamespace, setFormNamespace] = useState<
    Partial<RegistryNamespace> | undefined
  >(namespace || {});

  const { data: fields, error } = useSWR<
    Omit<CustomRegistrationFieldProps, 'onChange'>[] | undefined
  >(
    'optionsNamespaceRegistrationFields',
    async () => {
      const response = await alertOnError(
        optionsNamespaceRegistrationFields,
        "Couldn't fetch registration fields",
        dispatch
      );
      if (response) {
        return await response.json();
      }
    },
    { fallbackData: [] }
  );

  // Only a namespace prefix registration may carry an auth state; the registry
  // answers 400 for one on an origin or cache registration. The field list it
  // serves is the same for all three kinds, so the origin and cache forms leave
  // the field off here.
  const visibleFields = useMemo(
    () =>
      fields?.filter(
        (field) => kind === 'namespace' || field.type !== 'auth_state'
      ),
    [fields, kind]
  );

  const { data: user } = useSWR('getUser', getUser);
  const userIsAdmin = user?.role === 'admin';

  // A non-admin editing an Approved registration can only change the
  // descriptive fields; treat an unknown role as non-admin until it loads
  const restrictedEdit =
    namespace?.admin_metadata?.status === 'Approved' && !userIsAdmin;

  // A registry administrator may set or change the owner of any existing
  // registration (the registry honours admin_metadata.user_id from an admin
  // on update only; a new registration is always owned by its creator), e.g.
  // to complete an unowned auto-registration on the operator's behalf.
  const adminUserAndExistingRegistration =
    userIsAdmin && namespace !== undefined;

  const { data: users } = useServiceSWR(
    'Could not fetch users.',
    adminUserAndExistingRegistration ? UserService : null,
    'getAll',
    []
  );

  const ownerUserId = getValue(formNamespace, ['admin_metadata', 'user_id']);
  const owner = useMemo(
    () => users?.find((u) => u.id === ownerUserId) ?? null,
    [users, ownerUserId]
  );

  // Prefer the stable Pelican user ID over the login username so the contact
  // reference survives identity-provider changes
  const userContact = user?.user_id || user?.user;
  const ownsRegistration =
    namespace !== undefined && userOwnsNamespace(user, namespace);
  const contactFilled = useRef<boolean>(false);

  // Auto-fill the security contact once when the current user is the operator
  // of this registration and no contact has been set yet
  useEffect(() => {
    if (
      contactFilled.current ||
      !userContact ||
      namespace?.admin_metadata?.security_contact_user_id
    ) {
      return;
    }

    // The current user is known to be the operator when either:
    //  - the request came from their Origin/Cache web UI (fromUrl param), or
    //  - they already own the registration, e.g. right after claiming it via
    //    the completion link the server logs, which carries no fromUrl
    const fromUrl = new URL(window.location.href).searchParams.get('fromUrl');
    if (fromUrl || ownsRegistration) {
      contactFilled.current = true;
      setFormNamespace((prev) => {
        const key = ['admin_metadata', 'security_contact_user_id'];
        if (getValue(prev, key)) {
          return prev;
        }
        const next = structuredClone(prev);
        populateKey(next, key, userContact);
        return next;
      });
    }
  }, [userContact, ownsRegistration, namespace]);

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();

        if (!formNamespace) {
          return;
        }
        onSubmit(formNamespace);
      }}
    >
      {error && (
        <Alert severity={'error'}>{error.message}; Retry is automatic.</Alert>
      )}
      {restrictedEdit && (
        <Alert severity={'info'} sx={{ mb: 2 }}>
          This registration is approved. You can update its description,
          institution,{' '}
          {kind === 'namespace'
            ? 'security contact, and auth state'
            : 'and security contact'}
          ; the remaining fields are locked and can only be changed by a
          registry administrator.
        </Alert>
      )}
      {adminUserAndExistingRegistration && (
        <Box pb={2}>
          <Alert severity={'info'} sx={{ mb: 2 }}>
            As an administrator you can set or change the owner to any existing
            Pelican user account. Changing the owner cancels any open
            ownership-transfer invites. An Incomplete registration goes to
            Pending for review, whenever you submit it with every required field
            filled in; without an owner it stays Incomplete.
          </Alert>
          <Autocomplete
            fullWidth
            size='small'
            options={users || []}
            value={owner}
            getOptionLabel={(u) =>
              u.displayName ? `${u.username} (${u.displayName})` : u.username
            }
            isOptionEqualToValue={(a, b) => a.id === b.id}
            onChange={(e, value) =>
              onChange('admin_metadata.user_id', value?.id, setFormNamespace)
            }
            renderInput={(params) => (
              <TextField
                {...params}
                label={'Owner'}
                variant={'outlined'}
                helperText={
                  'The Pelican user account that owns this registration'
                }
              />
            )}
          />
        </Box>
      )}
      {visibleFields &&
        visibleFields.map((field, index) => {
          return (
            <Box key={field.name} pt={index == 0 ? 0 : 2}>
              <CustomRegistrationField
                onChange={(value: FieldValue) =>
                  onChange(field.name, value, setFormNamespace)
                }
                value={getValue(formNamespace, calculateKeys(field.name))}
                {...field}
                // Last, so nothing in the field definition can re-enable a locked field
                disabled={
                  restrictedEdit &&
                  !OWNER_EDITABLE_APPROVED_FIELDS.includes(field.name)
                }
              />
            </Box>
          );
        })}
      <Box pt={2}>
        <Button type={'submit'} variant={'contained'} disabled={submitDisabled}>
          {submitLabel}
        </Button>
      </Box>
    </form>
  );
};

export default Form;
