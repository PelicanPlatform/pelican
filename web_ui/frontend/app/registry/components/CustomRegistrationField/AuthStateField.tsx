import {
  Autocomplete,
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  FormGroup,
  FormHelperText,
  IconButton,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import { Add, Delete } from '@mui/icons-material';
import React, { useMemo, useRef } from 'react';

import { createId } from '@/components/configuration/util';
import type {
  Capabilities,
  NamespaceAuthState,
  TokenGeneration,
  TokenIssuer,
} from '@/types';
import type { BaseCustomRegistrationFieldProps } from './index';

// One checkbox per capability flag, keyed and labelled the way the director's
// namespace view shows them so a state can be copied across by eye. Writes is
// not offered, and the registry refuses a state that allows it: the state is
// used only while no origin is online, and a cache cannot take a write. Reads
// is always on, for the same reason: the state only ever serves reads, and the
// registry refuses one without them.
const CAPABILITY_FLAGS: {
  key: keyof Capabilities;
  label: string;
  hint: string;
  // Shown checked and cannot be cleared
  locked?: boolean;
}[] = [
  {
    key: 'PublicRead',
    label: 'Public reads',
    hint: 'Objects can be read without a token (implies reads)',
  },
  {
    key: 'Read',
    label: 'Reads',
    hint: 'Objects can be read with a token',
    locked: true,
  },
  { key: 'Listing', label: 'Listings', hint: 'Collections can be listed' },
  {
    key: 'FallBackRead',
    label: 'Direct reads',
    hint: 'Clients may read from an origin directly when no cache serves them',
  },
];

export const emptyAuthState = (): NamespaceAuthState => ({
  capabilities: {
    PublicRead: false,
    Read: true,
    Write: false,
    Listing: false,
    FallBackRead: false,
  },
  tokenGeneration: [],
  tokenIssuer: [],
});

const emptyIssuer = (): TokenIssuer => ({
  issuer: '',
  basePaths: [],
  restrictedPaths: [],
});

const emptyGeneration = (): TokenGeneration => ({
  strategy: 'OAuth2',
  vaultServer: '',
  maxScopeDepth: 3,
  issuer: '',
});

/**
 * Stable React keys for the rows of a list the owner can add to and remove
 * from. The index is not one: when a row is removed, the component after it
 * would take over the removed row's position and inherit its uncommitted
 * input (text still in a path box, which only becomes a chip on blur), so each
 * row keeps its own id for as long as it exists.
 */
const useRowKeys = (length: number) => {
  const nextId = useRef(0);
  const ids = useRef<number[]>([]);
  // The value can be replaced wholesale (the registration arriving from the
  // API, or the state being switched on), so keep one id per row: rows added
  // at the end get fresh ids, surplus ids are dropped
  while (ids.current.length < length) {
    ids.current.push(nextId.current++);
  }
  if (ids.current.length > length) {
    ids.current.length = length;
  }
  return {
    at: (index: number) => ids.current[index],
    // Call before removing the row from the value, so the rows after it keep
    // their ids
    remove: (index: number) => {
      ids.current.splice(index, 1);
    },
  };
};

/**
 * A list of paths entered one at a time, shown as chips
 */
const PathListInput = ({
  label,
  helperText,
  placeholder,
  value,
  disabled,
  onChange,
}: {
  label: string;
  helperText: string;
  placeholder: string;
  value: string[];
  disabled?: boolean;
  onChange: (paths: string[]) => void;
}) => (
  <Autocomplete
    multiple
    freeSolo
    // Text still in the box when the field loses focus (for example when the
    // owner clicks Submit) becomes a chip instead of staying visible but
    // outside the value
    autoSelect
    size='small'
    disabled={disabled}
    options={[]}
    value={value}
    onChange={(e, paths) => onChange(paths as string[])}
    renderInput={(params) => (
      <TextField
        {...params}
        label={label}
        helperText={helperText}
        placeholder={value.length ? '' : placeholder}
      />
    )}
    sx={{ flex: 2, minWidth: 0 }}
  />
);

/**
 * Edits a registration's auth state: off means the namespace is advertised
 * only while an origin serves it; on, the registry advertises it itself with
 * the capabilities, token issuers and token generation entered here
 */
const AuthStateField = ({
  onChange,
  displayed_name,
  name,
  description,
  value,
  disabled,
}: BaseCustomRegistrationFieldProps<NamespaceAuthState>) => {
  const id = useMemo(() => createId(name), [name]);

  // The API returns null for a registration without one
  const enabled = value !== undefined && value !== null;
  const state: NamespaceAuthState = enabled ? value : emptyAuthState();
  const issuers = state.tokenIssuer ?? [];
  const generations = state.tokenGeneration ?? [];
  const issuerKeys = useRowKeys(issuers.length);
  const generationKeys = useRowKeys(generations.length);

  // Reads stays on whatever the stored state says (see CAPABILITY_FLAGS)
  const update = (patch: Partial<NamespaceAuthState>) => {
    const next = { ...state, ...patch };
    onChange({ ...next, capabilities: { ...next.capabilities, Read: true } });
  };

  const setIssuer = (index: number, issuer: TokenIssuer) =>
    update({
      tokenIssuer: issuers.map((it, i) => (i === index ? issuer : it)),
    });
  const removeIssuer = (index: number) => {
    issuerKeys.remove(index);
    update({ tokenIssuer: issuers.filter((_, i) => i !== index) });
  };

  const setGeneration = (index: number, generation: TokenGeneration) =>
    update({
      tokenGeneration: generations.map((it, i) =>
        i === index ? generation : it
      ),
    });
  const removeGeneration = (index: number) => {
    generationKeys.remove(index);
    update({ tokenGeneration: generations.filter((_, i) => i !== index) });
  };

  return (
    <Box>
      <FormControlLabel
        control={
          <Switch
            id={id}
            name={name}
            checked={enabled}
            disabled={disabled}
            onChange={(e) =>
              onChange(e.target.checked ? emptyAuthState() : null)
            }
          />
        }
        label={displayed_name}
      />
      <FormHelperText>{description}</FormHelperText>
      {enabled && (
        <Box
          sx={{
            border: '1px solid',
            borderColor: 'divider',
            borderRadius: 1,
            p: 2,
            mt: 1,
          }}
        >
          <Typography variant={'subtitle2'}>Capabilities</Typography>
          <FormGroup row>
            {CAPABILITY_FLAGS.map((flag) => (
              <Tooltip key={flag.key} title={flag.hint}>
                <FormControlLabel
                  label={flag.label}
                  control={
                    <Checkbox
                      size='small'
                      checked={
                        flag.locked || (state.capabilities?.[flag.key] ?? false)
                      }
                      disabled={disabled || flag.locked}
                      onChange={(e) =>
                        update({
                          capabilities: {
                            ...state.capabilities,
                            [flag.key]: e.target.checked,
                          },
                        })
                      }
                    />
                  }
                />
              </Tooltip>
            ))}
          </FormGroup>

          <Typography variant={'subtitle2'} sx={{ mt: 2 }}>
            Token issuers
          </Typography>
          <FormHelperText>
            The issuers whose tokens caches accept for this namespace. At least
            one is required unless reads are public. Each base path must be the
            registered prefix or lie under it. A restricted path is relative to
            each base path, the way an origin&apos;s
            Origin.ScitokensRestrictedPaths is: /private limits the issuer to
            /private under every base path.
          </FormHelperText>
          {issuers.map((issuer, index) => (
            <Stack
              key={issuerKeys.at(index)}
              direction={{ xs: 'column', md: 'row' }}
              spacing={1}
              alignItems={'flex-start'}
              sx={{ mt: 1 }}
            >
              <TextField
                size='small'
                label={'Issuer URL'}
                helperText={'An https URL'}
                placeholder={'https://issuer.example.org'}
                value={issuer.issuer}
                disabled={disabled}
                onChange={(e) =>
                  setIssuer(index, { ...issuer, issuer: e.target.value })
                }
                sx={{ flex: 2, minWidth: 0 }}
              />
              <PathListInput
                label={'Base paths'}
                helperText={
                  'Type a path and press Enter, or just leave the field'
                }
                placeholder={'/foo/bar'}
                value={issuer.basePaths ?? []}
                disabled={disabled}
                onChange={(basePaths) =>
                  setIssuer(index, { ...issuer, basePaths })
                }
              />
              <PathListInput
                label={'Restricted paths'}
                helperText={'Optional, relative to each base path'}
                placeholder={'/private'}
                value={issuer.restrictedPaths ?? []}
                disabled={disabled}
                onChange={(restrictedPaths) =>
                  setIssuer(index, { ...issuer, restrictedPaths })
                }
              />
              <Tooltip title={'Remove issuer'}>
                <span>
                  <IconButton
                    size='small'
                    disabled={disabled}
                    onClick={() => removeIssuer(index)}
                  >
                    <Delete fontSize='small' />
                  </IconButton>
                </span>
              </Tooltip>
            </Stack>
          ))}
          <Button
            size='small'
            startIcon={<Add />}
            disabled={disabled}
            onClick={() => update({ tokenIssuer: [...issuers, emptyIssuer()] })}
            sx={{ mt: 1 }}
          >
            Add issuer
          </Button>

          <Typography variant={'subtitle2'} sx={{ mt: 2 }}>
            Token generation
          </Typography>
          <FormHelperText>
            How a client obtains a token for this namespace: an OAuth2 flow
            against the issuer, the only strategy the Pelican client implements.
          </FormHelperText>
          {generations.map((generation, index) => {
            return (
              <Stack
                key={generationKeys.at(index)}
                direction={{ xs: 'column', md: 'row' }}
                spacing={1}
                alignItems={'flex-start'}
                sx={{ mt: 1 }}
              >
                <TextField
                  size='small'
                  label={'Issuer URL'}
                  helperText={'An https URL'}
                  placeholder={'https://issuer.example.org'}
                  value={generation.issuer}
                  disabled={disabled}
                  onChange={(e) =>
                    setGeneration(index, {
                      ...generation,
                      issuer: e.target.value,
                    })
                  }
                  sx={{ flex: 2, minWidth: 0 }}
                />
                <TextField
                  size='small'
                  type='number'
                  label={'Max scope depth'}
                  value={generation.maxScopeDepth}
                  disabled={disabled}
                  slotProps={{ htmlInput: { min: 0 } }}
                  onChange={(e) =>
                    setGeneration(index, {
                      ...generation,
                      maxScopeDepth: Math.max(0, parseInt(e.target.value) || 0),
                    })
                  }
                  sx={{ width: 140 }}
                />
                <Tooltip title={'Remove'}>
                  <span>
                    <IconButton
                      size='small'
                      disabled={disabled}
                      onClick={() => removeGeneration(index)}
                    >
                      <Delete fontSize='small' />
                    </IconButton>
                  </span>
                </Tooltip>
              </Stack>
            );
          })}
          <Button
            size='small'
            startIcon={<Add />}
            disabled={disabled}
            onClick={() =>
              update({ tokenGeneration: [...generations, emptyGeneration()] })
            }
            sx={{ mt: 1 }}
          >
            Add token generation
          </Button>
        </Box>
      )}
    </Box>
  );
};

export default AuthStateField;
export { AuthStateField };
