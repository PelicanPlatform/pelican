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

// Edit page for an existing collection. Mirrors the ownership model
// the user/group-design rewrite brought in:
//
//   * Owner: a single user, transferable.
//   * Admin group: an OPTIONAL group whose members can manage the
//     collection day-to-day (members, ACLs, name/description/visibility).
//     They CANNOT transfer ownership or delete the collection — those
//     stay owner-exclusive so an admin-group member can't seize or
//     destroy the collection out from under the rightful owner.
//   * Read / Write groups: ACL rows, listed and editable here.
//
// The page is the authoritative read/edit surface for those four
// fields plus the basic collection metadata. Anything orthogonal
// (members, metadata) lives elsewhere.

import React, {
  Suspense,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import {
  Alert,
  Autocomplete,
  Box,
  Breadcrumbs,
  Button,
  Chip,
  Divider,
  FormControl,
  FormControlLabel,
  IconButton,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Skeleton,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import DeleteIcon from '@mui/icons-material/Delete';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import useSWR from 'swr';

import AuthenticatedContent from '@/components/layout/AuthenticatedContent';
import { AlertDispatchContext } from '@/components/AlertProvider';
import { alertOnError } from '@/helpers/util';
import {
  CollectionAcl,
  CollectionService,
  CollectionVisibility,
  GroupService,
  UserService,
} from '@/helpers/api';
import {
  ALL_AUTHENTICATED_USERS_ACL_GROUP,
  labelForACLTarget,
} from '@/helpers/api/Collection/types';
import { Group } from '@/helpers/api/Group/types';
import { getUser } from '@/helpers/login';
import { hasScope } from '@/index';

// Slim UserCard shape — what /users/:id/candidate-owners returns and
// what /users returns (modulo extra fields the picker doesn't read).
// Defined locally so the edit page doesn't take on the full User
// type's contract.
interface UserOption {
  id: string;
  username: string;
  displayName: string;
}

// formatUserPill renders the canonical "Display Name (username)"
// label used elsewhere in the app. Falls back to the bare username
// when the user has no display name set, and to the User.ID when no
// username is known (defensive — should not happen for live rows).
const formatUserPill = (
  user: Pick<UserOption, 'username' | 'displayName'> | undefined,
  fallbackId: string
): string => {
  if (!user) return fallbackId;
  const name = user.displayName?.trim();
  if (!name || name === user.username) return user.username;
  return `${name} (${user.username})`;
};

const Page = () => (
  // The backend's PATCH /collections/:id permits the row's owner,
  // admin-group members, AND server.collection_admin / admin
  // holders. Gating on collection_admin alone here would lock out an
  // ordinary owner trying to edit *their own* collection — the
  // permission depends on the row, which we can't know at gate time.
  // So the page-level check is just "logged in"; the load call
  // returns the authoritative answer: 404 if the caller can't see the
  // row, and otherwise a `canEdit` flag. When that flag is false (a
  // read or write group member, say) the form renders read-only.
  <AuthenticatedContent redirect={true}>
    <Suspense fallback={<Skeleton variant='rounded' height={400} />}>
      <EditPage />
    </Suspense>
  </AuthenticatedContent>
);

const EditPage = () => {
  const params = useSearchParams();
  const collectionID = params.get('id') ?? '';
  if (!collectionID) {
    return <Alert severity='error'>Missing ?id= in URL</Alert>;
  }
  return <EditForm collectionID={collectionID} />;
};

const EditForm: React.FC<{ collectionID: string }> = ({ collectionID }) => {
  const dispatch = useContext(AlertDispatchContext);

  const {
    data: collection,
    isLoading: collectionLoading,
    mutate: mutateCollection,
  } = useSWR(`collection/${collectionID}`, () =>
    alertOnError(
      () => CollectionService.getOne(collectionID),
      'Failed to load collection',
      dispatch
    )
  );

  const {
    data: acls,
    isLoading: aclsLoading,
    mutate: mutateAcls,
  } = useSWR<CollectionAcl[] | undefined>(
    `collection/${collectionID}/acls`,
    () =>
      alertOnError(
        () => CollectionService.listAcls(collectionID),
        'Failed to load ACLs',
        dispatch
      )
  );

  // All groups on the server, used to populate the admin-group picker
  // and the read/write ACL pickers. Cached with SWR so opening the
  // edit page repeatedly is cheap.
  const { data: groups } = useSWR<Group[] | undefined>('groups', () =>
    alertOnError(GroupService.getAll, 'Failed to load groups', dispatch)
  );

  // Caller's identity + scopes — drives which "owner candidates"
  // source we hit. user_admin can see every user; everyone else
  // gets the collection-scoped candidate list (current owner +
  // admin-group members + ACL-group members).
  const { data: who } = useSWR('getUser', getUser);
  const canListAllUsers = hasScope(who, 'server.user_admin');

  // Owner pickers: branch on canListAllUsers. Both keys are scoped
  // by the caller's privilege so SWR caches the right list and
  // doesn't leak the global list into a non-user-admin's session.
  // The full /users response carries extra fields the picker
  // doesn't read; project to UserOption shape so both branches
  // produce the same array type.
  const { data: allUsers } = useSWR<UserOption[] | undefined>(
    canListAllUsers ? 'users-for-owner-picker' : null,
    async () => {
      const rows = await alertOnError(
        UserService.getAll,
        'Failed to load users',
        dispatch
      );
      return rows?.map((u) => ({
        id: u.id,
        username: u.username,
        displayName: u.displayName ?? '',
      }));
    }
  );
  const { data: candidateOwners } = useSWR<UserOption[] | undefined>(
    !canListAllUsers ? `collection/${collectionID}/candidate-owners` : null,
    () =>
      alertOnError(
        () => CollectionService.candidateOwners(collectionID),
        'Failed to load candidate owners',
        dispatch
      )
  );
  // The picker has to always be able to render the *current* owner,
  // even when our candidate-list endpoints leave them out. That can
  // happen when:
  //
  //   - candidate-owners returns the owner only via Group membership;
  //     a non-user-admin caller looking at a collection whose owner is
  //     not in any of its admin/ACL groups (rare but possible after a
  //     transfer) gets a list without the owner.
  //   - allUsers (server.user_admin path) momentarily lags the
  //     collection fetch on first render.
  //   - The owner User row is soft-deleted but the collection still
  //     points at it.
  //
  // Fall back to a synthesized UserOption built from the collection
  // record itself (it carries `owner` username + `ownerId` slug). The
  // display label degrades gracefully — username-only — but the
  // picker shows the truth instead of looking empty.
  const currentOwnerOption: UserOption | undefined = useMemo(() => {
    if (!collection?.ownerId) return undefined;
    return {
      id: collection.ownerId,
      username: collection.owner ?? '',
      displayName: '',
    };
  }, [collection?.ownerId, collection?.owner]);

  const ownerOptions: UserOption[] = useMemo(() => {
    const src = canListAllUsers ? allUsers : candidateOwners;
    const base = src ?? [];
    if (
      currentOwnerOption &&
      !base.some((u) => u.id === currentOwnerOption.id)
    ) {
      // Prepend so the current owner is visible at the top of the
      // dropdown too, not just in the value chip.
      return [currentOwnerOption, ...base];
    }
    return base;
  }, [canListAllUsers, allUsers, candidateOwners, currentOwnerOption]);

  // Local form state — initialised from the loaded collection on
  // first render and reset when the upstream record changes.
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [visibility, setVisibility] = useState<CollectionVisibility>('private');
  const [ownerID, setOwnerID] = useState('');
  const [adminGroupID, setAdminGroupID] = useState<string>('');
  const [enableSharing, setEnableSharing] = useState(false);
  const [saving, setSaving] = useState(false);
  // initialized flips true after the first sync from the loaded
  // collection. We block the form (incl. the Owner Autocomplete) until
  // then because MUI Autocomplete latches its internal inputValue from
  // the initial `value` prop on mount; mounting with `value={undefined}`
  // for one frame and *then* updating to the real value leaves the
  // input visibly empty even though the prop is correct on every
  // subsequent render.
  const [initialized, setInitialized] = useState(false);

  useEffect(() => {
    if (!collection) return;
    setName(collection.name);
    setDescription(collection.description ?? '');
    setVisibility(collection.visibility);
    setOwnerID(collection.ownerId ?? '');
    setAdminGroupID(collection.adminId ?? '');
    setEnableSharing(collection.enableSharing ?? false);
    setInitialized(true);
  }, [collection]);

  // Resolve the admin-group ID to a friendly label for the chip in
  // the picker.
  const adminGroup = useMemo<Group | undefined>(
    () => groups?.find((g) => g.id === adminGroupID),
    [groups, adminGroupID]
  );

  const dirty = useMemo(() => {
    if (!collection) return false;
    return (
      name !== collection.name ||
      description !== (collection.description ?? '') ||
      visibility !== collection.visibility ||
      ownerID !== (collection.ownerId ?? '') ||
      adminGroupID !== (collection.adminId ?? '') ||
      enableSharing !== (collection.enableSharing ?? false)
    );
  }, [
    collection,
    name,
    description,
    visibility,
    ownerID,
    adminGroupID,
    enableSharing,
  ]);

  const save = async () => {
    if (!collection) return;
    setSaving(true);
    const ok = await alertOnError(
      () =>
        CollectionService.update(collection.id, {
          name: name !== collection.name ? name : undefined,
          description:
            description !== (collection.description ?? '')
              ? description
              : undefined,
          visibility:
            visibility !== collection.visibility ? visibility : undefined,
          ownerId: ownerID !== (collection.ownerId ?? '') ? ownerID : undefined,
          adminId:
            adminGroupID !== (collection.adminId ?? '')
              ? adminGroupID
              : undefined,
          enableSharing:
            enableSharing !== (collection.enableSharing ?? false)
              ? enableSharing
              : undefined,
        }).then(() => true),
      'Failed to save collection',
      dispatch
    );
    setSaving(false);
    if (ok) {
      dispatch({
        type: 'openAlert',
        payload: {
          onClose: () => dispatch({ type: 'closeAlert' }),
          message: 'Collection updated',
          autoHideDuration: 3000,
          alertProps: { severity: 'success' },
        },
      });
      await mutateCollection();
    }
  };

  if (collectionLoading || !collection || !initialized) {
    return <Skeleton variant='rounded' height={500} />;
  }

  // The server computes canEdit with the rule the PATCH enforces: the
  // owner, a member of the admin group, or a collection / server admin.
  // Read and write groups get access to the collection's data, not to
  // its settings, so for them every control below is disabled and the
  // actions that would be refused (save, transfer, grant, revoke) are
  // not rendered.
  const canEdit = collection.canEdit === true;
  // A non-editor may not be able to see the admin group in /groups, in
  // which case the picker has no label to show for it.
  const adminGroupHidden = !canEdit && !!adminGroupID && !adminGroup;

  return (
    <Box width='100%' maxWidth={760}>
      <Breadcrumbs aria-label='breadcrumb' sx={{ mb: 2 }}>
        <Link href='/origin/collections/'>Collections</Link>
        <Typography color='text.primary'>{collection.name}</Typography>
      </Breadcrumbs>
      <Typography variant='h4' mb={0.5} sx={{ wordBreak: 'break-all' }}>
        {collection.name}
      </Typography>
      <Typography
        variant='body1'
        mb={1}
        sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}
      >
        {collection.namespace}
      </Typography>
      <Typography
        variant='caption'
        color='text.secondary'
        mb={3}
        display='block'
      >
        {canEdit ? 'Edit collection' : 'View collection'} · created{' '}
        {collection.createdAt
          ? new Date(collection.createdAt).toLocaleDateString()
          : 'unknown'}
      </Typography>

      {!canEdit && (
        <Alert severity='info' sx={{ mb: 3 }}>
          You can view this collection&apos;s settings but not change them. Only
          the owner, members of the admin group, or a server administrator can
          edit a collection.
        </Alert>
      )}

      {/* --- Basic metadata --- */}
      <Paper variant='outlined' sx={{ p: 3, mb: 3 }}>
        <Typography variant='h6' mb={2}>
          Details
        </Typography>
        <TextField
          label='Name'
          value={name}
          onChange={(e) => setName(e.target.value)}
          fullWidth
          sx={{ mb: 2 }}
          required
          disabled={!canEdit}
        />
        <TextField
          label='Description'
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          fullWidth
          multiline
          rows={2}
          sx={{ mb: 2 }}
          disabled={!canEdit}
        />
        <FormControl fullWidth sx={{ mb: 2 }} disabled={!canEdit}>
          <InputLabel>Visibility</InputLabel>
          <Select
            value={visibility}
            label='Visibility'
            onChange={(e) =>
              setVisibility(e.target.value as CollectionVisibility)
            }
          >
            <MenuItem value='private'>Private</MenuItem>
            <MenuItem value='public'>Public</MenuItem>
          </Select>
        </FormControl>
        {/*
          EnableSharing opts the collection in to user-driven shares —
          read-access holders can mint a child collection that delegates
          a subset of this one's access. Defaults off; flipping it on
          doesn't create any shares, it just makes the create-share
          endpoint reachable for the collection's read-ACL holders.
          Owner / admin / collection_admin gate is enforced server-side.
        */}
        <FormControlLabel
          disabled={!canEdit}
          control={
            <Switch
              checked={enableSharing}
              onChange={(e) => setEnableSharing(e.target.checked)}
            />
          }
          label='Allow users to create shares'
        />
        <Typography variant='caption' color='text.secondary' display='block'>
          When on, anyone with read access to this collection can mint a
          single-use &quot;share&quot; link that delegates a subset of their
          access to a third party. Off by default.
        </Typography>
      </Paper>

      {/* --- Ownership --- */}
      <Paper variant='outlined' sx={{ p: 3, mb: 3 }}>
        <Typography variant='h6' mb={1}>
          Ownership
        </Typography>
        <Typography variant='body2' color='text.secondary' mb={2}>
          One user owns the collection. Setting the admin group (optional) lets
          its members manage the collection day-to-day — members, ACLs, and the
          collection's metadata. Transferring ownership and deleting the
          collection stay owner-only.
        </Typography>
        {/*
          Owner picker. The dropdown source depends on the caller's
          privilege:
            * server.user_admin → every user on the server (so the
              admin can transfer ownership to anyone, including
              users who aren't yet related to the collection).
            * Otherwise → the candidate-owners list from the
              collection itself: current owner + admin-group members
              + ACL-group members. This keeps the picker useful for
              a project-owner who can re-assign within their team
              without leaking the global users list.
          The displayed label is always "Display Name (username)" —
          User.ID slugs are routing handles and never appear in the
          UI.
        */}
        <Autocomplete
          options={ownerOptions}
          // The fallback to currentOwnerOption keeps the picker truthful
          // during the brief window after the collection has loaded but
          // ownerOptions hasn't (so `find` would otherwise return
          // undefined and render an empty picker for the live owner).
          value={
            ownerOptions.find((u) => u.id === ownerID) ??
            (currentOwnerOption && currentOwnerOption.id === ownerID
              ? currentOwnerOption
              : undefined)
          }
          // disableClearable: every collection must always have an
          // owner; the backend rejects an empty PATCH but the form
          // shouldn't even let the admin try. To hand the
          // collection off to a future user, use the
          // "Transfer via invite link" section below.
          disableClearable
          disabled={!canEdit}
          onChange={(_, v) => {
            if (v) setOwnerID(v.id);
          }}
          getOptionLabel={(u) =>
            formatUserPill(
              { username: u.username, displayName: u.displayName },
              u.id
            )
          }
          isOptionEqualToValue={(a, b) => a.id === b.id}
          renderInput={(params) => (
            <TextField
              {...params}
              label='Owner'
              helperText={
                !canEdit
                  ? undefined
                  : canListAllUsers
                    ? 'Pick any user on the server. The owner has full management authority.'
                    : 'Pick from the collection’s admin group / ACL members. Ask a user-admin to transfer to anyone outside that set.'
              }
            />
          )}
          renderOption={(props, u) => {
            const { key, ...rest } =
              props as React.HTMLAttributes<HTMLLIElement> & {
                key?: React.Key;
              };
            const label = formatUserPill(
              { username: u.username, displayName: u.displayName },
              u.id
            );
            const showSubLine = u.displayName && u.displayName !== u.username;
            return (
              <li key={key} {...rest}>
                <Box>
                  <Typography variant='body2'>{label}</Typography>
                  {showSubLine && (
                    <Typography
                      variant='caption'
                      color='text.secondary'
                      sx={{ fontFamily: 'monospace' }}
                    >
                      {u.username}
                    </Typography>
                  )}
                </Box>
              </li>
            );
          }}
          sx={{ mb: 2 }}
        />
        <Autocomplete
          options={groups ?? []}
          value={adminGroup ?? null}
          disabled={!canEdit}
          onChange={(_, v) => setAdminGroupID(v?.id ?? '')}
          getOptionLabel={(g) => g.displayName || g.name}
          isOptionEqualToValue={(a, b) => a.id === b.id}
          renderInput={(params) => (
            <TextField
              {...params}
              label='Admin group (optional)'
              helperText={
                canEdit
                  ? 'Members can manage members, ACLs, and the collection’s metadata. Cannot transfer ownership or delete the collection — those stay owner-only. Clear to remove the admin group.'
                  : adminGroupHidden
                    ? 'An admin group is set, but you do not have permission to view it.'
                    : undefined
              }
            />
          )}
          renderOption={(props, g) => {
            const { key, ...rest } =
              props as React.HTMLAttributes<HTMLLIElement> & {
                key?: React.Key;
              };
            return (
              <li key={key} {...rest}>
                <Box>
                  <Typography variant='body2'>
                    {g.displayName || g.name}
                  </Typography>
                  {g.displayName && g.displayName !== g.name && (
                    <Typography
                      variant='caption'
                      color='text.secondary'
                      sx={{ fontFamily: 'monospace' }}
                    >
                      {g.name}
                    </Typography>
                  )}
                </Box>
              </li>
            );
          }}
        />
        {adminGroup && (
          <Box mt={1}>
            <Link
              href={`/groups/view/?id=${encodeURIComponent(adminGroup.id)}`}
              style={{ fontSize: '0.875rem' }}
            >
              Manage admin group →
            </Link>
          </Box>
        )}
        {canEdit && <TransferViaInvite collectionID={collectionID} />}
      </Paper>

      {/* --- Read / Write group ACLs --- */}
      <AclSection
        collectionID={collectionID}
        acls={acls ?? []}
        loading={aclsLoading}
        groups={groups ?? []}
        onChanged={mutateAcls}
        canEdit={canEdit}
      />

      <Stack direction='row' spacing={2} mt={3}>
        {canEdit && (
          <Button
            variant='contained'
            onClick={save}
            disabled={!dirty || saving}
          >
            {saving ? 'Saving...' : 'Save changes'}
          </Button>
        )}
        <Link href='/origin/collections/'>
          <Button variant='outlined'>Back to collections</Button>
        </Link>
      </Stack>
    </Box>
  );
};

// TransferViaInvite mints a single-use ownership-transfer invite for
// the collection. Useful when the eventual owner doesn't exist yet,
// or doesn't want to be onboarded by ID — the admin hands them the
// URL out-of-band; on redemption, ownership transfers atomically and
// the original owner loses ownership at the same moment.
//
// Server-side gate is owner-or-collection-admin, mirroring the direct
// PATCH ownerId path (admin-group members cannot mint these — that
// would let them seize the collection just as easily as a direct
// transfer would have). When a non-owner clicks "Generate," the call
// returns 404 and the inline error explains why.
const TransferViaInvite: React.FC<{ collectionID: string }> = ({
  collectionID,
}) => {
  const dispatch = useContext(AlertDispatchContext);
  const [busy, setBusy] = useState(false);
  const [link, setLink] = useState<string | null>(null);

  const generate = async () => {
    setBusy(true);
    const res = await alertOnError(
      () =>
        CollectionService.createOwnershipInvite(collectionID, {
          expiresIn: '168h', // 7 days, matching the group-invite default
        }),
      'Failed to create ownership-transfer invite',
      dispatch
    );
    setBusy(false);
    if (res?.inviteToken) {
      const url =
        typeof window === 'undefined'
          ? `/view/invite/redeem?token=${encodeURIComponent(res.inviteToken)}`
          : `${window.location.origin}/view/invite/redeem?token=${encodeURIComponent(res.inviteToken)}`;
      setLink(url);
    }
  };

  return (
    <Box mt={3}>
      <Divider sx={{ mb: 2 }} />
      <Typography variant='subtitle1' mb={1}>
        Transfer via invite link
      </Typography>
      <Typography variant='body2' color='text.secondary' mb={2}>
        Create a one-time link. Whoever redeems it becomes the owner, and the
        current owner loses ownership at that moment. Useful when the new owner
        doesn&apos;t have an account yet. Only the owner can create these.
      </Typography>
      {link ? (
        <Stack spacing={1}>
          <Alert severity='success'>
            Link created — copy it now. It is shown <strong>once</strong> and
            expires in 7 days.
          </Alert>
          <TextField
            value={link}
            fullWidth
            size='small'
            slotProps={{
              input: {
                readOnly: true,
                style: { fontFamily: 'monospace', fontSize: '0.8rem' },
              },
            }}
          />
          <Box display='flex' gap={1}>
            <Button
              size='small'
              variant='outlined'
              onClick={() => navigator.clipboard.writeText(link)}
            >
              Copy URL
            </Button>
            <Button size='small' onClick={() => setLink(null)}>
              Done
            </Button>
          </Box>
        </Stack>
      ) : (
        <Button variant='outlined' onClick={generate} disabled={busy}>
          {busy ? 'Generating…' : 'Generate transfer link'}
        </Button>
      )}
    </Box>
  );
};

// aclKey identifies one ACL row for React keys and in-flight tracking.
// Built from the stored triple, which is the row's actual primary key.
const aclKey = (acl: CollectionAcl) =>
  `${acl.subjectType}:${acl.subjectId}:${acl.role}`;

const AclSection: React.FC<{
  collectionID: string;
  acls: CollectionAcl[];
  loading: boolean;
  groups: Group[];
  onChanged: () => Promise<CollectionAcl[] | undefined> | void;
  // False for a caller who can see the list but not change it (a write
  // group member): the revoke buttons and the grant row are left out.
  canEdit: boolean;
}> = ({ collectionID, acls, loading, groups, onChanged, canEdit }) => {
  const dispatch = useContext(AlertDispatchContext);

  // Read/write are the only roles new grants accept; AclRoleOwner
  // legacy rows are listed for the admin to clean up but no longer
  // appear in the role picker (the role's authority moved onto
  // Collection.AdminID).
  const [pickerGroup, setPickerGroup] = useState<Group | null>(null);
  const [pickerRole, setPickerRole] = useState<'read' | 'write'>('read');
  const [granting, setGranting] = useState(false);
  const [revokingKey, setRevokingKey] = useState<string | null>(null);

  // ACL rows carry the target's ID. This index only answers "can the
  // caller open this group's page", so we don't mint a link that would
  // land them on a permission-denied screen.
  const visibleGroupIds = React.useMemo(() => {
    const ids = new Set<string>();
    for (const g of groups) ids.add(g.id);
    return ids;
  }, [groups]);

  // pickerOptions injects the all-authenticated-users virtual group at
  // the top of the picker. The synthetic ID prefix `<virtual>:` is
  // chosen so isOptionEqualToValue (matches by id) cleanly distinguishes
  // it from any real Group; the `name` field carries the wire sentinel
  // (`@authenticated`) so the unchanged grant call site —
  // `CollectionService.grantAcl(..., { groupId: pickerGroup.name })` —
  // submits the right value without further branching. Consumers that
  // render a Group's `id` for routing (e.g. linking to /groups/view)
  // must skip the virtual entry; we do not generate such a link below.
  const pickerOptions = React.useMemo<Group[]>(() => {
    const virtualAllAuthed: Group = {
      id: '<virtual>:authenticated',
      name: ALL_AUTHENTICATED_USERS_ACL_GROUP,
      displayName: 'All authenticated users',
      description:
        'Grants this role to every signed-in caller, regardless of group membership. Useful for opening a collection to "anyone with an account on this server".',
      members: [],
      createdBy: '',
      createdAt: '',
    };
    return [virtualAllAuthed, ...groups];
  }, [groups]);

  const grant = async () => {
    if (!pickerGroup) return;
    setGranting(true);
    const ok = await alertOnError(
      () =>
        CollectionService.grantAcl(collectionID, {
          groupId: pickerGroup.name,
          role: pickerRole,
        }).then(() => true),
      `Failed to grant ${pickerRole} to "${pickerGroup.name}"`,
      dispatch
    );
    setGranting(false);
    if (ok) {
      setPickerGroup(null);
      await onChanged();
    }
  };

  const revoke = async (acl: CollectionAcl) => {
    const key = aclKey(acl);
    setRevokingKey(key);
    const ok = await alertOnError(
      () =>
        // Revoke by the stored (subjectType, subjectId) pair rather
        // than by name: a row whose group or user has been deleted has
        // no name left to resolve, and it is exactly the row an admin
        // needs to be able to clear.
        CollectionService.revokeAcl(collectionID, {
          subjectType: acl.subjectType,
          subjectId: acl.subjectId,
          role: acl.role,
        }).then(() => true),
      `Failed to revoke ${acl.role} from "${labelForACLTarget(acl)}"`,
      dispatch
    );
    setRevokingKey(null);
    if (ok) await onChanged();
  };

  return (
    <Paper variant='outlined' sx={{ p: 3, mb: 3 }}>
      <Typography variant='h6' mb={1}>
        Access groups
      </Typography>
      <Typography variant='body2' color='text.secondary' mb={2}>
        Read groups can list members and read content. Write groups can also add
        and remove members. For full management authority, set the admin group
        above instead.
      </Typography>
      {loading ? (
        <Skeleton variant='rounded' height={80} />
      ) : acls.length === 0 ? (
        <Typography variant='body2' color='text.secondary' mb={2}>
          No read or write groups attached{canEdit ? ' yet' : ''}.
        </Typography>
      ) : (
        <Stack divider={<Divider />} mb={2}>
          {acls.map((acl) => {
            const key = aclKey(acl);
            const legacy = acl.role === 'owner';
            return (
              <Box key={key} display='flex' alignItems='center' gap={2} py={1}>
                <Chip
                  label={acl.role}
                  size='small'
                  color={
                    legacy
                      ? 'default'
                      : acl.role === 'write'
                        ? 'secondary'
                        : 'primary'
                  }
                  variant={legacy ? 'outlined' : 'filled'}
                  sx={{ textTransform: 'capitalize' }}
                />
                {(() => {
                  // Only a row that names a real group gets a link to
                  // /groups/view. The all-authenticated sentinel and
                  // personal grants have nothing to navigate to, and a
                  // group outside the caller's visibility would 403.
                  const label = labelForACLTarget(acl);
                  if (acl.subjectType !== 'group') {
                    return (
                      <Typography sx={{ fontStyle: 'italic' }}>
                        {label}
                      </Typography>
                    );
                  }
                  return visibleGroupIds.has(acl.subjectId) ? (
                    <Link
                      href={`/groups/view/?id=${encodeURIComponent(acl.subjectId)}`}
                      style={{
                        fontFamily: 'monospace',
                        textDecoration: 'underline',
                      }}
                    >
                      {label}
                    </Link>
                  ) : (
                    <Typography sx={{ fontFamily: 'monospace' }}>
                      {label}
                    </Typography>
                  );
                })()}
                {legacy && (
                  <Tooltip title='Left over from an older version, before collections had an owner. Safe to remove once an owner is set above.'>
                    <Chip label='legacy' size='small' variant='outlined' />
                  </Tooltip>
                )}
                {canEdit && (
                  <Box ml='auto'>
                    <IconButton
                      size='small'
                      color='warning'
                      onClick={() => revoke(acl)}
                      disabled={revokingKey === key}
                      aria-label={`Revoke ${acl.role} from ${labelForACLTarget(acl)}`}
                    >
                      <DeleteIcon fontSize='small' />
                    </IconButton>
                  </Box>
                )}
              </Box>
            );
          })}
        </Stack>
      )}

      {/* Grant a new ACL. */}
      {canEdit && (
        <Stack direction='row' spacing={1} alignItems='flex-start'>
          <Autocomplete
            sx={{ flex: 1 }}
            options={pickerOptions}
            value={pickerGroup}
            onChange={(_, v) => setPickerGroup(v)}
            getOptionLabel={(g) => g.displayName || g.name}
            isOptionEqualToValue={(a, b) => a.id === b.id}
            renderOption={(props, g) => {
              // Surface the virtual all-authenticated-users entry with
              // an italic label so it visually distinguishes from real
              // groups in the dropdown.
              const { key, ...rest } =
                props as React.HTMLAttributes<HTMLLIElement> & {
                  key?: React.Key;
                };
              const isVirtual = g.name === ALL_AUTHENTICATED_USERS_ACL_GROUP;
              return (
                <li key={key} {...rest}>
                  <Box>
                    <Typography
                      variant='body2'
                      sx={isVirtual ? { fontStyle: 'italic' } : undefined}
                    >
                      {g.displayName || g.name}
                    </Typography>
                    {isVirtual && (
                      <Typography variant='caption' color='text.secondary'>
                        Virtual group · matches every signed-in caller
                      </Typography>
                    )}
                  </Box>
                </li>
              );
            }}
            renderInput={(params) => (
              <TextField {...params} label='Add group' size='small' />
            )}
          />
          <FormControl size='small' sx={{ minWidth: 120 }}>
            <InputLabel>Role</InputLabel>
            <Select
              value={pickerRole}
              label='Role'
              onChange={(e) =>
                setPickerRole(e.target.value as 'read' | 'write')
              }
            >
              <MenuItem value='read'>Read</MenuItem>
              <MenuItem value='write'>Write</MenuItem>
            </Select>
          </FormControl>
          <Button
            variant='contained'
            onClick={grant}
            disabled={!pickerGroup || granting}
          >
            {granting ? 'Adding...' : 'Add'}
          </Button>
        </Stack>
      )}
    </Paper>
  );
};

export default Page;
