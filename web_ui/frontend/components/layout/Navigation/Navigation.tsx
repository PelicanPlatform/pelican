'use client';

import {
  NavigationEntry,
  NavigationShellProvider,
  StaticNavigationItemProps,
  isNavigationGroup,
  useActiveService,
} from '@/components/layout/Navigation/index';
import useSWR from 'swr';
import { getExportData } from '@/components/DataExportTable';
import { getUser } from '@/helpers/login';
import { Sidebar } from '@/components/layout/Navigation/Sidebar';
import NavigationConfig from '@/app/navigation';
import { getServerInfo } from '@/helpers/util';
import { OriginExportService } from '@/helpers/api/OriginExport';
import { MyArchiveService } from '@/helpers/api/Archive';
import { Box } from '@mui/material';
import { AppBar } from '@/components/layout/Navigation/AppBar';
import { ReactNode } from 'react';

/** What adaptToServer needs to know about this server. */
interface ServerTraits {
  /** The server belongs to no federation (ServerInfo.standaloneOrigin). */
  standaloneOrigin: boolean;
  /** The origin has an export a caller who has not signed in can browse. */
  originPublicReads: boolean;
  /** The origin has an export with archival storage (admins learn this). */
  originArchive: boolean;
  /** The signed-in user, not an admin, may stage from archival storage. */
  archiveStaging: boolean;
}

/**
 * Adapts a rail to what this server actually runs, recursively, pruning any
 * parent or group left standing over nothing:
 *
 * - On a server that belongs to no federation, federationOnly items go.
 * - On an origin with a public-read export, publicWithOriginPublicReads items
 *   stop requiring a login.
 * - Unless the origin has an export with archival storage,
 *   requiresOriginArchive items go.
 * - Unless the signed-in user may stage from archival storage here,
 *   requiresArchiveStaging items go.
 */
const adaptToServer = (
  entries: NavigationEntry[] | undefined,
  traits: ServerTraits
): NavigationEntry[] | undefined =>
  entries?.flatMap<NavigationEntry>((entry) => {
    if (isNavigationGroup(entry)) {
      const items = adaptItems(entry.items, traits);
      return items.length > 0 ? [{ ...entry, items }] : [];
    }
    return adaptItems([entry], traits);
  });

/** Item-level variant. Groups never nest, so below the top level everything is an item. */
const adaptItems = (
  items: StaticNavigationItemProps[],
  traits: ServerTraits
): StaticNavigationItemProps[] =>
  items
    .filter((item) => !(traits.standaloneOrigin && item.federationOnly))
    .filter((item) => traits.originArchive || !item.requiresOriginArchive)
    .filter((item) => traits.archiveStaging || !item.requiresArchiveStaging)
    .map((item) =>
      traits.originPublicReads && item.publicWithOriginPublicReads
        ? { ...item, requiresLogin: false }
        : item
    )
    .map((item) =>
      'children' in item
        ? { ...item, children: adaptItems(item.children, traits) }
        : item
    )
    .filter((item) => !('children' in item) || item.children.length > 0);

/**
 * Whether a rail has an item whose visibility depends on what the origin
 * serves -- its exports (/origin_ui/exports), or whether the caller may stage
 * from its archival storage -- at any depth.
 */
const readsOriginState = (entries: NavigationEntry[] | undefined): boolean =>
  !!entries?.some((entry) =>
    isNavigationGroup(entry)
      ? entry.items.some(itemReadsOriginState)
      : itemReadsOriginState(entry)
  );

const itemReadsOriginState = (item: StaticNavigationItemProps): boolean =>
  !!item.allowedExportTypes ||
  !!item.requiresOriginArchive ||
  !!item.requiresArchiveStaging ||
  ('children' in item && item.children.some(itemReadsOriginState));

const Navigation = ({
  children,
  config,
  sharedPage,
}: {
  children: ReactNode;
  config?: NavigationEntry[];
  sharedPage?: boolean;
}) => {
  // Check either config or sharedPage is defined but not both
  if ((config && sharedPage) || (!config && !sharedPage)) {
    throw new Error('Either config xor sharedPage must be defined');
  }

  const { data: user, error: userError } = useSWR('getUser', getUser);
  const { data: serverInfo, error: serverInfoError } = useSWR(
    'getServerInfo',
    getServerInfo
  );
  const servers = serverInfo?.servers;
  const { service: lastService, resolved: lastServiceResolved } =
    useActiveService();

  // Server-wide pages (Settings, Groups, Users, Profile) belong to no module,
  // so they borrow the rail of the module the caller came from. Failing that --
  // a fresh tab opened straight onto one, or a remembered module this process
  // no longer runs -- the first module it does run. There used to be a
  // separate "shared" rail listing every module instead, which on a
  // multi-module server swapped the caller's familiar rail for an unrelated
  // one the moment they opened Settings.
  if (sharedPage) {
    const service =
      lastService && servers?.includes(lastService)
        ? lastService
        : servers?.[0];
    config = service ? NavigationConfig[service] : [];
  }

  // Computed from the rail actually shown rather than from `servers`, so a
  // shared page borrowing the cache rail doesn't fetch origin exports just
  // because the process also runs an origin. Decided by what the rail holds,
  // not by comparing it with NavigationConfig['origin']: a rail that a
  // server-component layout passes in arrives as a serialized copy, which no
  // comparison by identity recognises, and the rows that read the exports
  // would then never be offered.
  const showsOriginRail =
    !!servers?.includes('origin') && readsOriginState(config);

  // /origin_ui/exports is admin-gated server-side (it returns storage
  // credentials and registry edit-URL tokens), so non-admins would
  // 403 every time the navigation mounts. Skip the fetch entirely for
  // them. It is also origin-only: the nav items that branch on the
  // response are the origin rail's Globus Configurations and Archival
  // Storage (both admin-only; see allowedRoles in app/navigation.tsx), so
  // on a director, registry, cache, or transfer server the request could
  // only ever fail -- and `resolved` below would hold the whole rail in
  // skeleton while it did.
  const { data: exports, error: exportsError } = useSWR(
    user?.role === 'admin' && showsOriginRail ? 'getDataExport' : null,
    getExportData,
    { errorRetryCount: 0 }
  );

  // Whether a signed-in user who is not an admin may stage from this origin's
  // archival storage, which decides if the rail offers them their Archival
  // Storage page. The user API's usage answers 404 on an origin with no
  // archival storage and 403 to a user who may not stage there, so only a
  // success offers the page. The page reads the same key, so it finds the
  // answer already fetched.
  const asksArchiveStaging = user?.role === 'user' && showsOriginRail;
  const { data: myArchiveUsage, error: myArchiveUsageError } = useSWR(
    asksArchiveStaging ? 'MyArchive.getUsage' : null,
    MyArchiveService.getUsage,
    { shouldRetryOnError: false }
  );

  // Whether a caller who has not signed in has anything to browse on this
  // origin, which decides if the rail offers them the Object Browser. Asked of
  // the origin's own exports endpoint, and only for such a caller on a server
  // that runs an origin: a signed-in caller is offered it regardless. Keyed on
  // `servers` rather than showsOriginRail, which holds only for a rail with
  // rows that read the admin-only exports.
  const asksPublicReads =
    user?.authenticated === false && !!servers?.includes('origin');
  const { data: originPublicReads, error: originPublicReadsError } = useSWR(
    asksPublicReads ? 'OriginExport.hasPublicReads' : null,
    OriginExportService.hasPublicReads,
    { errorRetryCount: 0 }
  );

  // Everything the visibility rules consult arrives over the network, so until
  // all of it has landed the navigation cannot know which destinations belong
  // to this caller. It holds a placeholder for that window rather than
  // guessing and correcting itself a beat later: a rail that renders eagerly
  // and then drops the rows this caller may not have moves the remaining
  // targets out from under the pointer just as they looked settled.
  //
  // Resolved, not merely finished loading -- an errored fetch has still
  // answered the question, and the rules read an unknown as "not admitted".
  // The exports request is the reason this can't be a single isLoading flag:
  // its key only becomes non-null once /whoami has named an admin and
  // /servers has named an origin, so a fetch-state reading of it is
  // momentarily "idle" before it is "loading", and the rail would flash its
  // full list in between. The wait applies only where the fetch does: an
  // admin on a rail other than the origin's has nothing to wait for.
  //
  // A shared page also waits for the remembered module, which is read from
  // session storage after mount; without that it would draw the fallback
  // module's rail and then swap to the right one.
  const resolved =
    (user !== undefined || userError !== undefined) &&
    (serverInfo !== undefined || serverInfoError !== undefined) &&
    (!sharedPage || lastServiceResolved) &&
    (user?.role !== 'admin' ||
      !showsOriginRail ||
      exports !== undefined ||
      exportsError !== undefined) &&
    (!asksPublicReads ||
      originPublicReads !== undefined ||
      originPublicReadsError !== undefined) &&
    (!asksArchiveStaging ||
      myArchiveUsage !== undefined ||
      myArchiveUsageError !== undefined);

  // Adapt the rail to this server (see adaptToServer). Doing it here rather
  // than inside each NavigationItem keeps the Sidebar and AppBar renderers in
  // agreement.
  if (serverInfo) {
    config = adaptToServer(config, {
      standaloneOrigin: serverInfo.standaloneOrigin,
      originPublicReads: !!originPublicReads,
      originArchive: !!exports?.exports?.some((e) => !!e.archive),
      archiveStaging: myArchiveUsage !== undefined,
    });
  }

  return (
    <NavigationShellProvider>
      <Box id={'navigation'}>
        <Box
          id={'header'}
          sx={{
            flexDirection: { xs: 'column', md: 'row' },
            width: '100%',
          }}
        >
          <Box
            sx={{
              display: { xs: 'none', md: 'block' },
            }}
          >
            <Sidebar
              authenticated={user?.authenticated}
              exportType={exports?.type}
              role={user?.role}
              scopes={user?.scopes}
              config={config as NavigationEntry[]}
              pending={!resolved}
            />
          </Box>
          <Box
            sx={{
              display: { xs: 'block', md: 'none' },
            }}
          >
            <AppBar
              authenticated={user?.authenticated}
              exportType={exports?.type}
              role={user?.role}
              scopes={user?.scopes}
              config={config as NavigationEntry[]}
              pending={!resolved}
            />
          </Box>
          {children}
        </Box>
      </Box>
    </NavigationShellProvider>
  );
};

export { Navigation };
