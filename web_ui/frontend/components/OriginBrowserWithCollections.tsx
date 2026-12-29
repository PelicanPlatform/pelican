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

import { useContext, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import useSWR from 'swr';
import {
  alpha,
  Box,
  Button,
  Card,
  CardActionArea,
  CardActions,
  CardContent,
  Chip,
  InputAdornment,
  Pagination,
  Skeleton,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import {
  ChevronRight,
  FolderOpen,
  FolderOutlined,
  Public,
  Search,
} from '@mui/icons-material';
import { usePelicanClient } from '@pelicanplatform/hooks';

import { AlertDispatchContext } from '@/components/AlertProvider';
import OriginObjectBrowser from '@/components/OriginObjectBrowser';
import { CollectionService, DataAccess, Me, MeService } from '@/helpers/api';
import { alertOnError } from '@/helpers/util';

/** Collections shown per page; past this many the list paginates. */
const PAGE_SIZE = 5;

interface OriginBrowserWithCollectionsProps {
  /**
   * List the collections and other paths the caller has been granted access to
   * beside the browser. Off for a visitor who has not signed in, who has none.
   */
  showCollections?: boolean;
  /** Passed to the browser; see OriginObjectBrowser. */
  autoLogin?: boolean;
}

/**
 * The origin's object browser, beside a list of the collections and other paths
 * the caller has been granted access to. Picking one opens it in the browser.
 */
const OriginBrowserWithCollections = ({
  showCollections = true,
  autoLogin,
}: OriginBrowserWithCollectionsProps) => (
  <OriginObjectBrowser
    autoLogin={autoLogin}
    aside={
      showCollections
        ? (originHost) => <CollectionsPanel originHost={originHost} />
        : undefined
    }
  />
);

/**
 * The paths this caller has been granted access to, the collections they own
 * first. Collections they can only manage, or can read only because the data
 * is public, are not listed. Past PAGE_SIZE of them the list paginates, with a
 * search box to narrow it down.
 *
 * It sits inside the browser's client context: it opens a collection by
 * pointing the browser at it, and marks as selected the collection the
 * browser is in now, however it got there.
 */
const CollectionsPanel = ({ originHost }: { originHost: string }) => {
  const dispatch = useContext(AlertDispatchContext);
  const { objectPath, setObjectUrl } = usePelicanClient();
  const onBrowse = (namespace: string) =>
    setObjectUrl(`pelican://${originHost}${namespace}`);

  const { data: me } = useSWR<Me | undefined>('me', () =>
    alertOnError(MeService.get, 'Failed to load your account', dispatch)
  );
  const { data: collections, isLoading } = useSWR<DataAccess[] | undefined>(
    'origin/data-access',
    () =>
      alertOnError(
        CollectionService.listDataAccess,
        'Failed to load collections',
        dispatch
      )
  );

  const sorted = useMemo(() => {
    if (!collections) return undefined;
    const owns = (c: DataAccess) => !!me && c.ownerId === me.id;
    return [...collections].sort(
      (a, b) =>
        Number(owns(b)) - Number(owns(a)) || a.name.localeCompare(b.name)
    );
  }, [collections, me]);

  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);

  // Searching only helps once the list is long enough to paginate.
  const searchable = (sorted?.length ?? 0) > PAGE_SIZE;
  const filtered = useMemo(() => {
    if (!sorted) return undefined;
    const q = query.trim().toLowerCase();
    if (!searchable || !q) return sorted;
    return sorted.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.namespace.toLowerCase().includes(q)
    );
  }, [sorted, query, searchable]);

  const pageCount = Math.max(1, Math.ceil((filtered?.length ?? 0) / PAGE_SIZE));
  // A new search starts from the first page; a shrinking list never strands
  // the caller on a page that no longer exists.
  useEffect(() => setPage(1), [query]);
  useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);

  const visible = filtered?.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  // The collection the browser is in: the deepest one containing its path,
  // so a collection nested in another wins over its parent.
  const selected = useMemo(() => {
    if (!objectPath || !collections) return undefined;
    return collections
      .map((c) => c.namespace)
      .filter(
        (ns) =>
          objectPath === ns ||
          objectPath.startsWith(ns.replace(/\/$/, '') + '/')
      )
      .sort((a, b) => b.length - a.length)[0];
  }, [objectPath, collections]);

  if (isLoading) {
    return (
      <Stack spacing={1.5}>
        <Skeleton variant={'rounded'} height={96} />
        <Skeleton variant={'rounded'} height={96} />
      </Stack>
    );
  }

  if (sorted === undefined || filtered === undefined || !visible) {
    // alertOnError has already raised the failure; say why the list is
    // empty rather than leaving a skeleton that never resolves.
    return (
      <Typography variant={'body2'} color={'text.secondary'}>
        Your collections could not be loaded.
      </Typography>
    );
  }

  if (sorted.length === 0) {
    return (
      <Typography variant={'body2'} color={'text.secondary'}>
        You don&apos;t have access to any collections yet. Collections that are
        shared with you will appear here.
      </Typography>
    );
  }

  return (
    <Box>
      {searchable && (
        <TextField
          size={'small'}
          fullWidth
          placeholder={'Search collections'}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          sx={{ mb: 1.5 }}
          slotProps={{
            htmlInput: { 'aria-label': 'Search collections' },
            input: {
              startAdornment: (
                <InputAdornment position={'start'}>
                  <Search fontSize={'small'} />
                </InputAdornment>
              ),
            },
          }}
        />
      )}
      {filtered.length === 0 ? (
        <Typography variant={'body2'} color={'text.secondary'}>
          No collections match &ldquo;{query.trim()}&rdquo;.
        </Typography>
      ) : (
        <Stack spacing={1.5}>
          {visible.map((c) => (
            <CollectionCard
              key={c.id ?? c.namespace}
              collection={c}
              owned={!!me && c.ownerId === me.id}
              selected={selected === c.namespace}
              onBrowse={() => onBrowse(c.namespace)}
            />
          ))}
        </Stack>
      )}
      {pageCount > 1 && (
        <Box display={'flex'} justifyContent={'center'} mt={1.5}>
          <Pagination
            size={'small'}
            count={pageCount}
            page={page}
            onChange={(_, p) => setPage(p)}
          />
        </Box>
      )}
      <Box mt={2}>
        <Link href={'/origin/collections/'}>
          <Typography variant={'body2'}>All collections</Typography>
        </Link>
      </Box>
    </Box>
  );
};

/**
 * One path. Clicking the card, or its Navigate button, opens it in the
 * browser; Details, for a collection the caller can read, goes to the
 * collection's own page.
 */
const CollectionCard = ({
  collection,
  owned,
  selected,
  onBrowse,
}: {
  collection: DataAccess;
  owned: boolean;
  selected: boolean;
  onBrowse: () => void;
}) => {
  const FolderIcon = selected ? FolderOpen : FolderOutlined;

  return (
    <Card
      variant={'outlined'}
      sx={(theme) => ({
        borderRadius: 2,
        transition: theme.transitions.create([
          'border-color',
          'background-color',
        ]),
        '&:hover': { borderColor: 'primary.light' },
        ...(selected && {
          borderColor: 'primary.main',
          bgcolor: alpha(theme.palette.primary.main, 0.06),
        }),
      })}
    >
      <CardActionArea
        onClick={onBrowse}
        aria-label={`Browse ${collection.name}`}
        aria-pressed={selected}
      >
        <CardContent sx={{ pb: 1 }}>
          <Box display={'flex'} alignItems={'center'} gap={1}>
            <FolderIcon fontSize={'small'} color={'primary'} />
            <Typography
              variant={'subtitle1'}
              fontWeight={600}
              noWrap
              flexGrow={1}
              minWidth={0}
            >
              {collection.name}
            </Typography>
            {owned && (
              <Chip
                size={'small'}
                variant={'outlined'}
                color={'primary'}
                label={'Owner'}
              />
            )}
            {collection.visibility === 'public' && (
              <Chip
                size={'small'}
                variant={'outlined'}
                icon={<Public />}
                label={'Public'}
              />
            )}
          </Box>
          <Typography
            variant={'caption'}
            component={'div'}
            color={'text.secondary'}
            fontFamily={'monospace'}
            noWrap
            title={collection.namespace}
            mt={0.5}
          >
            {collection.namespace}
          </Typography>
        </CardContent>
      </CardActionArea>
      <CardActions sx={{ pt: 0, justifyContent: 'space-between' }}>
        <Button
          size={'small'}
          variant={selected ? 'contained' : 'outlined'}
          startIcon={<FolderOpen />}
          onClick={onBrowse}
        >
          Navigate
        </Button>
        {collection.id && collection.canRead && (
          <Link
            href={`/origin/collections/edit/?id=${encodeURIComponent(collection.id)}`}
          >
            <Button size={'small'} endIcon={<ChevronRight />}>
              Details
            </Button>
          </Link>
        )}
      </CardActions>
    </Card>
  );
};

export default OriginBrowserWithCollections;
