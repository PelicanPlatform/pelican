//go:build linux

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

package origin_serve

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/webdav"

	"github.com/pelicanplatform/pelican/identity"
	"github.com/pelicanplatform/pelican/test_utils"
)

// testLookup is a mock identity.Lookup for testing.
type testLookup struct {
	users   map[string]uint32
	primary map[string]uint32 // username -> primary GID
}

func newTestLookup() *testLookup {
	return &testLookup{
		users:   map[string]uint32{"root": 0, "nobody": 65534, "noprimary": 1500},
		primary: map[string]uint32{"root": 0, "nobody": 65534},
	}
}

func (t *testLookup) UidForUser(username string) (uint32, error) {
	if uid, ok := t.users[username]; ok {
		return uid, nil
	}
	return 0, fmt.Errorf("user %q not found", username)
}

func (t *testLookup) PrimaryGidForUser(username string) (uint32, error) {
	if gid, ok := t.primary[username]; ok {
		return gid, nil
	}
	return 0, fmt.Errorf("primary group for user %q not found", username)
}

func (t *testLookup) SecondaryGidsForUser(_ string) ([]uint32, error) {
	return nil, nil
}

// Compile-time interface checks
var _ webdav.FileSystem = (*multiuserFileSystem)(nil)
var _ identity.Lookup = (*testLookup)(nil)

// buildMultiuserFS creates a multiuserFileSystem for testing.
// If root is non-empty, an OS-backed afero filesystem is created at that path;
// otherwise the inner filesystem is nil (sufficient for resolveIdentity tests).
func buildMultiuserFS(t *testing.T, root string, lookup identity.Lookup, umask int) *multiuserFileSystem {
	t.Helper()
	var inner webdav.FileSystem
	if root != "" {
		osFs := afero.NewOsFs()
		baseFs := afero.NewBasePathFs(osFs, root)
		inner = newAferoFileSystem(baseFs, "", nil)
	}
	fs, err := newMultiuserFileSystem(context.Background(), inner, lookup, umask)
	require.NoError(t, err)
	return fs.(*multiuserFileSystem)
}

func TestMultiuserFileSystem_ResolveIdentity(t *testing.T) {
	mfs := buildMultiuserFS(t, "", newTestLookup(), 0)

	t.Run("NoUserInfo", func(t *testing.T) {
		ctx := context.Background()
		_, err := mfs.resolveIdentity(ctx)
		require.Error(t, err, "should error when no user info in context")
	})

	t.Run("RootUser", func(t *testing.T) {
		ctx := setUserInfo(context.Background(), &userInfo{User: "root", Groups: []string{"root"}})
		id, err := mfs.resolveIdentity(ctx)
		require.NoError(t, err)
		assert.Equal(t, uint32(0), id.UID)
		assert.Equal(t, uint32(0), id.GID)
	})

	t.Run("NobodyUser", func(t *testing.T) {
		ctx := setUserInfo(context.Background(), &userInfo{User: "nobody", Groups: []string{"nogroup"}})
		id, err := mfs.resolveIdentity(ctx)
		require.NoError(t, err)
		assert.Equal(t, uint32(65534), id.UID)
		assert.Equal(t, uint32(65534), id.GID)
	})

	t.Run("UnknownUser", func(t *testing.T) {
		ctx := setUserInfo(context.Background(), &userInfo{User: "unknown_user", Groups: []string{"unknown_group"}})
		_, err := mfs.resolveIdentity(ctx)
		require.Error(t, err, "should error when user cannot be resolved")
	})

	t.Run("EmptyUser", func(t *testing.T) {
		ctx := setUserInfo(context.Background(), &userInfo{User: "", Groups: nil})
		_, err := mfs.resolveIdentity(ctx)
		require.Error(t, err, "should error when user is empty")
	})
}

// fakeAccountDB is an identity.LookupStrategy backed by fixed tables.  It is
// wrapped in a real identity.CachedLookup so the tests below exercise the
// production Origin.MultiuserMinID checks without needing privilege.
type fakeAccountDB struct {
	users  map[string]*identity.UserInfo
	groups map[string]uint32
}

func (f *fakeAccountDB) LookupUser(_ context.Context, username string) (*identity.UserInfo, error) {
	if info, ok := f.users[username]; ok {
		return info, nil
	}
	return nil, &identity.ErrUserNotFound{Username: username}
}

func (f *fakeAccountDB) LookupGroup(_ context.Context, groupname string) (uint32, error) {
	if gid, ok := f.groups[groupname]; ok {
		return gid, nil
	}
	return 0, &identity.ErrGroupNotFound{Groupname: groupname}
}

func (f *fakeAccountDB) LookupSecondaryGroups(_ context.Context, _ string) ([]uint32, error) {
	return nil, nil
}

func (f *fakeAccountDB) Name() string { return "fake" }

// TestMultiuserFileSystem_ResolveIdentity_PrimaryGID checks that the
// filesystem GID is always the mapped user's primary group from the account
// database, as in the XRootD multiuser plugin.  It must never be GID 0 by
// default, and a token's groups claim (which names the issuer's groups) must
// not be able to select a local group.
func TestMultiuserFileSystem_ResolveIdentity_PrimaryGID(t *testing.T) {
	db := &fakeAccountDB{
		users: map[string]*identity.UserInfo{
			"alice":   {UID: 1500, GID: 1600, Username: "alice"},
			"bob":     {UID: 1700, GID: 1800, Username: "bob"},
			"rootgrp": {UID: 1501, GID: 0, Username: "rootgrp"},
			"wheel":   {UID: 1502, GID: 10, Username: "wheel"},
		},
		groups: map[string]uint32{"physics": 2000, "bob": 1800, "root": 0, "wheel": 10},
	}
	mfs := buildMultiuserFS(t, "", identity.NewCachedLookup(db, identity.WithMinID(1000)), -1)

	t.Run("NoTokenGroupsUsesPrimaryGID", func(t *testing.T) {
		for _, groups := range [][]string{nil, {}} {
			ctx := setUserInfo(context.Background(), &userInfo{User: "alice", Groups: groups})
			id, err := mfs.resolveIdentity(ctx)
			require.NoError(t, err)
			assert.Equal(t, uint32(1500), id.UID)
			assert.Equal(t, uint32(1600), id.GID, "no token groups should yield the primary GID, not 0")
		}
	})

	t.Run("TokenGroupsDoNotSelectLocalGroup", func(t *testing.T) {
		// Each of these names a real local group: one alice is not
		// associated with, another user's group, and system groups that
		// would otherwise be rejected by the minimum-ID guard.
		for _, group := range []string{"physics", "bob", "root", "wheel"} {
			t.Run(group, func(t *testing.T) {
				ctx := setUserInfo(context.Background(), &userInfo{User: "alice", Groups: []string{group, "physics"}})
				id, err := mfs.resolveIdentity(ctx)
				require.NoError(t, err)
				assert.Equal(t, uint32(1600), id.GID, "token group %q must not change the filesystem GID", group)
			})
		}
	})

	t.Run("NonexistentTokenGroupDoesNotDeny", func(t *testing.T) {
		ctx := setUserInfo(context.Background(), &userInfo{User: "alice", Groups: []string{"/cms/no-such-local-group"}})
		id, err := mfs.resolveIdentity(ctx)
		require.NoError(t, err)
		assert.Equal(t, uint32(1500), id.UID)
		assert.Equal(t, uint32(1600), id.GID)
	})

	for _, user := range []string{"rootgrp", "wheel"} {
		t.Run("PrimaryGIDBelowMinIDDenied_"+user, func(t *testing.T) {
			// A token group naming an acceptable local group must not
			// rescue a user whose own primary GID is below the minimum.
			for _, groups := range [][]string{nil, {"physics"}} {
				ctx := setUserInfo(context.Background(), &userInfo{User: user, Groups: groups})
				_, err := mfs.resolveIdentity(ctx)
				require.Error(t, err)
				var belowMin *identity.ErrBelowMinID
				require.ErrorAs(t, err, &belowMin)
				assert.Equal(t, user, belowMin.Name)
			}
		})
	}

	t.Run("OperationsDeniedWhenPrimaryGIDBelowMinID", func(t *testing.T) {
		// Each filesystem entry point must refuse before touching the
		// (nil) inner filesystem; reaching it would panic.
		ctx := setUserInfo(context.Background(), &userInfo{User: "rootgrp"})
		assert.Error(t, mfs.Mkdir(ctx, "/d", 0755))
		_, err := mfs.OpenFile(ctx, "/f", os.O_CREATE|os.O_WRONLY, 0644)
		assert.Error(t, err)
		assert.Error(t, mfs.RemoveAll(ctx, "/f"))
		assert.Error(t, mfs.Rename(ctx, "/f", "/g"))
		_, err = mfs.Stat(ctx, "/f")
		assert.Error(t, err)
	})
}

func TestMultiuserFileSystem_ResolveIdentity_UnresolvablePrimaryGroupDenied(t *testing.T) {
	// "noprimary" has a UID but the lookup cannot produce a primary GID.
	// The request must be denied rather than run as GID 0.
	mfs := buildMultiuserFS(t, "", newTestLookup(), -1)
	ctx := setUserInfo(context.Background(), &userInfo{User: "noprimary"})
	id, err := mfs.resolveIdentity(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "primary GID")
	assert.Equal(t, uint32(0), id.UID)
	assert.Equal(t, uint32(0), id.GID)

	_, err = mfs.OpenFile(ctx, "/f", os.O_CREATE|os.O_WRONLY, 0644)
	assert.Error(t, err)
}

func TestMultiuserFileSystem_BasicOperations(t *testing.T) {
	// This test verifies that multiuserFileSystem correctly delegates to the
	// inner webdav.FileSystem. When running as root, it uses a real non-root
	// user (nobody) to exercise setfsuid/setfsgid and verify file ownership.
	// Otherwise, it falls back to a mock lookup as root (no-op identity switch)
	// to verify basic delegation.

	// Create the temp directory directly under /tmp so an unprivileged user
	// can traverse to it without needing to chmod arbitrary parent dirs
	// (t.TempDir() nests arbitrarily deep on some platforms).
	tmpDir, err := os.MkdirTemp("/tmp", "pelican-multiuser-test-*")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(tmpDir) })

	var (
		lookup      identity.Lookup
		ctx         context.Context
		verifyOwner func(t *testing.T, relPath string)
	)

	if os.Getuid() == 0 {
		nobodyUser, err := user.Lookup("nobody")
		if err != nil {
			t.Skip("nobody user not found")
		}
		nobodyGrp, err := user.LookupGroupId(nobodyUser.Gid)
		if err != nil {
			t.Skipf("cannot resolve group for nobody (gid %s): %v", nobodyUser.Gid, err)
		}
		expectedUID, err := strconv.ParseUint(nobodyUser.Uid, 10, 32)
		require.NoError(t, err)
		expectedGID, err := strconv.ParseUint(nobodyUser.Gid, 10, 32)
		require.NoError(t, err)

		// Give nobody ownership so it can create/rename/remove entries.
		require.NoError(t, os.Chown(tmpDir, int(expectedUID), int(expectedGID)))

		lookup = identity.NewLookup()
		ctx = setUserInfo(context.Background(), &userInfo{User: "nobody", Groups: []string{nobodyGrp.Name}})
		verifyOwner = func(t *testing.T, relPath string) {
			t.Helper()
			uid, gid := test_utils.FileOwner(t, filepath.Join(tmpDir, relPath))
			assert.Equal(t, uint32(expectedUID), uid, "%s should be owned by nobody", relPath)
			assert.Equal(t, uint32(expectedGID), gid, "%s should have nobody's group", relPath)
		}
	} else {
		lookup = newTestLookup()
		ctx = setUserInfo(context.Background(), &userInfo{User: "root", Groups: []string{"root"}})
		verifyOwner = func(*testing.T, string) {} // no-op without privilege
	}

	mfs := buildMultiuserFS(t, tmpDir, lookup, 0)

	// Mkdir
	err = mfs.Mkdir(ctx, "/testdir", 0755)
	require.NoError(t, err)
	verifyOwner(t, "testdir")

	// Stat
	info, err := mfs.Stat(ctx, "/testdir")
	require.NoError(t, err)
	assert.True(t, info.IsDir())

	// OpenFile (create)
	f, err := mfs.OpenFile(ctx, "/testfile.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	require.NoError(t, err)
	_, err = f.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, f.Close())
	verifyOwner(t, "testfile.txt")

	// OpenFile (read)
	f, err = mfs.OpenFile(ctx, "/testfile.txt", os.O_RDONLY, 0)
	require.NoError(t, err)
	buf := make([]byte, 5)
	n, err := f.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, "hello", string(buf))
	require.NoError(t, f.Close())

	// Rename
	err = mfs.Rename(ctx, "/testfile.txt", "/renamed.txt")
	require.NoError(t, err)

	// Verify old path is gone
	_, err = mfs.Stat(ctx, "/testfile.txt")
	assert.True(t, os.IsNotExist(err))

	// Verify new path exists and ownership is preserved
	_, err = mfs.Stat(ctx, "/renamed.txt")
	require.NoError(t, err)
	verifyOwner(t, "renamed.txt")

	// RemoveAll
	err = mfs.RemoveAll(ctx, "/renamed.txt")
	require.NoError(t, err)
	_, err = mfs.Stat(ctx, "/renamed.txt")
	assert.True(t, os.IsNotExist(err))

	err = mfs.RemoveAll(ctx, "/testdir")
	require.NoError(t, err)
}

func TestRunAsUser_ErrorPropagation(t *testing.T) {
	// Verify that when the callback returns an error, runAsUser propagates it
	// AND restores the original FS identity. We switch to a non-root UID so
	// a broken implementation that never switches would be caught.
	test_utils.SkipUnlessPrivileged(t)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	expectedErr := fmt.Errorf("test error")
	_, err := runAsUser(uint32(65534), uint32(65534), nil, func() (string, error) {
		return "", expectedErr
	})
	assert.Equal(t, expectedErr, err)

	// Verify UID was restored to root (0) despite the error.
	curUid, _, _ := syscall.Syscall(syscall.SYS_SETFSUID, 0, 0, 0)
	syscall.Syscall(syscall.SYS_SETFSUID, curUid, 0, 0) //nolint:errcheck
	assert.Equal(t, uintptr(0), curUid, "FS UID should be restored after runAsUser error")
}

func TestMultiuserFileSystem_ConcurrentAccess(t *testing.T) {
	// Verify that concurrent goroutines can use multiuserFileSystem
	// without interfering with each other's identity resolution.
	// Since context flows per-call, there's no shared state to conflict.
	mfs := buildMultiuserFS(t, "", newTestLookup(), 0)

	var wg sync.WaitGroup
	const numGoroutines = 20

	for i := range numGoroutines {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			userName := "root"
			if idx%2 == 0 {
				userName = "nobody"
			}
			ctx := setUserInfo(context.Background(), &userInfo{User: userName, Groups: []string{"root"}})

			id, err := mfs.resolveIdentity(ctx)
			require.NoError(t, err)

			if idx%2 == 0 {
				assert.Equal(t, uint32(65534), id.UID, "goroutine %d expected nobody UID", idx)
			} else {
				assert.Equal(t, uint32(0), id.UID, "goroutine %d expected root UID", idx)
			}
		}(i)
	}

	wg.Wait()
}
