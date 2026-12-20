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

// Privileged integration tests that verify real user switching via setfsuid/setfsgid.
// These tests require:
//   - Linux (setfsuid is Linux-specific)
//   - CAP_SETUID and CAP_SETGID capabilities
//   - Test users: alice, bob (present in the Pelican dev container)

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/identity"
	"github.com/pelicanplatform/pelican/test_utils"
)

// ctxForUser builds a context with userInfo for the given user.  Token
// groups are not set: they do not affect the filesystem identity.
func ctxForUser(username string) context.Context {
	return setUserInfo(context.Background(), &userInfo{User: username})
}

// TestPrivileged_UserSwitching exercises real setfsuid/setfsgid-based user
// switching against the OS filesystem and verifies resulting ownership.
func TestPrivileged_UserSwitching(t *testing.T) {
	test_utils.SkipUnlessPrivileged(t)
	test_utils.SkipUnlessTestUsers(t, "alice", "bob")

	aliceInfo, err := user.Lookup("alice")
	require.NoError(t, err)

	tmpDir, err := os.MkdirTemp("", "pelican-multiuser-test-*")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(tmpDir) })
	// Make the dir world-traversable so switched UIDs can access it.
	require.NoError(t, os.Chmod(tmpDir, 0777))

	mfs := buildMultiuserFS(t, tmpDir, identity.NewLookup(), 0)

	t.Run("OwnershipVerification", func(t *testing.T) {
		tests := []struct {
			name string
			user string
			op   string // "mkdir" or "file"
			path string
			perm os.FileMode
		}{
			{"AliceMkdir", "alice", "mkdir", "/alice-dir", 0755},
			{"BobMkdir", "bob", "mkdir", "/bob-dir", 0755},
			{"AliceFile", "alice", "file", "/alice-file.txt", 0644},
			{"BobFile", "bob", "file", "/bob-file.txt", 0644},
			{"NobodyFile", "nobody", "file", "/nobody-file.txt", 0644},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				test_utils.SkipUnlessTestUsers(t, tc.user)
				userInfo, err := user.Lookup(tc.user)
				require.NoError(t, err)

				ctx := ctxForUser(tc.user)
				switch tc.op {
				case "mkdir":
					require.NoError(t, mfs.Mkdir(ctx, tc.path, tc.perm))
				case "file":
					f, err := mfs.OpenFile(ctx, tc.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, tc.perm)
					require.NoError(t, err)
					_, err = f.Write([]byte("hello from " + tc.user))
					require.NoError(t, err)
					require.NoError(t, f.Close())
				}

				uid, gid := test_utils.FileOwner(t, filepath.Join(tmpDir, tc.path[1:]))
				assert.Equal(t, userInfo.Uid, uidStr(uid), "%s should be owned by %s", tc.path, tc.user)
				assert.Equal(t, userInfo.Gid, uidStr(gid), "%s should have %s's group", tc.path, tc.user)
			})
		}
	})

	t.Run("PrimaryGIDRegardlessOfTokenGroups", func(t *testing.T) {
		// Files must be owned by the user's primary group whether the
		// token has no groups claim (previously the root group), names a
		// local group such as root, or names a group that does not exist
		// locally (previously denied).
		for name, groups := range map[string][]string{
			"none":        nil,
			"root":        {"root"},
			"nonexistent": {"/no-such-local-group"},
		} {
			ctx := setUserInfo(context.Background(), &userInfo{User: "alice", Groups: groups})
			file := "alice-groups-" + name + ".txt"
			f, err := mfs.OpenFile(ctx, "/"+file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
			require.NoError(t, err, "groups claim %q", name)
			_, err = f.Write([]byte("groups claim " + name))
			require.NoError(t, err)
			require.NoError(t, f.Close())
			dir := "alice-groups-" + name + "-dir"
			require.NoError(t, mfs.Mkdir(ctx, "/"+dir, 0755))

			for _, p := range []string{file, dir} {
				uid, gid := test_utils.FileOwner(t, filepath.Join(tmpDir, p))
				assert.Equal(t, aliceInfo.Uid, uidStr(uid), "%s should be owned by alice", p)
				assert.Equal(t, aliceInfo.Gid, uidStr(gid), "%s should have alice's primary group", p)
				assert.NotEqual(t, uint32(0), gid, "%s must not be owned by the root group", p)
			}
		}
	})

	t.Run("ReadBackFile", func(t *testing.T) {
		// Alice writes, then reads her own file
		ctxAlice := ctxForUser("alice")

		f, err := mfs.OpenFile(ctxAlice, "/alice-read.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		require.NoError(t, err)
		_, err = f.Write([]byte("round-trip"))
		require.NoError(t, err)
		require.NoError(t, f.Close())

		f, err = mfs.OpenFile(ctxAlice, "/alice-read.txt", os.O_RDONLY, 0)
		require.NoError(t, err)
		data, err := io.ReadAll(f)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		assert.Equal(t, "round-trip", string(data))
	})

	t.Run("StatReturnsCorrectInfo", func(t *testing.T) {
		ctxBob := ctxForUser("bob")

		require.NoError(t, mfs.Mkdir(ctxBob, "/bob-stat-dir", 0750))

		info, err := mfs.Stat(ctxBob, "/bob-stat-dir")
		require.NoError(t, err)
		assert.True(t, info.IsDir())
		assert.Equal(t, "bob-stat-dir", info.Name())
	})

	t.Run("ListDirectory", func(t *testing.T) {
		ctxAlice := ctxForUser("alice")

		require.NoError(t, mfs.Mkdir(ctxAlice, "/alice-list-dir", 0755))

		// Create two files inside the directory
		for _, name := range []string{"one.txt", "two.txt"} {
			f, err := mfs.OpenFile(ctxAlice, "/alice-list-dir/"+name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
			require.NoError(t, err)
			require.NoError(t, f.Close())
		}

		// Open the directory and read entries
		dir, err := mfs.OpenFile(ctxAlice, "/alice-list-dir", os.O_RDONLY, 0)
		require.NoError(t, err)
		entries, err := dir.Readdir(-1)
		require.NoError(t, err)
		require.NoError(t, dir.Close())

		names := make(map[string]bool)
		for _, e := range entries {
			names[e.Name()] = true
		}
		assert.True(t, names["one.txt"], "should list one.txt")
		assert.True(t, names["two.txt"], "should list two.txt")

		// Verify ownership of files inside the directory
		for _, name := range []string{"one.txt", "two.txt"} {
			uid, gid := test_utils.FileOwner(t, filepath.Join(tmpDir, "alice-list-dir", name))
			assert.Equal(t, aliceInfo.Uid, uidStr(uid), "%s should be owned by alice", name)
			assert.Equal(t, aliceInfo.Gid, uidStr(gid))
		}
	})

	t.Run("RenamePreservesOwnership", func(t *testing.T) {
		ctxAlice := ctxForUser("alice")

		f, err := mfs.OpenFile(ctxAlice, "/alice-rename-src.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		require.NoError(t, err)
		require.NoError(t, f.Close())

		require.NoError(t, mfs.Rename(ctxAlice, "/alice-rename-src.txt", "/alice-rename-dst.txt"))

		// Ownership shouldn't change after rename
		uid, gid := test_utils.FileOwner(t, filepath.Join(tmpDir, "alice-rename-dst.txt"))
		assert.Equal(t, aliceInfo.Uid, uidStr(uid))
		assert.Equal(t, aliceInfo.Gid, uidStr(gid))
	})

	t.Run("RemoveAll", func(t *testing.T) {
		ctxBob := ctxForUser("bob")

		require.NoError(t, mfs.Mkdir(ctxBob, "/bob-rm-dir", 0755))
		f, err := mfs.OpenFile(ctxBob, "/bob-rm-dir/child.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		require.NoError(t, err)
		require.NoError(t, f.Close())

		require.NoError(t, mfs.RemoveAll(ctxBob, "/bob-rm-dir"))

		_, err = os.Stat(filepath.Join(tmpDir, "bob-rm-dir"))
		assert.True(t, os.IsNotExist(err), "directory should be removed")
	})

	t.Run("CrossUserIsolation", func(t *testing.T) {
		// Alice creates a private file; bob should not be able to
		// read it when permissions are restrictive.
		ctxAlice := ctxForUser("alice")
		ctxBob := ctxForUser("bob")

		require.NoError(t, mfs.Mkdir(ctxAlice, "/alice-private", 0700))
		f, err := mfs.OpenFile(ctxAlice, "/alice-private/secret.txt", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		require.NoError(t, err)
		_, err = f.Write([]byte("secret"))
		require.NoError(t, err)
		require.NoError(t, f.Close())

		// Bob should get a permission error trying to open alice's file
		_, err = mfs.OpenFile(ctxBob, "/alice-private/secret.txt", os.O_RDONLY, 0)
		assert.True(t, os.IsPermission(err), "bob should not be able to read alice's private file, got: %v", err)
	})

}

// uidStr converts a uint32 UID/GID to the string form returned by os/user.
func uidStr(id uint32) string {
	return fmt.Sprintf("%d", id)
}

// TestPrivileged_SecondaryGroups verifies that the multiuser filesystem
// correctly sets supplementary groups so that group-based access to files
// works for users who belong to a secondary group.
//
// Prerequisites (in addition to those of TestPrivileged_UserSwitching):
//   - A shared group "pelican_shared" that alice belongs to as a secondary group.
//
// The test creates the group and membership if they don't exist, skipping
// if it cannot.
func TestPrivileged_SecondaryGroups(t *testing.T) {
	test_utils.SkipUnlessPrivileged(t)
	test_utils.SkipUnlessTestUsers(t, "alice", "bob")

	aliceInfo, err := user.Lookup("alice")
	require.NoError(t, err)
	bobInfo, err := user.Lookup("bob")
	require.NoError(t, err)

	// The shared group and membership are set up in the Dockerfile.
	// Skip the test if they're not present.
	sharedGroup := requireSharedGroup(t, "pelican_shared", "alice")

	tmpDir, err := os.MkdirTemp("", "pelican-secondary-groups-test-*")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(tmpDir) })
	require.NoError(t, os.Chmod(tmpDir, 0777))

	mfs := buildMultiuserFS(t, tmpDir, identity.NewLookup(), 0)

	t.Run("SecondaryGroupWrite", func(t *testing.T) {
		// A directory owned by bob:pelican_shared with group-write.  Alice
		// should be able to write to it because she's in pelican_shared as
		// a secondary group.  The directory is set up as root: bob is not
		// in pelican_shared, and a token's groups claim cannot select the
		// filesystem group (see TokenGroupsIgnored below).
		bobUID, err := strconv.ParseUint(bobInfo.Uid, 10, 32)
		require.NoError(t, err)
		sharedDir := filepath.Join(tmpDir, "shared-dir")
		require.NoError(t, os.Mkdir(sharedDir, 0770))
		require.NoError(t, os.Chmod(sharedDir, 0770))
		require.NoError(t, os.Chown(sharedDir, int(bobUID), int(sharedGroup.GID)))

		// Alice writes into the shared directory.  This requires her
		// supplementary groups to include pelican_shared's GID.
		ctxAlice := ctxForUser("alice")
		f, err := mfs.OpenFile(ctxAlice, "/shared-dir/alice-via-secondary.txt",
			os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0664)
		require.NoError(t, err, "alice should be able to write via secondary group")
		_, err = f.Write([]byte("secondary group access"))
		require.NoError(t, err)
		require.NoError(t, f.Close())

		uid, _ := test_utils.FileOwner(t, filepath.Join(tmpDir, "shared-dir", "alice-via-secondary.txt"))
		assert.Equal(t, aliceInfo.Uid, uidStr(uid), "file should be owned by alice")
	})

	t.Run("TokenGroupsIgnored", func(t *testing.T) {
		// Bob's token claims pelican_shared, a local group he is not in.
		// The claim names the issuer's groups, not local ones, so it must
		// not change bob's filesystem GID.
		ctxBob := setUserInfo(context.Background(), &userInfo{User: "bob", Groups: []string{"pelican_shared", "root"}})
		require.NoError(t, mfs.Mkdir(ctxBob, "/bob-token-groups", 0770))
		uid, gid := test_utils.FileOwner(t, filepath.Join(tmpDir, "bob-token-groups"))
		assert.Equal(t, bobInfo.Uid, uidStr(uid))
		assert.Equal(t, bobInfo.Gid, uidStr(gid), "token groups must not select the filesystem group")
	})

	t.Run("SecondaryGroupClearedForOtherUser", func(t *testing.T) {
		// Bob is NOT in pelican_shared (only alice is).  Bob should NOT be
		// able to write to a directory that is group-writable by
		// pelican_shared but not world-writable.

		// Create a directory as root that is owned by root:pelican_shared
		// with mode 0770, so only pelican_shared members can write.
		dirPath := filepath.Join(tmpDir, "shared-only")
		require.NoError(t, os.Mkdir(dirPath, 0770))
		require.NoError(t, os.Chmod(dirPath, 0770))
		require.NoError(t, os.Chown(dirPath, 0, int(sharedGroup.GID)))

		ctxBob := ctxForUser("bob")
		_, err := mfs.OpenFile(ctxBob, "/shared-only/bob-attempt.txt",
			os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		assert.True(t, os.IsPermission(err),
			"bob should NOT be able to write to pelican_shared-only dir, got: %v", err)

		// Alice CAN write (she's in pelican_shared).
		ctxAlice := ctxForUser("alice")
		f, err := mfs.OpenFile(ctxAlice, "/shared-only/alice-ok.txt",
			os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		require.NoError(t, err, "alice should be able to write via secondary group")
		require.NoError(t, f.Close())
	})

	t.Run("GroupsRestoredAfterOperation", func(t *testing.T) {
		// Verify that secondary groups are properly restored after
		// an operation (the server process shouldn't retain the
		// user's supplementary groups).
		ctxAlice := ctxForUser("alice")

		f, err := mfs.OpenFile(ctxAlice, "/restore-test.txt",
			os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
		require.NoError(t, err)
		require.NoError(t, f.Close())

		// After the operation, the current thread's groups should
		// be back to the process default (not alice's groups).
		// We verify by checking getgroups on a locked thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		currentGroups, err := threadGetgroups()
		require.NoError(t, err)

		// The server process (root) should not have alice's
		// pelican_shared group in its supplementary list after the
		// operation completes.
		for _, gid := range currentGroups {
			assert.NotEqual(t, sharedGroup.GID, gid,
				"server process should not retain alice's secondary group %d", sharedGroup.GID)
		}
	})
}

// sharedGroupInfo holds resolved info about the shared test group.
type sharedGroupInfo struct {
	Name string
	GID  uint32
}

// TestPrivileged_Umask exercises the umask configuration parameter by
// creating directories and files with different umask values and verifying
// the resulting permissions.
func TestPrivileged_Umask(t *testing.T) {
	test_utils.SkipUnlessPrivileged(t)
	test_utils.SkipUnlessTestUsers(t, "alice")

	tests := []struct {
		name     string
		umask    int
		dirPerm  os.FileMode
		wantDir  os.FileMode
		filePerm os.FileMode
		wantFile os.FileMode
	}{
		{"UmaskZeroPreservesPermissions", 0, 0770, 0770, 0664, 0664},
		{"UmaskMasksPermissions", 0022, 0770, 0750, 0666, 0644},
		{"RestrictiveUmask", 0077, 0777, 0700, 0666, 0600},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir, err := os.MkdirTemp("", "pelican-umask-test-*")
			require.NoError(t, err)
			t.Cleanup(func() { os.RemoveAll(tmpDir) })
			require.NoError(t, os.Chmod(tmpDir, 0777))

			mfs := buildMultiuserFS(t, tmpDir, identity.NewLookup(), tc.umask)
			ctxAlice := ctxForUser("alice")

			require.NoError(t, mfs.Mkdir(ctxAlice, "/test-dir", tc.dirPerm))
			info, err := os.Stat(filepath.Join(tmpDir, "test-dir"))
			require.NoError(t, err)
			assert.Equal(t, tc.wantDir, info.Mode().Perm(),
				"umask=%04o should mask dir perm %04o to %04o", tc.umask, tc.dirPerm, tc.wantDir)

			f, err := mfs.OpenFile(ctxAlice, "/test-file", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, tc.filePerm)
			require.NoError(t, err)
			require.NoError(t, f.Close())
			info, err = os.Stat(filepath.Join(tmpDir, "test-file"))
			require.NoError(t, err)
			assert.Equal(t, tc.wantFile, info.Mode().Perm(),
				"umask=%04o should mask file perm %04o to %04o", tc.umask, tc.filePerm, tc.wantFile)
		})
	}
}

// requireSharedGroup checks that the named group exists and that member
// belongs to it.  It skips the test if either condition is not met.
// Group setup is expected to happen in the Dockerfile, not at test time.
func requireSharedGroup(t *testing.T, groupname, member string) sharedGroupInfo {
	t.Helper()

	grp, err := user.LookupGroup(groupname)
	if err != nil {
		t.Skipf("shared group %q not found (set up in Dockerfile): %v", groupname, err)
	}

	var gid uint32
	_, err = fmt.Sscanf(grp.Gid, "%d", &gid)
	require.NoError(t, err)

	// Verify the member is actually in the group.
	u, err := user.Lookup(member)
	require.NoError(t, err)
	groupIDs, err := u.GroupIds()
	require.NoError(t, err)

	found := false
	for _, gidStr := range groupIDs {
		if gidStr == grp.Gid {
			found = true
			break
		}
	}
	if !found {
		t.Skipf("user %q is not in group %q (set up in Dockerfile)", member, groupname)
	}

	return sharedGroupInfo{Name: groupname, GID: gid}
}
