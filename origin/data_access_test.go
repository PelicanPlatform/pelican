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
package origin

import (
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
)

func TestPathGrantsAccess(t *testing.T) {
	readWrite := server_structs.Capabilities{Reads: true, Writes: true}
	row := func(name, namespace string, canRead, canWrite bool) DataAccessRes {
		return DataAccessRes{Name: name, Namespace: namespace, CanRead: canRead, CanWrite: canWrite}
	}
	tests := []struct {
		name         string
		capabilities server_structs.Capabilities
		scopes       []string
		want         []DataAccessRes
	}{
		{"read", readWrite, []string{"storage.read:/alice"}, []DataAccessRes{row("alice", "/data/alice", true, false)}},
		{"create and modify are one write", readWrite, []string{"storage.create:/alice", "storage.modify:/alice"},
			[]DataAccessRes{row("alice", "/data/alice", false, true)}},
		{"the whole export", readWrite, []string{"storage.read:/"}, []DataAccessRes{row("data", "/data", true, false)}},
		{"a grant covers the paths below it", readWrite, []string{"storage.read:/", "storage.modify:/alice"},
			[]DataAccessRes{row("data", "/data", true, false), row("alice", "/data/alice", true, true)}},
		{"a grant covers whole path elements only", readWrite, []string{"storage.read:/ali", "storage.modify:/alice"},
			[]DataAccessRes{row("ali", "/data/ali", true, false), row("alice", "/data/alice", false, true)}},
		{"collection scopes grant no data", readWrite, []string{"collection.read:/", "openid"}, nil},
		{"a more specific export decides its own paths", readWrite, []string{"storage.read:/nested/alice"}, nil},
		{"the export allows no writes", server_structs.Capabilities{Reads: true}, []string{"storage.modify:/alice"}, nil},
		{"the export allows public reads", server_structs.Capabilities{PublicReads: true, Writes: true}, []string{"storage.modify:/alice"},
			[]DataAccessRes{row("alice", "/data/alice", true, true)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			export := server_utils.OriginExport{FederationPrefix: "/data", Capabilities: tc.capabilities}
			exports := []server_utils.OriginExport{export, {FederationPrefix: "/data/nested", Capabilities: readWrite}}
			var grants pathGrants
			grants.add(export.FederationPrefix, tc.scopes)
			assert.Equal(t, tc.want, grants.access(export, exports))
		})
	}
}

// A template path whose user or group name needs escaping is not listed: the
// token for it matches no object path.
func TestGrantsForEscapedNames(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&database.Collection{}, &database.CollectionACL{}, &database.Group{},
		&database.GroupMember{}, &database.User{}))
	oldDB := database.ServerDatabase
	database.ServerDatabase = db
	t.Cleanup(func() { database.ServerDatabase = oldDB })

	export := server_utils.OriginExport{
		FederationPrefix: "/data",
		AuthorizationTemplates: []interface{}{
			map[string]interface{}{"prefix": "/home/$USER", "actions": []string{"read"}},
			map[string]interface{}{"prefix": "/groups/$GROUP", "actions": []string{"read"}},
		},
	}
	grants, err := grantsFor(export, "alice", "", []string{"/physics", "chem"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/data/home/alice", "/data/groups/chem"}, grants.read)

	grants, err = grantsFor(export, "alice b", "", nil)
	require.NoError(t, err)
	assert.Empty(t, grants.read)
}

// The stage action of an authorization template grants storage.stage, which
// the archive's user API reads, and stagePaths answers as a token with those
// scopes would.
func TestGrantsForStage(t *testing.T) {
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&database.Collection{}, &database.CollectionACL{}, &database.Group{},
		&database.GroupMember{}, &database.User{}))
	oldDB := database.ServerDatabase
	database.ServerDatabase = db
	t.Cleanup(func() { database.ServerDatabase = oldDB })

	export := server_utils.OriginExport{
		FederationPrefix: "/tape",
		AuthorizationTemplates: []interface{}{
			map[string]interface{}{"prefix": "/home/$USER", "actions": []string{"read", "stage"}},
			map[string]interface{}{"prefix": "/shared", "actions": []string{"read"}},
		},
	}
	grants, err := grantsFor(export, "alice", "", nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"/tape/home/alice"}, grants.stage)

	staged := stagePaths(grants.stage)
	assert.True(t, staged.Stages("/tape/home/alice/run1/a.dat"))
	assert.False(t, staged.Stages("/tape/home/alicia/a.dat"))
	assert.False(t, staged.Stages("/tape/shared/a.dat"), "reading is not staging")
	assert.True(t, staged.StagesWithin("/tape"), "a grant inside an export is staging within it")
	assert.True(t, staged.StagesWithin("/tape/home/alice/run1"), "a grant covering a path is staging within it")
	assert.False(t, staged.StagesWithin("/glacier"))
}

func TestWithCollections(t *testing.T) {
	access := []DataAccessRes{
		{Name: "b", Namespace: "/data/b", CanRead: true},
		{Name: "a", Namespace: "/data/a", CanRead: true},
	}
	first := ListCollectionRes{ID: "1", Name: "First", Namespace: "/data/b/"}
	second := ListCollectionRes{ID: "2", Name: "Second", Namespace: "/data/b"}
	other := ListCollectionRes{ID: "3", Name: "No access", Namespace: "/data/c"}

	assert.Equal(t, []DataAccessRes{
		{Name: "a", Namespace: "/data/a", CanRead: true},
		{ListCollectionRes: &first, Name: "First", Namespace: "/data/b", CanRead: true},
		{ListCollectionRes: &second, Name: "Second", Namespace: "/data/b", CanRead: true},
	}, withCollections(access, []ListCollectionRes{first, second, other}))
}
