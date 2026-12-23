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

package database

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The email column exists, starts empty, round-trips, and is not part of the
// API's view of a user until something decides who may see it.
func TestUserEmailColumn(t *testing.T) {
	db := setupCollectionTestDB(t)
	user, err := CreateUser(db, "dana", "dana-sub", "https://idp.example.test", CreatorSelf())
	require.NoError(t, err)

	got, err := GetUserByID(db, user.ID)
	require.NoError(t, err)
	assert.Empty(t, got.Email, "nothing writes the address yet")

	require.NoError(t, db.Model(&User{}).Where("id = ?", user.ID).Update("email", "dana@example.org").Error)
	got, err = GetUserByID(db, user.ID)
	require.NoError(t, err)
	assert.Equal(t, "dana@example.org", got.Email)

	out, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "dana@example.org")
}
