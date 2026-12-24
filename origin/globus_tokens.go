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
	"context"
	"time"

	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/oauth2"
)

// A Globus access token is refreshed once it is this close to expiring, so that
// a token file XRootD reads between two runs of the periodic refresh never holds
// an expired token.
const globusTokenEarlyExpiry = 10 * time.Minute

// newGlobusTokenSource returns the one source of a collection's access token of
// the given type.  Everything that needs the token -- the periodic refresh, the
// native globusv2 backends -- asks this source, which refreshes the token when
// it is about to expire.  There must be exactly one source per token: redeeming
// a refresh token may return a new one and invalidate the old, so two sources
// refreshing the same token would break each other.
//
// tok may carry only a refresh token, as it does when restored from the
// database; the first call to Token then redeems it.
func newGlobusTokenSource(cid string, tokenType GlobusTokenType, tok *oauth2.Token) oauth2.TokenSource {
	return oauth2.ReuseTokenSourceWithExpiry(tok, &globusTokenRefresher{
		cid:          cid,
		tokenType:    tokenType,
		refreshToken: tok.RefreshToken,
	}, globusTokenEarlyExpiry)
}

// globusTokenRefresher redeems a collection's refresh token for a new access
// token, and saves what it gets back: the access token to the token file and a
// rotated refresh token to the database, so that the next start of the origin
// can redeem it.  The oauth2.ReuseTokenSource wrapping it serializes calls.
type globusTokenRefresher struct {
	cid          string
	tokenType    GlobusTokenType
	refreshToken string
}

func (r *globusTokenRefresher) Token() (*oauth2.Token, error) {
	cfg, err := GetGlobusOAuthCfg()
	if err != nil {
		return nil, errors.Wrapf(err, "failed to refresh the Globus %s token of collection %s", r.tokenType, r.cid)
	}
	tok, err := cfg.TokenSource(context.Background(), &oauth2.Token{RefreshToken: r.refreshToken}).Token()
	if err != nil {
		return nil, errors.Wrapf(err, "failed to refresh the Globus %s token of collection %s", r.tokenType, r.cid)
	}

	// The old refresh token may no longer work, so the new token is returned
	// even if saving it fails: it is good until the origin restarts.
	if tok.RefreshToken != "" && tok.RefreshToken != r.refreshToken {
		r.refreshToken = tok.RefreshToken
		var update GlobusCollection
		switch r.tokenType {
		case TokenTypeCollection:
			update.RefreshToken = tok.RefreshToken
		case TokenTypeTransfer:
			update.TransferRefreshToken = tok.RefreshToken
		}
		if err := updateCollection(r.cid, &update); err != nil {
			log.Errorf("Failed to save the new Globus %s refresh token of collection %s; the collection must be activated again after the origin restarts: %v", r.tokenType, r.cid, err)
		}
	}
	if _, err := persistToken(r.cid, tok, r.tokenType); err != nil {
		log.Errorf("Failed to write the new Globus %s access token of collection %s: %v", r.tokenType, r.cid, err)
	}
	log.Debugf("Refreshed the Globus %s token of collection %s", r.tokenType, r.cid)
	return tok, nil
}

// globusCollectionTokens is the collection access token of one collection, for
// the native globusv2 backends.  It fails while the collection is not
// activated.
type globusCollectionTokens struct {
	cid string
}

func (s globusCollectionTokens) Token() (*oauth2.Token, error) {
	globusCollectionsMutex.RLock()
	var src oauth2.TokenSource
	if col, ok := globusCollections[s.cid]; ok && col.Status == GlobusActivated {
		src = col.tokens
	}
	globusCollectionsMutex.RUnlock()
	if src == nil {
		return nil, errors.Errorf("Globus collection %s is not activated", s.cid)
	}
	return src.Token()
}
