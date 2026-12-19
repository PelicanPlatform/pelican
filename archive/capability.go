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

package archive

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// A stage request's capabilities are secrets that by themselves authorize
// acting on that one request, so that managing a request does not need the
// submitter's identity.  They are presented as bearer tokens.
//
//   - A manage capability allows reading, cancelling, releasing and deleting
//     the request.  The origin mints it when the request is submitted.
//   - A status capability allows only reading.  Anyone holding the manage
//     capability derives it, offline, with StatusCapability.
//
// Neither can add files or lengthen pins, so a capability can only ever
// reduce what a request costs.

const (
	capabilityPrefix = "pelican-stage-v1."
	// ManageCapabilityPrefix begins every manage capability.
	ManageCapabilityPrefix = capabilityPrefix + "manage."
	// StatusCapabilityPrefix begins every status capability.
	StatusCapabilityPrefix = capabilityPrefix + "status."
)

// CapabilityKind says what a capability allows.
type CapabilityKind int

const (
	// CapabilityNone is not a capability.
	CapabilityNone CapabilityKind = iota
	CapabilityManage
	CapabilityStatus
)

// ErrNotManageCapability is returned when deriving a status capability from
// something that is not a manage capability.
var ErrNotManageCapability = errors.New("not a stage request manage capability")

// NewManageCapability mints a manage capability: 256 random bits.
func NewManageCapability() (string, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	return ManageCapabilityPrefix + base64.RawURLEncoding.EncodeToString(secret[:]), nil
}

// StatusCapability derives the status capability of a manage capability:
// HMAC-SHA256 keyed by the manage capability, over "status".
func StatusCapability(manage string) (string, error) {
	if ClassifyCapability(manage) != CapabilityManage {
		return "", ErrNotManageCapability
	}
	mac := hmac.New(sha256.New, []byte(manage))
	mac.Write([]byte("status"))
	return StatusCapabilityPrefix + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// ClassifyCapability says whether a bearer token is a capability, and which.
// Anything else -- a JWT, say -- is CapabilityNone.
func ClassifyCapability(token string) CapabilityKind {
	switch {
	case strings.HasPrefix(token, ManageCapabilityPrefix) && len(token) > len(ManageCapabilityPrefix):
		return CapabilityManage
	case strings.HasPrefix(token, StatusCapabilityPrefix) && len(token) > len(StatusCapabilityPrefix):
		return CapabilityStatus
	}
	return CapabilityNone
}

// HashCapability is what the origin stores in place of a capability.  The
// capabilities carry 256 bits of entropy, so an unsalted hash is enough to
// keep a database leak from yielding usable secrets.
func HashCapability(capability string) string {
	sum := sha256.Sum256([]byte(capability))
	return hex.EncodeToString(sum[:])
}
