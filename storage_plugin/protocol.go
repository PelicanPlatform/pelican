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

// Package storage_plugin is the contract between a Pelican origin and an
// out-of-process storage plugin, plus helpers for writing a plugin in Go.
//
// A storage plugin is an HTTP/1.1 WebDAV server listening on a Unix socket.
// The origin authorizes every client request itself and then forwards it,
// so the plugin sees only requests the origin has already allowed, with paths
// relative to the plugin's own namespace.  docs/storage-plugin-design.md
// describes the protocol in full; this file holds the pieces both sides must
// agree on.
//
// The package deliberately depends on nothing else in Pelican, so a plugin
// built with it does not pull in the server's configuration machinery.
package storage_plugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// ListenFDEnv names the environment variable through which an origin
	// that starts its plugin tells it which inherited file descriptor is the
	// listening socket to serve on.
	//
	// The name avoids the PELICAN_ prefix on purpose: Pelican reads every
	// PELICAN_* variable as a configuration key.
	ListenFDEnv = "STORAGE_PLUGIN_LISTEN_FD"

	// HeaderDelegateAccept is sent by the origin on a GET to say it can
	// fetch the object's bytes itself if the plugin replies with a
	// delegation.  A request without it must be answered with the bytes.
	HeaderDelegateAccept = "X-Pelican-Delegate-Accept"

	// HeaderDelegate marks a response whose body is a DelegatedRead
	// rather than the object's contents.
	HeaderDelegate = "X-Pelican-Delegate"

	// DelegateVersion is the value of both delegation headers for the
	// version of DelegatedRead defined here.
	DelegateVersion = "1"

	// MaxDelegationSize bounds the JSON body of a delegation response.
	MaxDelegationSize = 64 * 1024

	// HeaderFDAccept is sent by the origin on a GET to say it can take the
	// object as a file descriptor passed over the plugin's socket.  The
	// origin sends it only on a connection that carries that one request,
	// so a descriptor cannot be matched to the wrong response.
	HeaderFDAccept = "X-Pelican-Fd-Accept"

	// HeaderFD marks a response that passes a file descriptor instead of
	// carrying the object in its body.
	HeaderFD = "X-Pelican-Fd"

	// HeaderFDLength gives, for a descriptor that is a pipe or socket, the
	// number of bytes it will carry, starting at the requested offset.
	HeaderFDLength = "X-Pelican-Fd-Length"

	// FDVersion is the value of HeaderFDAccept and HeaderFD for the
	// descriptor-passing protocol defined here.
	FDVersion = "1"
)

// DelegatedRead tells the origin where to fetch an object's bytes itself,
// instead of having the plugin stream them.
//
// The origin issues a GET to URL with Header added, plus its own Range
// header, so the target must serve any byte range of the object.  The origin
// reuses a delegation for every range it reads through the same open file
// until Expires passes or the target refuses it, after which it asks the
// plugin again.
//
// The point of delegating is to keep the plugin out of the data path: the
// bytes travel from the storage service through the origin to the client
// without crossing the Unix socket.
type DelegatedRead struct {
	// URL is the absolute https URL to GET.
	URL string `json:"url"`
	// Header holds request headers to send with the GET, such as a signature
	// or a credential the storage service requires.
	Header map[string]string `json:"header,omitempty"`
	// Expires, when set, is the time after which URL or Header are no longer
	// valid and the origin must ask the plugin for a new delegation.
	Expires time.Time `json:"expires,omitzero"`
}

// Validate reports whether d is usable by an origin.
func (d *DelegatedRead) Validate() error {
	if d == nil {
		return errors.New("empty delegation")
	}
	u, err := url.Parse(d.URL)
	if err != nil {
		return fmt.Errorf("delegation URL does not parse: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("delegation URL must be an absolute https URL, got scheme %q and host %q", u.Scheme, u.Host)
	}
	for k, v := range d.Header {
		if k == "" || strings.ContainsAny(k, "\r\n:") || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("delegation header %q is malformed", k)
		}
		if strings.EqualFold(k, "Range") || strings.EqualFold(k, "Host") {
			return fmt.Errorf("delegation may not set the %s header", k)
		}
	}
	return nil
}

// WriteDelegatedRead answers a GET with a delegation.  Call it only when the
// request carried HeaderDelegateAccept with DelegateVersion.
func WriteDelegatedRead(w http.ResponseWriter, d *DelegatedRead) error {
	if err := d.Validate(); err != nil {
		return err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if len(body) > MaxDelegationSize {
		return fmt.Errorf("delegation is %d bytes, over the %d-byte limit", len(body), MaxDelegationSize)
	}
	w.Header().Set(HeaderDelegate, DelegateVersion)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(body)
	return err
}

// AcceptsDelegation reports whether r came from an origin that can act on a
// delegation.
func AcceptsDelegation(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Header.Get(HeaderDelegateAccept) == DelegateVersion
}

// IsDelegation reports whether resp carries a delegation rather than data.
func IsDelegation(resp *http.Response) bool {
	return resp.Header.Get(HeaderDelegate) == DelegateVersion
}

// AcceptsFD reports whether r came from an origin that can take the object
// as a file descriptor.
func AcceptsFD(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Header.Get(HeaderFDAccept) == FDVersion
}

// IsFD reports whether resp passed a file descriptor rather than data.
func IsFD(resp *http.Response) bool {
	return resp.Header.Get(HeaderFD) == FDVersion
}

// ParseRangeStart returns N from a "bytes=N-" Range header, the only form the
// origin sends, or 0 when the header is absent.
func ParseRangeStart(r *http.Request) (int64, error) {
	v := r.Header.Get("Range")
	if v == "" {
		return 0, nil
	}
	spec, ok := strings.CutPrefix(v, "bytes=")
	if !ok || !strings.HasSuffix(spec, "-") {
		return 0, fmt.Errorf("unsupported Range %q; expected bytes=N-", v)
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(spec, "-"), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("unsupported Range %q; expected bytes=N-", v)
	}
	return n, nil
}
