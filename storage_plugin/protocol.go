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
// The package deliberately depends on nothing else in Pelican but the leaf
// package archive, which holds the archive vocabulary and the Tape REST wire
// types, so a plugin built with it does not pull in the server's
// configuration machinery.
package storage_plugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

	// MaxDelegationSize bounds the JSON body of a delegation response.  It
	// leaves room for a chunk map of a few thousand signed URLs.
	MaxDelegationSize = 1 << 20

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
// It takes one of two forms.  With URL, the target holds the object as is:
// the origin sends a GET to URL with Header added, plus its own
// "Range: bytes=N-", so the target must serve any byte range of the object.
// With Chunks, the object is stored in pieces, and the origin maps each read
// onto the piece that holds it (see DelegatedChunk).
//
// The origin reuses a delegation for every range it reads through the same
// open file until Expires passes or the target refuses it, after which it
// asks the plugin again.
//
// The point of delegating is to keep the plugin out of the data path: the
// bytes travel from the storage service through the origin to the client
// without crossing the Unix socket.
type DelegatedRead struct {
	// URL is the absolute https URL to GET.  Exactly one of URL and Chunks
	// must be set.
	URL string `json:"url,omitempty"`
	// Chunks lists, in order, the pieces that make up the object.
	Chunks []DelegatedChunk `json:"chunks,omitempty"`
	// Header holds request headers to send with every GET, such as a
	// signature or a credential the storage service requires.
	Header map[string]string `json:"header,omitempty"`
	// Expires, when set, is the time after which the URLs or headers are no
	// longer valid and the origin must ask the plugin for a new delegation.
	Expires time.Time `json:"expires,omitzero"`
}

// DelegatedChunk is one piece of a chunked object: the object's bytes
// [Offset, Offset+Length) are the target's bytes [Start, Start+Length).
//
// The chunks of a delegation must cover the object exactly, in order: the
// first starts at offset 0, each starts where the one before it ends, and
// the last ends at the object's size.  The origin checks this against the
// size the plugin lists for the object before using any of them.
//
// To read object byte N from a chunk, the origin sends
// "Range: bytes=S-E" with S = Start + (N - Offset) and E = Start + Length - 1,
// and stops after the chunk's last byte even if the target sends more.  So a
// target may hold several chunks, or other data around one.  Chunks must be
// plain byte ranges of the object: a compressed or encrypted chunk cannot be
// mapped this way and must be streamed instead.
type DelegatedChunk struct {
	// Offset is where the chunk begins in the object.
	Offset int64 `json:"offset"`
	// Length is the chunk's size in bytes; it must be positive.
	Length int64 `json:"length"`
	// URL is the absolute https URL that holds the chunk.
	URL string `json:"url"`
	// Start is where the chunk begins in the target.
	Start int64 `json:"start,omitempty"`
	// Header holds request headers for this chunk only.  They are added to
	// the delegation's Header, replacing any of the same name.
	Header map[string]string `json:"header,omitempty"`
}

// Size returns the size of the object a chunked delegation covers, or -1
// for a delegation with a single URL.  Call it only on a valid delegation.
func (d *DelegatedRead) Size() int64 {
	if len(d.Chunks) == 0 {
		return -1
	}
	last := d.Chunks[len(d.Chunks)-1]
	return last.Offset + last.Length
}

// Validate reports whether d is usable by an origin.  It cannot know the
// object's size, so the origin also checks that a chunked delegation's Size
// matches it.
func (d *DelegatedRead) Validate() error {
	if d == nil {
		return errors.New("empty delegation")
	}
	if err := validateHeaders(d.Header); err != nil {
		return err
	}
	switch {
	case d.URL != "" && len(d.Chunks) > 0:
		return errors.New("delegation sets both url and chunks")
	case d.URL != "":
		return validateTargetURL(d.URL)
	case len(d.Chunks) == 0:
		return errors.New("delegation sets neither url nor chunks")
	}
	var next int64
	for i, c := range d.Chunks {
		if c.Offset != next {
			return fmt.Errorf("delegation chunk %d starts at object offset %d, where %d was expected", i, c.Offset, next)
		}
		if c.Length <= 0 {
			return fmt.Errorf("delegation chunk %d has length %d", i, c.Length)
		}
		if c.Start < 0 {
			return fmt.Errorf("delegation chunk %d has negative start %d", i, c.Start)
		}
		if c.Offset > math.MaxInt64-c.Length || c.Start > math.MaxInt64-c.Length {
			return fmt.Errorf("delegation chunk %d overflows", i)
		}
		if err := validateTargetURL(c.URL); err != nil {
			return fmt.Errorf("delegation chunk %d: %w", i, err)
		}
		if err := validateHeaders(c.Header); err != nil {
			return fmt.Errorf("delegation chunk %d: %w", i, err)
		}
		next = c.Offset + c.Length
	}
	return nil
}

func validateTargetURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("delegation URL does not parse: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("delegation URL must be an absolute https URL, got scheme %q and host %q", u.Scheme, u.Host)
	}
	return nil
}

func validateHeaders(h map[string]string) error {
	for k, v := range h {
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
