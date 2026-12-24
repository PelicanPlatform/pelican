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

package config

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	stderrors "errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pkg/errors"
)

// A TLS key pin is the SHA-256 digest of a certificate's DER-encoded
// SubjectPublicKeyInfo. Its text form is "sha256/" followed by the digest in
// standard, padded base64, the same value HPKP's pin-sha256 carried.
type TLSKeyPin [sha256.Size]byte

const tlsKeyPinPrefix = "sha256/"

// TLSKeyPinOf returns the pin of cert's public key.
func TLSKeyPinOf(cert *x509.Certificate) TLSKeyPin {
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

// String renders the pin as "sha256/<base64>".
func (p TLSKeyPin) String() string {
	return tlsKeyPinPrefix + base64.StdEncoding.EncodeToString(p[:])
}

// ParseTLSKeyPin parses a pin in its "sha256/<base64>" form.
func ParseTLSKeyPin(s string) (pin TLSKeyPin, err error) {
	b64, ok := strings.CutPrefix(s, tlsKeyPinPrefix)
	if !ok {
		return pin, errors.Errorf("pin %q does not start with %q", s, tlsKeyPinPrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return pin, errors.Errorf("pin %q is not valid base64", s)
	}
	if len(raw) != len(pin) {
		return pin, errors.Errorf("pin %q holds %d bytes, not the %d of a SHA-256 digest", s, len(raw), len(pin))
	}
	copy(pin[:], raw)
	return pin, nil
}

// TLSKeyPins maps a server's "host:port" to the keys it may present. Hosts are
// lowercase; IPv6 addresses are bracketed, as in a URL.
type TLSKeyPins map[string][]TLSKeyPin

// ParseTLSKeyPins parses pin entries. Each entry is
//
//	<host>:<port>=<pin>[,<pin>...]
//
// and a string may hold several entries separated by ";". Whitespace around
// entries, hosts and pins is ignored. A host may be given more than one pin
// (to roll a key over) in one entry or in several.
//
// An entry that does not parse is skipped, whole, and the others are kept:
// pins only ever add trust, so a skipped entry leaves its host verified as
// usual. The error, if not nil, describes every skipped entry.
func ParseTLSKeyPins(entries ...string) (TLSKeyPins, error) {
	pins := TLSKeyPins{}
	var errs []error
	for _, s := range entries {
		for _, entry := range strings.Split(s, ";") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			key, entryPins, err := parseTLSKeyPinEntry(entry)
			if err != nil {
				errs = append(errs, errors.Wrapf(err, "pin entry %q", entry))
				continue
			}
			pins[key] = append(pins[key], entryPins...)
		}
	}
	return pins, stderrors.Join(errs...)
}

// parseTLSKeyPinEntry parses one "<host>:<port>=<pin>[,<pin>...]" entry.
func parseTLSKeyPinEntry(entry string) (key string, pins []TLSKeyPin, err error) {
	hostPort, pinList, ok := strings.Cut(entry, "=")
	if !ok {
		return "", nil, errors.New("not <host>:<port>=<pin>")
	}
	if key, err = canonicalHostPort(strings.TrimSpace(hostPort)); err != nil {
		return "", nil, err
	}
	for _, pinStr := range strings.Split(pinList, ",") {
		pin, err := ParseTLSKeyPin(strings.TrimSpace(pinStr))
		if err != nil {
			return "", nil, err
		}
		pins = append(pins, pin)
	}
	return key, pins, nil
}

// canonicalHostPort checks that s is "host:port" with a numeric port, and
// returns it with the host lowercased.
func canonicalHostPort(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", errors.Errorf("%q is not <host>:<port>", s)
	}
	if host == "" {
		return "", errors.Errorf("%q names no host", s)
	}
	if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
		return "", errors.Errorf("%q has no valid port", s)
	}
	return net.JoinHostPort(strings.ToLower(host), port), nil
}

// urlHostPort returns the "host:port" a request to u connects to.
func urlHostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

var (
	// The pins in force; nil until SetTLSKeyPins is called
	tlsKeyPins atomic.Pointer[TLSKeyPins]
)

// RouteTLSKeyPins makes t honor the pins given to SetTLSKeyPins. The
// transports this package hands out already do; a transport cloned from one
// of them does not until passed here. Call it once per transport, before the
// transport is used.
func RouteTLSKeyPins(t *http.Transport) {
	t.RegisterProtocol("https", newPinnedRouter(t))
}

// SetTLSKeyPins makes the client trust, for each "host:port" in pins, a
// server that presents one of the pinned keys, whether or not its certificate
// chain is valid in the WebPKI or has expired. The certificate must still be
// valid for the host. Connections to every other host and port are verified
// as before; so is any HTTPS request made through a transport cloned from the
// ones this package hands out, unless the clone is passed to RouteTLSKeyPins.
//
// The pins replace any set before. Pass nil to remove them.
func SetTLSKeyPins(pins TLSKeyPins) {
	if len(pins) == 0 {
		tlsKeyPins.Store(nil)
		return
	}
	copied := make(TLSKeyPins, len(pins))
	for k, v := range pins {
		copied[k] = append([]TLSKeyPin(nil), v...)
	}
	tlsKeyPins.Store(&copied)
}

// pinnedRouter sends HTTPS requests for pinned hosts to a transport of their
// own, which checks the pins in place of the WebPKI chain. It is registered
// for "https" on the transports this package builds and declines a request to
// any host and port without pins, which the transport then handles exactly as
// it would without the router.
type pinnedRouter struct {
	// A clone of the transport the router is registered on, made before
	// registration, so the per-host transports share its proxy, dialer and
	// TLS settings but not the router
	template *http.Transport

	mu sync.Mutex
	// Per "host:port" transports, and the pin set each was built for
	byHost map[string]pinnedTransport
}

type pinnedTransport struct {
	pins      *TLSKeyPins
	transport *http.Transport
}

func newPinnedRouter(t *http.Transport) *pinnedRouter {
	return &pinnedRouter{template: t.Clone(), byHost: map[string]pinnedTransport{}}
}

func (r *pinnedRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	pins := tlsKeyPins.Load()
	if pins == nil || req.URL == nil {
		return nil, http.ErrSkipAltProtocol
	}
	key := urlHostPort(req.URL)
	hostPins, ok := (*pins)[key]
	if !ok {
		return nil, http.ErrSkipAltProtocol
	}
	return r.transportFor(key, req.URL.Hostname(), pins, hostPins).RoundTrip(req)
}

func (r *pinnedRouter) transportFor(key, host string, pins *TLSKeyPins, hostPins []TLSKeyPin) *http.Transport {
	r.mu.Lock()
	defer r.mu.Unlock()
	if pt, ok := r.byHost[key]; ok {
		if pt.pins == pins {
			return pt.transport
		}
		// Built for pins since replaced; its pooled connections were
		// verified against those
		pt.transport.CloseIdleConnections()
	}
	t := r.template.Clone()
	// This transport carries requests for this host and port only
	t.TLSClientConfig = pinVerifiedTLSConfig(t.TLSClientConfig, host, hostPins)
	r.byHost[key] = pinnedTransport{pins: pins, transport: t}
	return t
}

// pinVerifiedTLSConfig returns a copy of base (which may be nil) that verifies
// the server by its pinned keys, with verifyPinnedConnection, in place of the
// chain check against the roots of trust.  The standard check is turned off
// only here, together with the check that replaces it.
func pinVerifiedTLSConfig(base *tls.Config, host string, hostPins []TLSKeyPin) *tls.Config {
	var tlsConfig *tls.Config
	if base != nil {
		tlsConfig = base.Clone()
	} else {
		tlsConfig = &tls.Config{}
	}
	tlsConfig.InsecureSkipVerify = true
	tlsConfig.VerifyPeerCertificate = nil
	tlsConfig.VerifyConnection = verifyPinnedConnection(host, hostPins)
	return tlsConfig
}

// verifyPinnedConnection accepts a server whose certificate is valid for host
// and whose chain holds a pinned key: the leaf's own, or that of a
// certificate the leaf chains up to by signature. Validity dates and the
// roots of trust are not consulted.
func verifyPinnedConnection(host string, pins []TLSKeyPin) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		certs := cs.PeerCertificates
		if len(certs) == 0 {
			return errors.Errorf("%s presented no certificate", host)
		}
		if err := certs[0].VerifyHostname(host); err != nil {
			return errors.Wrapf(err, "pinned server %s", host)
		}
		for i, cert := range certs {
			if !slices.Contains(pins, TLSKeyPinOf(cert)) {
				continue
			}
			// A pinned key above the leaf vouches for the leaf only through
			// the signatures between them
			for j := 0; j < i; j++ {
				if err := certs[j].CheckSignatureFrom(certs[j+1]); err != nil {
					return errors.Wrapf(err, "the certificate chain from %s does not lead to its pinned key", host)
				}
			}
			return nil
		}
		return errors.Errorf("no certificate presented by %s matches its pinned keys", host)
	}
}
