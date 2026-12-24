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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTLSKeyPins(t *testing.T) {
	pinA := TLSKeyPin{1}
	pinB := TLSKeyPin{2}

	t.Run("valid", func(t *testing.T) {
		pins, err := ParseTLSKeyPins(
			"Cache.Example.org:8443="+pinA.String()+" ; other.example.org:443 = "+pinA.String()+", "+pinB.String(),
			"[2001:DB8::1]:8443="+pinB.String()+";cache.example.org:8443="+pinB.String(),
			"",
		)
		require.NoError(t, err)
		assert.Equal(t, TLSKeyPins{
			"cache.example.org:8443": {pinA, pinB},
			"other.example.org:443":  {pinA, pinB},
			"[2001:db8::1]:8443":     {pinB},
		}, pins)
	})

	t.Run("round-trip", func(t *testing.T) {
		parsed, err := ParseTLSKeyPin(pinB.String())
		require.NoError(t, err)
		assert.Equal(t, pinB, parsed)
	})

	for _, bad := range []string{
		"cache.example.org=" + pinA.String(),
		"cache.example.org:0=" + pinA.String(),
		"cache.example.org:http=" + pinA.String(),
		":8443=" + pinA.String(),
		"cache.example.org:8443",
		"cache.example.org:8443=",
		"cache.example.org:8443=sha1/AAAA",
		"cache.example.org:8443=sha256/not-base64!",
		"cache.example.org:8443=sha256/AAAA",
		"cache.example.org:8443=" + pinA.String() + ",",
	} {
		t.Run("invalid/"+bad, func(t *testing.T) {
			pins, err := ParseTLSKeyPins(bad)
			assert.Error(t, err)
			assert.Empty(t, pins)
		})

		// A bad entry is skipped; the entries around it are kept
		t.Run("skipped/"+bad, func(t *testing.T) {
			pins, err := ParseTLSKeyPins("a.example.org:8443=" + pinA.String() + "; " + bad + "; b.example.org:8443=" + pinB.String())
			assert.Error(t, err)
			assert.Equal(t, TLSKeyPins{
				"a.example.org:8443": {pinA},
				"b.example.org:8443": {pinB},
			}, pins)
		})
	}

	t.Run("skipped/port-out-of-range", func(t *testing.T) {
		pins, err := ParseTLSKeyPins("local.invalid:99999=" + pinA.String() + "; 127.0.0.1:56772=" + pinB.String())
		assert.ErrorContains(t, err, "local.invalid:99999")
		assert.Equal(t, TLSKeyPins{"127.0.0.1:56772": {pinB}}, pins)
	})
}

// testCert is a key and certificate for a TLS test server
type testCert struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

// newTestCert makes a certificate for the given names, signed by parent (or
// by itself when parent is nil), valid until notAfter.
func newTestCert(t *testing.T, names []string, isCA bool, notAfter time.Time, parent *testCert) *testCert {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "pelican pin test"},
		NotBefore:             notAfter.Add(-48 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, name)
		}
	}
	signer, signerCert := key, tmpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCert{key: key, cert: cert, der: der}
}

// startTLSServer serves "ok" over TLS, presenting chain (leaf first).
func startTLSServer(t *testing.T, chain ...*testCert) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	tlsCert := tls.Certificate{PrivateKey: chain[0].key, Leaf: chain[0].cert}
	for _, c := range chain {
		tlsCert.Certificate = append(tlsCert.Certificate, c.der)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func hostPortOf(t *testing.T, rawURL string) string {
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	return u.Host
}

func pinsFor(t *testing.T, hostPort string, pins ...TLSKeyPin) TLSKeyPins {
	key, err := canonicalHostPort(hostPort)
	require.NoError(t, err)
	return TLSKeyPins{key: pins}
}

func get(client *http.Client, rawURL string) error {
	resp, err := client.Get(rawURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

func TestTLSKeyPins(t *testing.T) {
	ResetConfig()
	t.Cleanup(ResetConfig)

	future := time.Now().Add(24 * time.Hour)
	past := time.Now().Add(-24 * time.Hour)

	selfSigned := newTestCert(t, []string{"127.0.0.1"}, false, future, nil)
	expired := newTestCert(t, []string{"127.0.0.1"}, false, past, nil)
	wrongName := newTestCert(t, []string{"other.example.org"}, false, future, nil)
	ca := newTestCert(t, nil, true, past, nil)
	caSigned := newTestCert(t, []string{"127.0.0.1"}, false, future, ca)
	notCaSigned := newTestCert(t, []string{"127.0.0.1"}, false, future, nil)
	// Currently valid and right for the host, so an untrusted issuer is the
	// only reason to refuse it
	untrusted := newTestCert(t, []string{"127.0.0.1"}, false, future, nil)

	clients := map[string]*http.Client{
		"client":         GetClient(),
		"no-proxy":       GetClientNoProxy(),
		"basic":          GetBasicClient(),
		"no-redirect":    GetClientNoRedirect(),
		"transport-only": {Transport: GetTransport()},
	}

	t.Run("a-pinned-self-signed-server-is-trusted", func(t *testing.T) {
		srv := startTLSServer(t, selfSigned)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPinOf(selfSigned.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		for name, c := range clients {
			assert.NoError(t, get(c, srv.URL), name)
		}
	})

	t.Run("a-pinned-expired-server-is-trusted", func(t *testing.T) {
		srv := startTLSServer(t, expired)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPin{9}, TLSKeyPinOf(expired.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		assert.NoError(t, get(GetClient(), srv.URL))
	})

	t.Run("the-wrong-pin-fails", func(t *testing.T) {
		srv := startTLSServer(t, selfSigned)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPinOf(expired.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		err := get(GetClient(), srv.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matches its pinned keys")
	})

	t.Run("an-unpinned-server-is-verified-as-usual", func(t *testing.T) {
		pinned := startTLSServer(t, selfSigned)
		// The same certificate on another port of the same host
		unpinned := startTLSServer(t, selfSigned)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, pinned.URL), TLSKeyPinOf(selfSigned.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		for name, c := range clients {
			err := get(c, unpinned.URL)
			require.Error(t, err, name)
			var unknownAuthority x509.UnknownAuthorityError
			assert.ErrorAs(t, err, &unknownAuthority, name)
		}
		assert.NoError(t, get(GetClient(), pinned.URL))
	})

	t.Run("without-pins-nothing-changes", func(t *testing.T) {
		srv := startTLSServer(t, selfSigned)
		assert.Error(t, get(GetClient(), srv.URL))
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPinOf(selfSigned.cert)))
		assert.NoError(t, get(GetClient(), srv.URL))
		SetTLSKeyPins(nil)
		GetTransport().CloseIdleConnections()
		assert.Error(t, get(GetClient(), srv.URL))
	})

	t.Run("the-certificate-must-name-the-host", func(t *testing.T) {
		srv := startTLSServer(t, wrongName)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPinOf(wrongName.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		err := get(GetClient(), srv.URL)
		require.Error(t, err)
		var hostErr x509.HostnameError
		assert.ErrorAs(t, err, &hostErr)
	})

	t.Run("a-pinned-issuer-vouches-for-the-leaf-it-signed", func(t *testing.T) {
		srv := startTLSServer(t, caSigned, ca)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPinOf(ca.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		assert.NoError(t, get(GetClient(), srv.URL))
	})

	t.Run("a-pinned-issuer-does-not-vouch-for-a-leaf-it-did-not-sign", func(t *testing.T) {
		srv := startTLSServer(t, notCaSigned, ca)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPinOf(ca.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		err := get(GetClient(), srv.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not lead to its pinned key")
	})

	t.Run("a-clone-honors-pins-once-routed", func(t *testing.T) {
		srv := startTLSServer(t, selfSigned)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, srv.URL), TLSKeyPinOf(selfSigned.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		clone := GetTransport().Clone()
		assert.Error(t, get(&http.Client{Transport: clone}, srv.URL))
		routed := GetTransport().Clone()
		RouteTLSKeyPins(routed)
		assert.NoError(t, get(&http.Client{Transport: routed}, srv.URL))
	})

	t.Run("a-redirect-to-a-pinned-server-uses-the-pin", func(t *testing.T) {
		target := startTLSServer(t, selfSigned)
		redirector := httptest.NewServer(http.RedirectHandler(target.URL+"/object", http.StatusTemporaryRedirect))
		t.Cleanup(redirector.Close)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, target.URL), TLSKeyPinOf(selfSigned.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		assert.NoError(t, get(GetClient(), redirector.URL))
	})

	t.Run("a-redirect-from-a-pinned-server-is-verified-as-usual", func(t *testing.T) {
		unpinned := startTLSServer(t, untrusted)
		pinned := httptest.NewUnstartedServer(http.RedirectHandler(unpinned.URL+"/object", http.StatusTemporaryRedirect))
		pinned.Config.ErrorLog = log.New(io.Discard, "", 0)
		pinned.TLS = &tls.Config{Certificates: []tls.Certificate{{
			Certificate: [][]byte{selfSigned.der}, PrivateKey: selfSigned.key, Leaf: selfSigned.cert,
		}}}
		pinned.StartTLS()
		t.Cleanup(pinned.Close)
		SetTLSKeyPins(pinsFor(t, hostPortOf(t, pinned.URL), TLSKeyPinOf(selfSigned.cert), TLSKeyPinOf(untrusted.cert)))
		t.Cleanup(func() { SetTLSKeyPins(nil) })
		err := get(GetClient(), pinned.URL)
		require.Error(t, err)
		var unknownAuthority x509.UnknownAuthorityError
		assert.ErrorAs(t, err, &unknownAuthority, "the pins of one server must not reach another")
	})
}
