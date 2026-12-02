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

package registry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/database"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/registry/registry_client"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
)

func registryMockup(ctx context.Context, t *testing.T, testName string) *httptest.Server {
	tDir := t.TempDir()

	// Set up a server to use for testing
	gin.SetMode(gin.TestMode)
	engine := gin.Default()
	engine.Use(test_utils.FailOnSecondResponse(t))
	svr := httptest.NewServer(engine)

	fedInfo := pelican_url.FederationDiscovery{RegistryEndpoint: svr.URL}
	test_utils.MockFederationRoot(t, &fedInfo, nil)

	issuerTempDir := filepath.Join(tDir, testName)
	ikeyDir := filepath.Join(issuerTempDir, "issuer-keys")
	require.NoError(t, param.IssuerKeysDirectory.Set(ikeyDir))
	require.NoError(t, param.Server_DbLocation.Set(filepath.Join(issuerTempDir, "test.sql")))
	require.NoError(t, param.Server_WebPort.Set(8444))
	require.NoError(t, param.ConfigBase.Set(tDir))

	err := config.InitServer(ctx, server_structs.RegistryType)
	require.NoError(t, err)

	setupMockRegistryDB(t)

	// Configure registry
	RegisterRegistryAPI(engine.Group("/"))

	return svr
}

func getSortedKids(ctx context.Context, jsonStr string) ([]string, error) {
	set, err := jwk.Parse([]byte(jsonStr))
	if err != nil {
		return nil, err
	}
	var kids []string
	keysIter := set.Keys(ctx)
	for keysIter.Next(ctx) {
		key := keysIter.Pair().Value.(jwk.Key)

		kid, ok := key.Get("kid")
		if !ok {
			continue
		}
		kids = append(kids, kid.(string))
	}
	sort.Strings(kids)

	return kids, nil
}

func TestServeNamespaceRegistry(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		if r := recover(); r != nil {
			t.Errorf("Test panicked: %v", r)
		}

		cancel()
		assert.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})
	server_utils.ResetTestState()

	svr := registryMockup(ctx, t, "serveregistry")
	defer func() {
		err := database.ShutdownDB()
		assert.NoError(t, err)
		svr.CloseClientConnections()
		svr.Close()
	}()

	_, err := config.GetIssuerPublicJWKS()
	require.NoError(t, err)
	privKey, err := config.GetIssuerPrivateJWK()
	require.NoError(t, err)

	//Test functionality of registering a namespace (without identity)
	err = registry_client.NamespaceRegister(privKey, svr.URL+"/api/v1.0/registry", "", "/foo/bar", "mock_site_name")
	require.NoError(t, err)

	//Test we can list the namespace without an error
	t.Run("Test namespace list", func(t *testing.T) {
		//Set up a buffer to capture stdout
		var stdoutCapture string
		oldStdout := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w

		//List the namespaces
		err = registry_client.NamespaceList(svr.URL + "/api/v1.0/registry")
		require.NoError(t, err)
		w.Close()
		os.Stdout = oldStdout

		capturedOutput := make([]byte, 1024)
		n, _ := r.Read(capturedOutput)
		stdoutCapture = string(capturedOutput[:n])
		assert.Contains(t, stdoutCapture, `"prefix":"/foo/bar"`)
	})

	t.Run("Test register namespace with sitename", func(t *testing.T) {
		res, err := http.Get(svr.URL + "/api/v1.0/registry/foo/bar")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, res.StatusCode)
		data, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		ns := server_structs.Registration{}
		err = json.Unmarshal(data, &ns)
		require.NoError(t, err)
		assert.Equal(t, ns.AdminMetadata.SiteName, "mock_site_name")
	})

	t.Run("Test namespace delete", func(t *testing.T) {
		//Test functionality of namespace delete
		err = registry_client.NamespaceDelete(svr.URL+"/api/v1.0/registry/foo/bar", "/foo/bar")
		require.NoError(t, err)
		var stdoutCapture string
		oldStdout := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		err = registry_client.NamespaceGet(svr.URL + "/api/v1.0/registry")
		require.NoError(t, err)
		w.Close()
		os.Stdout = oldStdout

		capturedOutput := make([]byte, 1024)
		n, _ := r.Read(capturedOutput)
		stdoutCapture = string(capturedOutput[:n])
		assert.Equal(t, "[]\n", stdoutCapture)
	})
}

func TestNamespaceRegisteredPubKeyUpdate(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		if r := recover(); r != nil {
			t.Errorf("Test panicked: %v", r)
		}

		cancel()
		assert.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})
	server_utils.ResetTestState()

	svr := registryMockup(ctx, t, "pub-key-update")
	defer func() {
		err := database.ShutdownDB()
		assert.NoError(t, err)
		svr.CloseClientConnections()
		svr.Close()
	}()

	_, err := config.GetIssuerPublicJWKS()
	require.NoError(t, err)
	privKey, err := config.GetIssuerPrivateJWK()
	require.NoError(t, err)

	//Test functionality of registering a namespace (without identity)
	err = registry_client.NamespaceRegister(privKey, svr.URL+"/api/v1.0/registry", "", "/foo/bar", "mock_site_name")
	require.NoError(t, err)

	t.Run("test-registered-namespace-pubkey-update-with-new-active-key", func(t *testing.T) {
		// Imitate LaunchIssuerKeysDirRefresh function
		newKey, err := config.GeneratePEM(param.IssuerKeysDirectory.GetString())
		require.NoError(t, err)
		keysChange, err := config.RefreshKeys()
		require.True(t, keysChange)
		require.NoError(t, err)
		privKey2, err := config.GetIssuerPrivateJWK()
		require.NoError(t, err)
		require.NotEqual(t, privKey.KeyID(), newKey.KeyID())
		assert.Equal(t, privKey.KeyID(), privKey2.KeyID())
		err = registry_client.NamespacesPubKeyUpdate(privKey2, []string{"/foo/bar"}, "mock_site_name", svr.URL+"/api/v1.0/registry/updateNamespacesPubKey")
		require.NoError(t, err)
	})

	t.Run("test-namespace-pubkey-update-using-new-key-with-previous-registered-key", func(t *testing.T) {
		// The origin currently holds two private keys (privKey, privKey2), whose
		// corresponding public keys are registered in the registry database.
		tempDir := filepath.Join(t.TempDir(), "somewhere")
		privKeyX, err := config.GeneratePEM(tempDir)
		require.NoError(t, err)
		allkeys := config.GetIssuerPrivateKeys()
		require.Len(t, allkeys, 2)

		// Even though privKeyX is not in the origin's IssuerKeysDirectory, NamespacesPubKeyUpdate should succeed.
		// This is because the origin holds (privKey, privKey2), satisfying the requirement of having at least one previously registered key
		err = registry_client.NamespacesPubKeyUpdate(privKeyX, []string{"/foo/bar"}, "mock_site_name", svr.URL+"/api/v1.0/registry/updateNamespacesPubKey")
		require.NoError(t, err)
	})

	t.Run("test-namespace-pubkey-update-with-unregistered-key", func(t *testing.T) {
		// Delete all private keys previously added to disk and memory
		config.ResetIssuerPrivateKeys()
		issuerKeysDir := param.IssuerKeysDirectory.GetString()
		err = os.RemoveAll(issuerKeysDir)

		privKey3, err := config.GeneratePEM(issuerKeysDir)
		require.NoError(t, err)
		keysChange, err := config.RefreshKeys()
		require.True(t, keysChange)
		require.NoError(t, err)
		// privKey3 is the active issuer key of the origin, but it cannot be used to update registry db because it is not previously registered
		err = registry_client.NamespacesPubKeyUpdate(privKey3, []string{"/foo/bar"}, "mock_site_name", svr.URL+"/api/v1.0/registry/updateNamespacesPubKey")
		require.ErrorContains(t, err, "Origin does not possess valid key to update public keys of registered namespace(s)")
	})

}

func TestMultiPubKeysRegisteredOnNamespace(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	server_utils.ResetTestState()
	t.Cleanup(func() {
		if r := recover(); r != nil {
			t.Errorf("Test panicked: %v", r)
		}

		cancel()
		assert.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	tDir := t.TempDir()

	svr := registryMockup(ctx, t, "MultiPubKeysRegisteredOnNamespace")
	defer func() {
		err := database.ShutdownDB()
		assert.NoError(t, err)
		svr.CloseClientConnections()
		svr.Close()
	}()

	issuerKeysDir := param.IssuerKeysDirectory.GetString()
	config.ResetIssuerPrivateKeys()
	os.RemoveAll(issuerKeysDir)
	privKeys := config.GetIssuerPrivateKeys()
	require.Len(t, privKeys, 0)

	// Construct a client(origin) that has [p1,p2,p3] and p3 is the issuer key
	privKey1, err := config.GeneratePEM(issuerKeysDir)
	require.NoError(t, err)
	privKey2, err := config.GeneratePEM(issuerKeysDir)
	require.NoError(t, err)
	keysChange, err := config.RefreshKeys()
	require.True(t, keysChange)
	require.NoError(t, err)
	privKeys = config.GetIssuerPrivateKeys()
	require.Len(t, privKeys, 2)

	prefix := "/mascot/bucky"
	err = registry_client.NamespaceRegister(privKey2, svr.URL+"/api/v1.0/registry", "", prefix, "mock_site_name")
	require.NoError(t, err)

	privKey3, err := config.GeneratePEM(issuerKeysDir)
	require.NoError(t, err)
	keysChange, err = config.RefreshKeys()
	require.True(t, keysChange)
	require.NoError(t, err)

	// Construct a public keys JWKS [p2,p4] to save in registry DB, imitating admin manually adding p4
	registryDbJwks := jwk.NewSet()
	pubKey2, err := jwk.PublicKeyOf(privKey2)
	require.NoError(t, err)
	err = registryDbJwks.AddKey(pubKey2)
	require.NoError(t, err)
	privKey4, err := config.GeneratePEM(filepath.Join(tDir, "elsewhere"))
	require.NoError(t, err)
	pubKey4, err := jwk.PublicKeyOf(privKey4)
	require.NoError(t, err)
	err = registryDbJwks.AddKey(pubKey4)
	require.NoError(t, err)
	jwksBytes, err := json.Marshal(registryDbJwks)
	require.NoError(t, err)
	jwksStr := string(jwksBytes)

	// Test functionality of a namespace registered with multi public keys [p2,p4]
	err = setRegistrationPubKey(prefix, jwksStr) // set the registered public keys to [p2,p4]
	require.NoError(t, err)
	ns, err := getRegistrationByPrefix(prefix)
	require.NoError(t, err)
	require.Equal(t, jwksStr, ns.Pubkey)

	privKeys = config.GetIssuerPrivateKeys()
	require.Len(t, privKeys, 3)

	// Client allValidKeys:[p1,p2,p3] (issuerKey:p3) ---UPDATE--> Registry [p2,p4]
	// => should update Registry to [p1,p2,p3] (complete overwrite)
	err = registry_client.NamespacesPubKeyUpdate(privKey3, []string{prefix}, "mock_site_name", svr.URL+"/api/v1.0/registry/updateNamespacesPubKey")
	require.NoError(t, err)
	ns, err = getRegistrationByPrefix(prefix)
	require.NoError(t, err)

	expectedJwks := jwk.NewSet()

	pubKey1, err := jwk.PublicKeyOf(privKey1)
	require.NoError(t, err)
	err = expectedJwks.AddKey(pubKey1)
	require.NoError(t, err)

	err = expectedJwks.AddKey(pubKey2)
	require.NoError(t, err)

	pubKey3, err := jwk.PublicKeyOf(privKey3)
	require.NoError(t, err)
	err = expectedJwks.AddKey(pubKey3)
	require.NoError(t, err)

	expectedJwksBytes, err := json.Marshal(expectedJwks)
	require.NoError(t, err)
	expectedJwksStr := string(expectedJwksBytes)

	expectedKids, err := getSortedKids(ctx, expectedJwksStr)
	require.NoError(t, err)
	actualKids, err := getSortedKids(ctx, ns.Pubkey)
	require.NoError(t, err)
	require.Equal(t, expectedKids, actualKids)
}

// TestNamespaceRegisterRecordsAllPubKeys verifies that when an origin already holds
// multiple issuer keys on disk (e.g. keys present before process startup), a single
// NamespaceRegister call records the public keys of ALL of them in the registry, not
// just the key used to sign the registration challenge.
func TestNamespaceRegisterRecordsAllPubKeys(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	server_utils.ResetTestState()
	t.Cleanup(func() {
		if r := recover(); r != nil {
			t.Errorf("Test panicked: %v", r)
		}

		cancel()
		assert.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	svr := registryMockup(ctx, t, "NamespaceRegisterRecordsAllPubKeys")
	defer func() {
		err := database.ShutdownDB()
		assert.NoError(t, err)
		svr.CloseClientConnections()
		svr.Close()
	}()

	// Simulate an origin with several issuer keys already present on disk.
	issuerKeysDir := param.IssuerKeysDirectory.GetString()
	config.ResetIssuerPrivateKeys()
	os.RemoveAll(issuerKeysDir)
	require.Len(t, config.GetIssuerPrivateKeys(), 0)

	for i := 0; i < 3; i++ {
		_, err := config.GeneratePEM(issuerKeysDir)
		require.NoError(t, err)
	}
	_, err := config.RefreshKeys()
	require.NoError(t, err)

	allKeys := config.GetIssuerPrivateKeys()
	require.Len(t, allKeys, 3)

	// Deliberately sign with a key that is NOT the current issuer key, so the test
	// fails if NamespaceRegister does not place the signing key at index 0 (the
	// registry verifies proof-of-possession against the first key only).
	currentKey, err := config.GetIssuerPrivateJWK()
	require.NoError(t, err)
	var signingKey jwk.Key
	for kid, key := range allKeys {
		if kid != currentKey.KeyID() {
			signingKey = key
			break
		}
	}
	require.NotNil(t, signingKey)
	require.NotEqual(t, currentKey.KeyID(), signingKey.KeyID())

	prefix := "/mascot/bucky"
	err = registry_client.NamespaceRegister(signingKey, svr.URL+"/api/v1.0/registry", "", prefix, "mock_site_name")
	require.NoError(t, err)

	// The registry should have recorded the public keys of every local issuer key.
	ns, err := getRegistrationByPrefix(prefix)
	require.NoError(t, err)

	expectedKids := make([]string, 0, len(allKeys))
	for kid := range allKeys {
		expectedKids = append(expectedKids, kid)
	}
	sort.Strings(expectedKids)

	actualKids, err := getSortedKids(ctx, ns.Pubkey)
	require.NoError(t, err)
	require.Equal(t, expectedKids, actualKids)

	// The signing key must be stored at index 0 so the registry's proof-of-possession
	// check (which inspects only the first key) succeeds.
	storedSet, err := jwk.Parse([]byte(ns.Pubkey))
	require.NoError(t, err)
	firstKey, ok := storedSet.Key(0)
	require.True(t, ok)
	require.Equal(t, signingKey.KeyID(), firstKey.KeyID())
}

func TestRegistryKeyChainingOSDF(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		if r := recover(); r != nil {
			t.Errorf("Test panicked: %v", r)
		}

		cancel()
		assert.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	_, err := config.SetPreferredPrefix(config.OsdfPrefix)
	assert.NoError(t, err)

	// On by default, but just to make things explicit
	require.NoError(t, param.Registry_RequireKeyChaining.Set(true))

	registrySvr := registryMockup(ctx, t, "OSDFkeychaining")
	topoSvr := topologyMockup(t, []string{"/topo/foo"})
	require.NoError(t, param.Federation_TopologyNamespaceUrl.Set(topoSvr.URL))
	err = migrateTopologyTestTable()
	require.NoError(t, err)
	err = PopulateTopology(ctx)
	require.NoError(t, err)

	defer func() {
		err := database.ShutdownDB()
		assert.NoError(t, err)
		registrySvr.CloseClientConnections()
		registrySvr.Close()
		topoSvr.CloseClientConnections()
		topoSvr.Close()
	}()

	privKey, err := config.GetIssuerPrivateJWK()
	require.NoError(t, err)
	_, err = config.GetIssuerPublicJWKS()
	require.NoError(t, err)

	// Start by registering /foo/bar with the default key
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar", "test-site-name")
	require.NoError(t, err)

	// Perform one test with a subspace and the same key -- should succeed
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar/test", "test-site-name")
	require.NoError(t, err)

	// If the namespace is a subspace from the topology and is registered without the identity
	// we deny it
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/topo/foo/bar", "test-site-name")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "A superspace or subspace of this namespace /topo/foo/bar already exists in the OSDF topology: /topo/foo. To register a Pelican equivalence, you need to present your identity.")

	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/topo/foo", "test-site-name")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "A superspace or subspace of this namespace /topo/foo already exists in the OSDF topology: /topo/foo. To register a Pelican equivalence, you need to present your identity.")

	// Now we create a new key and try to use it to register a super/sub space. These shouldn't succeed
	config.ResetIssuerPrivateKeys()
	tDir2 := t.TempDir()
	require.NoError(t, param.IssuerKeysDirectory.Set(tDir2+"/keychaining2"))
	require.NoError(t, param.ConfigBase.Set(tDir2))
	err = config.InitServer(ctx, server_structs.RegistryType)
	require.NoError(t, err)

	privKey, err = config.GetIssuerPrivateJWK()
	require.NoError(t, err)
	_, err = config.GetIssuerPublicJWKS()
	require.NoError(t, err)

	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar/baz", "test-site-name")
	require.ErrorContains(t, err, "Cannot register a namespace that is suffixed or prefixed")

	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo", "test-site-name")
	require.ErrorContains(t, err, "Cannot register a namespace that is suffixed or prefixed")

	// Make sure we can register things similar but distinct in prefix and suffix
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/fo", "test-site-name")
	require.NoError(t, err)
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/barz", "test-site-name")
	require.NoError(t, err)

	// Now turn off token chaining and retry -- no errors should occur
	require.NoError(t, param.Registry_RequireKeyChaining.Set(false))
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar/baz", "test-site-name")
	require.NoError(t, err)

	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo", "test-site-name")
	require.NoError(t, err)

	// However, topology check should be independent of key chaining check
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/topo", "test-site-name")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "A superspace or subspace of this namespace /topo already exists in the OSDF topology: /topo/foo. To register a Pelican equivalence, you need to present your identity.")

	_, err = config.SetPreferredPrefix(config.PelicanPrefix)
	assert.NoError(t, err)
	server_utils.ResetTestState()
}

func TestRegistryKeyChaining(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	ctx, cancel, egrp := test_utils.TestContext(context.Background(), t)
	t.Cleanup(func() {
		if r := recover(); r != nil {
			t.Errorf("Test panicked: %v", r)
		}

		cancel()
		assert.NoError(t, egrp.Wait())
		server_utils.ResetTestState()
	})

	// On by default, but just to make things explicit
	require.NoError(t, param.Registry_RequireKeyChaining.Set(true))

	registrySvr := registryMockup(ctx, t, "keychaining")
	defer func() {
		err := database.ShutdownDB()
		assert.NoError(t, err)
		registrySvr.CloseClientConnections()
		registrySvr.Close()
	}()

	privKey, err := config.GetIssuerPrivateJWK()
	require.NoError(t, err)
	_, err = config.GetIssuerPublicJWKS()
	require.NoError(t, err)

	// Start by registering /foo/bar with the default key
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar", "test-site-name")
	require.NoError(t, err)

	// Perform one test with a subspace and the same key -- should succeed
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar/test", "test-site-name")
	require.NoError(t, err)

	// Now we create a new key and try to use it to register a super/sub space. These shouldn't succeed
	require.NoError(t, param.IssuerKeysDirectory.Set(t.TempDir()+"/keychaining2"))
	require.NoError(t, param.ConfigBase.Set(t.TempDir()))
	err = config.InitServer(ctx, server_structs.RegistryType)
	require.NoError(t, err)

	privKey, err = config.GetIssuerPrivateJWK()
	require.NoError(t, err)
	_, err = config.GetIssuerPublicJWKS()
	require.NoError(t, err)

	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar/baz", "test-site-name")
	require.ErrorContains(t, err, "Cannot register a namespace that is suffixed or prefixed")

	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo", "test-site-name")
	require.ErrorContains(t, err, "Cannot register a namespace that is suffixed or prefixed")

	// Now turn off token chaining and retry -- no errors should occur
	require.NoError(t, param.Registry_RequireKeyChaining.Set(false))
	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo/bar/baz", "test-site-name")
	require.NoError(t, err)

	err = registry_client.NamespaceRegister(privKey, registrySvr.URL+"/api/v1.0/registry", "", "/foo", "test-site-name")
	require.NoError(t, err)
}
