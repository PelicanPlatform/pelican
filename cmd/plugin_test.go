//go:build client && !windows

/***************************************************************
 *
 * Copyright (C) 2026, University of Nebraska-Lincoln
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

package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	classad "github.com/PelicanPlatform/classad/classad"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/director"
	"github.com/pelicanplatform/pelican/error_codes"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/launchers"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_structs"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

var (
	//go:embed resources/test-https-origin.yml
	httpsOriginConfig string

	//go:embed resources/public-test-origin.yml
	publicTestOrigin string
)

// Test that the configured percentage for requesting the Director's decision
// information results in a corresponding fraction of transfers including
// DeveloperData.DirectorDecision.
//
// This exercises the real production path in runPluginWorker that conditionally
// applies client.WithDirectorDebug(...) based on Plugin.DirectorDecisionPercentage.
func TestShouldRequestDirectorDecisionProbability(t *testing.T) {
	t.Run("EdgeCases", func(t *testing.T) {
		require.NoError(t, param.Plugin_DirectorDecisionPercentage.Set(-1))
		assert.False(t, shouldRequestDirectorDecision())
		require.NoError(t, param.Plugin_DirectorDecisionPercentage.Set(0))
		assert.False(t, shouldRequestDirectorDecision())
		require.NoError(t, param.Plugin_DirectorDecisionPercentage.Set(100))
		assert.True(t, shouldRequestDirectorDecision())
		require.NoError(t, param.Plugin_DirectorDecisionPercentage.Set(101))
		assert.True(t, shouldRequestDirectorDecision())
	})

	t.Run("ProbabilityWithinDelta", func(t *testing.T) {
		type tc struct {
			pct int
			n   int
		}
		// Use a large, constant n so this test is extremely unlikely to fail while
		// still running quickly. With a 6-sigma tolerance, the false-fail rate is
		// on the order of 1e-9 per case for a true binomial process.
		const n = 1_000_000
		cases := []tc{{pct: 1, n: n}, {pct: 10, n: n}, {pct: 33, n: n}, {pct: 50, n: n}, {pct: 90, n: n}, {pct: 99, n: n}}

		for _, c := range cases {
			t.Run(fmt.Sprintf("pct=%d", c.pct), func(t *testing.T) {
				require.NoError(t, param.Plugin_DirectorDecisionPercentage.Set(c.pct))

				var hits int
				for i := 0; i < c.n; i++ {
					if shouldRequestDirectorDecision() {
						hits++
					}
				}

				observed := float64(hits) / float64(c.n)
				expected := float64(c.pct) / 100.0

				// Binomial proportion std dev: sqrt(p(1-p)/n). Use a generous 6-sigma
				// band + small constant to avoid pathological failures at extremes.
				sigma := math.Sqrt(expected * (1.0 - expected) / float64(c.n))
				delta := 6.0*sigma + 0.002

				assert.InDelta(t, expected, observed, delta,
					"observed rate %g should be within %g of expected %g (hits=%d n=%d)",
					observed, delta, expected, hits, c.n)
			})
		}
	})
}

// TestReadMultiTransfer test if we can read multiple transfers from stdin
func TestReadMultiTransfer(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	t.Parallel()

	// Test with multiple transfers
	t.Run("TestMultiTransfers", func(t *testing.T) {
		stdin := "[ LocalFileName = \"/path/to/local/copy/of/foo\"; Url = \"url://server/some/directory//foo\" ]\n[ LocalFileName = \"/path/to/local/copy/of/bar\"; Url = \"url://server/some/directory//bar\" ]\n[ LocalFileName = \"/path/to/local/copy/of/qux\"; Url = \"url://server/some/directory//qux\" ]"
		transfers, err := readMultiTransfers(*bufio.NewReader(strings.NewReader(stdin)))
		assert.NoError(t, err)
		assert.Equal(t, 3, len(transfers))
		assert.Equal(t, "/path/to/local/copy/of/foo", transfers[0].localFile)
		assert.Equal(t, "url://server/some/directory//foo", transfers[0].url.String())
		assert.Equal(t, "/path/to/local/copy/of/bar", transfers[1].localFile)
		assert.Equal(t, "url://server/some/directory//bar", transfers[1].url.String())
		assert.Equal(t, "/path/to/local/copy/of/qux", transfers[2].localFile)
		assert.Equal(t, "url://server/some/directory//qux", transfers[2].url.String())
	})

	// Test with single transfers
	t.Run("TestSingleTransfer", func(t *testing.T) {
		stdin := "[ LocalFileName = \"/path/to/local/copy/of/blah\"; Url = \"url://server/some/directory//blah\" ]"
		transfers, err := readMultiTransfers(*bufio.NewReader(strings.NewReader(stdin)))
		assert.NoError(t, err)
		assert.Equal(t, 1, len(transfers))
		assert.Equal(t, "url://server/some/directory//blah", transfers[0].url.String())
		assert.Equal(t, "/path/to/local/copy/of/blah", transfers[0].localFile)
	})

	// Test that we fail if we do not have a Url or LocalFileName
	t.Run("TestNoUrlOrLocalFileNameSet", func(t *testing.T) {
		stdin := "[ SomeAttributeHereOfSomeImportance = \"This/is/some/junk/for/a/test\" ] "
		_, err := readMultiTransfers(*bufio.NewReader(strings.NewReader(stdin)))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "No transfers found")
	})

	// Test that we fail when we only have a Url
	t.Run("TestNoLocalFileNameSet", func(t *testing.T) {
		stdin := "[ Url = \"url://server/some/directory//blah\" ]"
		_, err := readMultiTransfers(*bufio.NewReader(strings.NewReader(stdin)))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "No transfers found")
	})

	// Test that we fail when we only have a LocalFileName
	t.Run("TestNoUrlSet", func(t *testing.T) {
		stdin := "[ LocalFileName = \"/path/to/local/copy/of/blah\" ]"
		_, err := readMultiTransfers(*bufio.NewReader(strings.NewReader(stdin)))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "No transfers found")
	})

	// Test that we do not fail if we have some attributes before the Url and LocalFileName
	t.Run("TestSomeAttrBeforeUrlAndLocalFileName", func(t *testing.T) {
		stdin := "[ SomeAttributeHereOfSomeImportance = \"This/is/some/junk/for/a/test\" ]\n[ LocalFileName = \"/path/to/local/copy/of/blah\"; Url = \"url://server/some/directory//blah\" ]"
		transfers, err := readMultiTransfers(*bufio.NewReader(strings.NewReader(stdin)))
		assert.NoError(t, err)
		assert.Equal(t, 1, len(transfers))
		assert.Equal(t, "url://server/some/directory//blah", transfers[0].url.String())
		assert.Equal(t, "/path/to/local/copy/of/blah", transfers[0].localFile)
	})
}

type FedTest struct {
	T         *testing.T
	TmpPath   string
	OriginDir string
	Output    *os.File
	Cancel    context.CancelFunc
	FedCancel context.CancelFunc
	ErrGroup  *errgroup.Group
}

// Spinup starts the federation and registers Teardown with t.Cleanup,
// so that a failure partway through still stops whatever was started.
func (f *FedTest) Spinup() {
	//////////////////////////////Setup our test federation//////////////////////////////////////////
	// Create the test's temp dir before registering Teardown, so that
	// its removal runs after Teardown has stopped the servers using it.
	dataDir := f.T.TempDir()

	var ctx context.Context
	ctx, f.Cancel, f.ErrGroup = test_utils.TestContext(context.Background(), f.T)
	f.T.Cleanup(f.Teardown)

	modules := server_structs.ServerType(0)
	modules.Set(server_structs.OriginType)
	modules.Set(server_structs.DirectorType)
	modules.Set(server_structs.RegistryType)

	// Create our own temp directory (for some reason t.TempDir() does not play well with xrootd)
	tmpPathPattern := "XRootD-Test_Origin*"
	tmpPath, err := os.MkdirTemp("", tmpPathPattern)
	require.NoError(f.T, err)
	f.TmpPath = tmpPath

	// Need to set permissions or the xrootd process we spawn won't be able to write PID/UID files
	permissions := os.FileMode(0755)
	err = os.Chmod(tmpPath, permissions)
	require.NoError(f.T, err)

	require.NoError(f.T, param.ConfigBase.Set(tmpPath))
	// Set RuntimeDir to avoid race conditions with parallel tests using shared /run/pelican
	require.NoError(f.T, param.RuntimeDir.Set(tmpPath))

	// Create a file to capture output from commands
	output, err := os.CreateTemp(dataDir, "output")
	assert.NoError(f.T, err)
	f.Output = output
	require.NoError(f.T, param.Logging_LogLocation.Set(output.Name()))

	originDir, err := os.MkdirTemp("", "Origin")
	assert.NoError(f.T, err)
	f.OriginDir = originDir

	// Change the permissions of the temporary origin directory
	permissions = os.FileMode(0777)
	err = os.Chmod(originDir, permissions)
	require.NoError(f.T, err)

	require.NoError(f.T, param.Origin_FederationPrefix.Set("/test"))
	require.NoError(f.T, param.Origin_StoragePrefix.Set(originDir))
	require.NoError(f.T, param.Origin_StorageType.Set("posix"))
	require.NoError(f.T, param.Origin_EnableDirectReads.Set(true))
	// Disable functionality we're not using (and is difficult to make work on Mac)
	require.NoError(f.T, param.Origin_EnableCmsd.Set(false))
	require.NoError(f.T, param.Origin_EnableMacaroons.Set(false))
	require.NoError(f.T, param.Origin_EnableVoms.Set(false))
	require.NoError(f.T, param.Origin_EnableWrites.Set(true))
	require.NoError(f.T, param.TLSSkipVerify.Set(true))
	require.NoError(f.T, param.Server_EnableUI.Set(false))
	require.NoError(f.T, param.Server_DbLocation.Set(filepath.Join(dataDir, "ns-registry.sqlite")))
	require.NoError(f.T, param.Origin_Port.Set(0))
	require.NoError(f.T, param.Server_WebPort.Set(0))
	require.NoError(f.T, param.Origin_RunLocation.Set(tmpPath))
	require.NoError(f.T, param.Director_DbLocation.Set(filepath.Join(dataDir, "director.sqlite")))
	require.NoError(f.T, param.Origin_DbLocation.Set(filepath.Join(dataDir, "origin.sqlite")))
	require.NoError(f.T, param.Cache_DbLocation.Set(filepath.Join(dataDir, "cache.sqlite")))
	// Set up OIDC client configuration for registry OAuth functionality
	oidcClientIDFile := filepath.Join(tmpPath, "oidc-client-id")
	oidcClientSecretFile := filepath.Join(tmpPath, "oidc-client-secret")
	require.NoError(f.T, os.WriteFile(oidcClientIDFile, []byte("test-client-id"), 0644))
	require.NoError(f.T, os.WriteFile(oidcClientSecretFile, []byte("test-client-secret"), 0644))
	require.NoError(f.T, param.OIDC_ClientIDFile.Set(oidcClientIDFile))
	require.NoError(f.T, param.OIDC_ClientSecretFile.Set(oidcClientSecretFile))

	err = config.InitServer(ctx, modules)
	require.NoError(f.T, err)

	require.NoError(f.T, param.Registry_RequireOriginApproval.Set(false))
	require.NoError(f.T, param.Registry_RequireCacheApproval.Set(false))

	_, f.FedCancel, err = launchers.LaunchModules(ctx, modules)
	if err != nil {
		f.FedCancel()
		f.T.Fatalf("Failure in fedServeInternal: %v", err)
	}

	desiredURL := param.Server_ExternalWebUrl.GetString() + "/.well-known/openid-configuration"
	err = server_utils.WaitUntilWorking(ctx, "GET", desiredURL, "director", 200, false)
	require.NoError(f.T, err)

	httpc := http.Client{
		Transport: config.GetTransport(),
	}
	resp, err := httpc.Get(desiredURL)
	require.NoError(f.T, err)

	assert.Equal(f.T, resp.StatusCode, http.StatusOK)

	responseBody, err := io.ReadAll(resp.Body)
	require.NoError(f.T, err)
	expectedResponse := struct {
		JwksUri string `json:"jwks_uri"`
	}{}
	err = json.Unmarshal(responseBody, &expectedResponse)
	require.NoError(f.T, err)
}

// Teardown stops the federation, then removes its directories and resets
// global state. It tolerates a partial Spinup.
func (f *FedTest) Teardown() {
	f.Cancel()
	// FedCancel is unset if Spinup failed before LaunchModules returned.
	if f.FedCancel != nil {
		f.FedCancel()
	}
	assert.NoError(f.T, f.ErrGroup.Wait())
	// Remove the directories only once the servers have stopped using them.
	os.RemoveAll(f.TmpPath)
	os.RemoveAll(f.OriginDir)
	server_utils.ResetOriginExports()
	server_utils.ResetTestState()
	director.ResetState()
}

// pluginChildEnv returns the environment for a re-exec'd plugin test,
// followed by extra.
// It isolates the child from the runner's Pelican configuration.
func pluginChildEnv(t *testing.T, extra ...string) []string {
	configDir := t.TempDir()
	configFile := filepath.Join(configDir, "pelican.yaml")
	require.NoError(t, os.WriteFile(configFile, nil, 0600))

	var env []string
	for _, kv := range os.Environ() {
		// _CONDOR_JOB_AD supplies config from the job's ClassAd
		// when the tests run inside an HTCondor job.
		if strings.HasPrefix(kv, "PELICAN_") || strings.HasPrefix(kv, "_CONDOR_JOB_AD=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "PELICAN_CONFIG="+configFile, "PELICAN_CONFIGBASE="+configDir)
	return append(env, extra...)
}

// Test the main function for the pelican plugin
func TestStashPluginMain(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(func() {
		server_utils.ResetTestState()
	})

	// Parts of test adapted from: https://stackoverflow.com/questions/26225513/how-to-test-os-exit-scenarios-in-go
	// Basically, we need to run the test like this since StashPluginMain calls os.Exit() which is not good for our tests
	// and leaves xrootd running. To work with this, we wrap the test in its own command and parse the output for successful run
	//
	// The federation runs in this (parent) process, since the child
	// exits without running cleanups.
	if os.Getenv("RUN_STASHPLUGIN") == "1" {
		// Use the tier that the real stash_plugin resolves to.
		// No restore is needed because stashPluginMain always exits
		// via os.Exit.
		_, err := config.SetPreferredPrefix(config.OsdfPrefix)
		require.NoError(t, err)

		require.NoError(t, param.Logging_Level.Set("debug"))
		require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))
		// The federation's certificate is self-signed and lives
		// under the parent's ConfigBase, which this process cannot
		// see.
		require.NoError(t, param.TLSSkipVerify.Set(true))
		// Keep the OSDF-tier defaults from reaching osg-htc.org or
		// the real ~/.config/osdf-client.
		require.NoError(t, param.Federation_DiscoveryUrl.Set(""))
		require.NoError(t, param.Client_CredentialFile.Set(os.Getenv("TEMP_CREDENTIAL_FILE")))

		// Download the test file the parent staged in its origin
		args := []string{os.Getenv("TEMP_DOWNLOAD_URL"), os.Getenv("TEMP_DOWNLOAD_DIR")}
		stashPluginMain(args)
		return
	}

	// Public reads let the plugin download without a token.
	require.NoError(t, param.Origin_EnablePublicReads.Set(true))
	require.NoError(t, param.Logging_Level.Set("debug"))
	fed := FedTest{T: t}
	fed.Spinup()

	testFileContent := "test file content"
	// Drop the testFileContent into the origin directory
	tempFile, err := os.Create(filepath.Join(fed.OriginDir, "test.txt"))
	require.NoError(t, err, "Error creating temp file")
	_, err = tempFile.WriteString(testFileContent)
	require.NoError(t, err, "Error writing to temp file")
	require.NoError(t, tempFile.Close())

	// Set path for object to download. Server.WebPort resolves to the bound
	// port only after Spinup.
	fileName := filepath.Base(tempFile.Name())
	downloadURL := fmt.Sprintf("pelican://%s:%d/test/%s", param.Server_Hostname.GetString(), param.Server_WebPort.GetInt(), fileName)
	downloadDir := t.TempDir()
	// The child exits without running cleanups, so this process owns
	// the directory for its credential file.
	credentialFile := filepath.Join(t.TempDir(), "client-credentials.pem")

	// Create a process to run the command (since stashPluginMain calls os.Exit(0))
	cmd := exec.Command(os.Args[0], "-test.run=TestStashPluginMain")
	cmd.Env = pluginChildEnv(t, "RUN_STASHPLUGIN=1",
		"TEMP_DOWNLOAD_URL="+downloadURL, "TEMP_DOWNLOAD_DIR="+downloadDir,
		"TEMP_CREDENTIAL_FILE="+credentialFile)

	// Create buffers for stderr (the output we want for test)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	err = cmd.Run()
	assert.NoError(t, err, stderr.String()+"\n=====\n"+stdout.String())

	// changing output for "\\" since in windows there are excess "\" printed in debug logs
	output := strings.Replace(stderr.String(), "\\\\", "\\", -1)

	// Check captured output for successful download
	assert.Contains(t, output, fmt.Sprintf("Downloading object from %s to %s", downloadURL, downloadDir))
	successfulDownloadMsg := "HTTP Transfer was successful"
	assert.Contains(t, output, successfulDownloadMsg)
	amountDownloaded := "Downloaded bytes: 17"
	assert.Contains(t, output, amountDownloaded)

	// Confirm the object landed on disk
	downloaded, err := os.ReadFile(filepath.Join(downloadDir, "test.txt"))
	require.NoError(t, err, "Error reading downloaded file")
	assert.Equal(t, testFileContent, string(downloaded))
}

// This test creates a directory containing two files, adds the paths of both files and the directory itself (without any recursive option) to the infile, and then passes it to the plugin for upload.
// The test then verifies the following:
// - Both files are successfully uploaded.
// - The directory itself is not uploaded, and no empty file with the directory name is created at the destination.
// - An appropriate message indicating the directory upload failure is returned in the corresponding resultad.
func TestInfileUploadWithDirAndFiles(t *testing.T) {

	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()
	t.Cleanup(func() {
		server_utils.ResetTestState()
	})

	if os.Getenv("RUN_STASHPLUGIN") == "1" {
		// Use the tier that the real stash_plugin resolves to.
		// No restore is needed because stashPluginMain always exits
		// via os.Exit.
		_, err := config.SetPreferredPrefix(config.OsdfPrefix)
		require.NoError(t, err)

		require.NoError(t, param.Logging_Level.Set("debug"))
		// The federation's certificate is self-signed and lives
		// under the parent's ConfigBase, which this process cannot
		// see.
		require.NoError(t, param.TLSSkipVerify.Set(true))
		// Keep the OSDF-tier defaults from reaching osg-htc.org or
		// the real ~/.config/osdf-client.
		require.NoError(t, param.Federation_DiscoveryUrl.Set(""))
		require.NoError(t, param.Client_CredentialFile.Set(os.Getenv("TEMP_CREDENTIAL_FILE")))

		if err := config.PrintConfig(); err != nil {
			return
		}
		infile := os.Getenv("TEMP_INFILE")
		outfile := os.Getenv("TEMP_OUTFILE")
		args := []string{"-upload", "-infile", infile, "-outfile", outfile}
		stashPluginMain(args)
		return
	}

	tempUploadDir, err := os.MkdirTemp("", "TempUploadDir")
	require.NoError(t, err)
	defer os.RemoveAll(tempUploadDir)
	permissions := os.FileMode(0755)
	err = os.Chmod(tempUploadDir, permissions)
	require.NoError(t, err)

	tempObject1Content := "temp object 1 content"
	tempObject1, err := os.Create(filepath.Join(tempUploadDir, "tempObject1"))
	assert.NoError(t, err, "Error creating temp file")
	_, err = tempObject1.WriteString(tempObject1Content)
	assert.NoError(t, err, "Error writing to temp file")
	defer tempObject1.Close()

	tempObject2Content := "temp object 2 content"
	tempObject2, err := os.Create(filepath.Join(tempUploadDir, "tempObject2"))
	assert.NoError(t, err, "Error creating temp file")
	_, err = tempObject2.WriteString(tempObject2Content)
	assert.NoError(t, err, "Error writing to temp file")
	defer tempObject2.Close()

	require.NoError(t, param.Origin_EnablePublicReads.Set(true))
	require.NoError(t, param.TLSSkipVerify.Set(true))
	require.NoError(t, param.Logging_Level.Set("debug"))
	fed := FedTest{T: t}
	fed.Spinup()

	issuer, err := config.GetServerIssuerURL()
	require.NoError(t, err)

	tokenConfig := token.NewWLCGToken()
	tokenConfig.Lifetime = time.Minute
	tokenConfig.Issuer = issuer
	tokenConfig.Subject = "origin"
	tokenConfig.AddAudienceAny()
	tokenConfig.AddResourceScopes(token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Read, "/"),
		token_scopes.NewResourceScope(token_scopes.Wlcg_Storage_Modify, "/"))
	token, err := tokenConfig.CreateToken()
	require.NoError(t, err)
	tempToken, err := os.CreateTemp(t.TempDir(), "token")
	require.NoError(t, err, "Error creating temp token file")
	defer os.Remove(tempToken.Name())
	_, err = tempToken.WriteString(token)
	require.NoError(t, err, "Error writing to temp token file")
	tempToken.Close()

	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))
	tempDir, err := os.MkdirTemp("", "TempDir")
	require.NoError(t, err, "Error creating temp dir")
	defer os.RemoveAll(tempDir)

	tempInfile, err := os.Create(filepath.Join(tempDir, "tempInfile"))
	require.NoError(t, err, "Error creating temp infile")
	defer os.Remove(tempInfile.Name())

	urlTemplate := "pelican://%s:%d/test/%s"
	serverHostname := param.Server_Hostname.GetString()
	serverWebPort := param.Server_WebPort.GetInt()

	infileContent := fmt.Sprintf(
		"[ Url = \"%s\"; LocalFileName = \"%s\" ]\n"+
			"[ Url = \"%s\"; LocalFileName = \"%s\" ]\n"+
			"[ Url = \"%s\"; LocalFileName = \"%s\" ]\n",
		fmt.Sprintf(urlTemplate, serverHostname, serverWebPort, "tempObject1"), tempObject1.Name(),
		fmt.Sprintf(urlTemplate, serverHostname, serverWebPort, "TempUploadDir"), tempUploadDir,
		fmt.Sprintf(urlTemplate, serverHostname, serverWebPort, "tempObject2"), tempObject2.Name(),
	)

	_, err = tempInfile.WriteString(infileContent)
	require.NoError(t, err, "Error writing to temp file")

	err = tempInfile.Close()
	require.NoError(t, err)

	t.Logf("Infile contents for testing:\n%s", infileContent)

	tempOutfilePath := filepath.Join(tempDir, "tempOutfile")
	// The child exits without running cleanups, so this process owns
	// the directory for its credential file.
	credentialFile := filepath.Join(t.TempDir(), "client-credentials.pem")

	// Create a process to run the command (since stashPluginMain calls os.Exit(0))
	cmd := exec.Command(os.Args[0], "-test.run=TestInfileUploadWithDirAndFiles")
	cmd.Env = pluginChildEnv(t, "RUN_STASHPLUGIN=1", "TEMP_INFILE="+tempInfile.Name(), "TEMP_OUTFILE="+tempOutfilePath, "BEARER_TOKEN="+token,
		"TEMP_CREDENTIAL_FILE="+credentialFile)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	_ = cmd.Run()

	output := strings.Replace(stderr.String(), "\\\\", "\\", -1)
	t.Log("Stderr of the Plugin Subprocess Start\n", output, "\nStderr of the Plugin Subprocess End\n")

	expectedMessage := "Pelican Client Error: the provided path '" + tempUploadDir + "' is a directory, but a file is expected"

	outfileContent, err := os.ReadFile(tempOutfilePath)
	require.NoError(t, err, "Error reading Outfile")

	t.Logf("Contents of generated outfile :\n%s", string(outfileContent))

	assert.Contains(t, string(outfileContent), expectedMessage, "Expected message not found in Outfile")

	entries, err := os.ReadDir(fed.OriginDir)
	require.NoError(t, err)

	foundTempObject1 := false
	foundTempObject2 := false

	for _, entry := range entries {
		switch entry.Name() {
		case "tempObject1":
			if entry.Type().IsRegular() {
				foundTempObject1 = true
				content, err := os.ReadFile(filepath.Join(fed.OriginDir, entry.Name()))
				require.NoError(t, err, "Error reading tempObject1")
				assert.Equal(t, tempObject1Content, string(content), "tempObject1 does not contain the expected content")
			}
		case "tempObject2":
			if entry.Type().IsRegular() {
				foundTempObject2 = true
				content, err := os.ReadFile(filepath.Join(fed.OriginDir, entry.Name()))
				require.NoError(t, err, "Error reading tempObject2")
				assert.Equal(t, tempObject2Content, string(content), "tempObject2 does not contain the expected content")
			}
		default:
			// If any other file or directory is present, fail the test
			t.Fatalf("Unexpected entry found in fed.OriginDir: %s", entry.Name())
		}
	}

	assert.True(t, foundTempObject1, "Expected tempObject1 file to be present in fed.OriginDir")
	assert.True(t, foundTempObject2, "Expected tempObject2 file to be present in fed.OriginDir")
	assert.Equal(t, 2, len(entries), "Expected exactly 2 entries in fed.OriginDir")
}

// Test multiple downloads from the plugin
func TestPluginMulti(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()

	dirName := t.TempDir()

	fed := fed_test_utils.NewFedTest(t, publicTestOrigin)
	host := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

	// Drop the testFileContent into the origin directory
	destDir := filepath.Join(fed.Exports[0].StoragePrefix, "test")
	require.NoError(t, os.MkdirAll(destDir, os.FileMode(0755)))
	log.Debugln("Will create origin file at", destDir)
	err := os.WriteFile(filepath.Join(destDir, "test.txt"), []byte("test file content"), fs.FileMode(0644))
	require.NoError(t, err)
	downloadUrl1 := url.URL{
		Scheme: "pelican",
		Host:   host,
		Path:   "/test/test/test.txt",
	}
	localPath1 := filepath.Join(dirName, "test.txt")
	err = os.WriteFile(filepath.Join(destDir, "test2.txt"), []byte("second test file content"), fs.FileMode(0644))
	require.NoError(t, err)
	downloadUrl2 := url.URL{
		Scheme: "pelican",
		Host:   host,
		Path:   "/test/test/test2.txt",
	}
	localPath2 := filepath.Join(dirName, "test2.txt")

	workChan := make(chan PluginTransfer, 2)
	workChan <- PluginTransfer{url: &downloadUrl1, localFile: localPath1}
	workChan <- PluginTransfer{url: &downloadUrl2, localFile: localPath2}
	close(workChan)

	results := make(chan *classad.ClassAd, 5)
	fed.Egrp.Go(func() error {
		return runPluginWorker(fed.Ctx, false, workChan, results)
	})

	done := false
	for !done {
		select {
		case <-fed.Ctx.Done():
			done = true
		case resultAd, ok := <-results:
			if !ok {
				done = true
				break
			}
			// Process results as soon as we get them
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.True(t, transferSuccess)

			log.Debugln("Got result ad:", resultAd)
			// Verify the checksums
			fileNameString, ok := classad.GetAs[string](resultAd, "TransferFileName")
			require.True(t, ok)

			devData, ok := classad.GetAs[*classad.ClassAd](resultAd, "DeveloperData")
			require.True(t, ok)
			checksum, ok := classad.GetAs[*classad.ClassAd](devData, "ClientChecksums")
			require.True(t, ok)
			checksumValue, ok := classad.GetAs[string](checksum, "crc32c")
			require.True(t, ok)

			if fileNameString == filepath.Base(localPath1) {
				assert.Equal(t, "977b8112", checksumValue)
			} else if fileNameString == filepath.Base(localPath2) {
				assert.Equal(t, "b99ecaad", checksumValue)
			} else {
				t.Fatalf("Unexpected file name: %s", fileNameString)
			}
		}
	}
}

// Test multiple downloads from the plugin
func TestPluginDirectRead(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	dirName := t.TempDir()

	fed := fed_test_utils.NewFedTest(t, publicTestOrigin)
	host := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

	log.Debugln("Will create origin file at", fed.Exports[0].StoragePrefix)
	err := os.WriteFile(filepath.Join(fed.Exports[0].StoragePrefix, "test.txt"), []byte("test file content"), fs.FileMode(0644))
	require.NoError(t, err)
	downloadUrl := url.URL{
		Scheme:   "pelican",
		Host:     host,
		Path:     "/test/test.txt",
		RawQuery: "directread",
	}
	localPath := filepath.Join(dirName, "test.txt")

	workChan := make(chan PluginTransfer, 2)
	workChan <- PluginTransfer{url: &downloadUrl, localFile: localPath}
	close(workChan)

	results := make(chan *classad.ClassAd, 5)
	fed.Egrp.Go(func() error {
		return runPluginWorker(fed.Ctx, false, workChan, results)
	})

	done := false
	for !done {
		select {
		case <-fed.Ctx.Done():
			done = true
		case resultAd, ok := <-results:
			if !ok {
				done = true
				break
			}
			// Process results as soon as we get them
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.True(t, transferSuccess)

			// Assert that our endpoint is always the origin and not the cache
			developerData, ok := classad.GetAs[*classad.ClassAd](resultAd, "DeveloperData")
			require.True(t, ok)
			attempts, ok := classad.GetAs[int](developerData, "Attempts")
			require.True(t, ok)

			for i := 0; i < attempts; i++ {
				key := fmt.Sprintf("Endpoint%d", i)
				endpoint, ok := classad.GetAs[string](developerData, key)
				require.True(t, ok)
				assert.Equal(t, param.Origin_Url.GetString(), "https://"+endpoint)
			}
		}
	}
}

// TestPluginUploadSkipExisting uploads to an object that is already at the
// origin: with `?skipexisting` the plugin reports a successful zero-byte
// transfer and leaves the object alone, and without it the upload fails.
func TestPluginUploadSkipExisting(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, putSemanticsCLIOriginConfig)
	host := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

	// The plugin never acquires a token itself, so hand it one to discover
	tempToken, tkn := getTempTokenForTest(t)
	require.NoError(t, tempToken.Close())
	t.Setenv("BEARER_TOKEN", tkn)

	stored := filepath.Join(fed.Exports[0].StoragePrefix, "existing.txt")
	require.NoError(t, os.WriteFile(stored, []byte("remote content"), fs.FileMode(0644)))
	localPath := filepath.Join(t.TempDir(), "existing.txt")
	require.NoError(t, os.WriteFile(localPath, []byte("local content"), fs.FileMode(0644)))

	require.NoError(t, os.Mkdir(filepath.Join(fed.Exports[0].StoragePrefix, "existing-dir"), 0o755))

	uploadFrom := func(t *testing.T, local, remotePath, query string) []*classad.ClassAd {
		uploadUrl := url.URL{Scheme: "pelican", Host: host, Path: remotePath, RawQuery: query}
		workChan := make(chan PluginTransfer, 1)
		workChan <- PluginTransfer{url: &uploadUrl, localFile: local}
		close(workChan)

		results := make(chan *classad.ClassAd, 5)
		egrp, ctx := errgroup.WithContext(fed.Ctx)
		egrp.Go(func() error {
			return runPluginWorker(ctx, true, workChan, results)
		})
		var ads []*classad.ClassAd
		for resultAd := range results {
			ads = append(ads, resultAd)
		}
		require.NoError(t, egrp.Wait())
		return ads
	}
	upload := func(t *testing.T, remotePath, query string) *classad.ClassAd {
		ads := uploadFrom(t, localPath, remotePath, query)
		require.Len(t, ads, 1)
		return ads[0]
	}

	t.Run("skipexisting", func(t *testing.T) {
		resultAd := upload(t, "/public/existing.txt", pelican_url.QuerySkipExisting)
		transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
		require.True(t, ok)
		assert.True(t, transferSuccess)
		fileBytes, ok := classad.GetAs[int64](resultAd, "TransferFileBytes")
		require.True(t, ok)
		assert.Zero(t, fileBytes)
	})

	t.Run("config_parameter", func(t *testing.T) {
		require.NoError(t, param.Client_SkipExistingUploads.Set(true))
		t.Cleanup(func() { require.NoError(t, param.Client_SkipExistingUploads.Set(false)) })

		resultAd := upload(t, "/public/existing.txt", "")
		transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
		require.True(t, ok)
		assert.True(t, transferSuccess)
		fileBytes, ok := classad.GetAs[int64](resultAd, "TransferFileBytes")
		require.True(t, ok)
		assert.Zero(t, fileBytes)
	})

	t.Run("default", func(t *testing.T) {
		resultAd := upload(t, "/public/existing.txt", "")
		transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)
		transferError, ok := classad.GetAs[string](resultAd, "TransferError")
		require.True(t, ok)
		assert.Contains(t, transferError, "already exists")
	})

	// Uploading a collection skips the objects already in it and uploads the rest
	t.Run("skipexisting_recursive", func(t *testing.T) {
		remoteDir := filepath.Join(fed.Exports[0].StoragePrefix, "partial-dir")
		require.NoError(t, os.Mkdir(remoteDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(remoteDir, "old.txt"), []byte("old remote"), 0o644))

		tree := filepath.Join(t.TempDir(), "tree")
		require.NoError(t, os.Mkdir(tree, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(tree, "old.txt"), []byte("old local"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(tree, "new.txt"), []byte("new local"), 0o644))

		ads := uploadFrom(t, tree, "/public/partial-dir", pelican_url.QueryRecursive+"&"+pelican_url.QuerySkipExisting)
		require.Len(t, ads, 2)
		for _, resultAd := range ads {
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.True(t, transferSuccess)
		}

		got, err := os.ReadFile(filepath.Join(remoteDir, "old.txt"))
		require.NoError(t, err)
		assert.Equal(t, "old remote", string(got))
		got, err = os.ReadFile(filepath.Join(remoteDir, "new.txt"))
		require.NoError(t, err)
		assert.Equal(t, "new local", string(got))
	})

	// A collection at the destination is not the object being uploaded, so there is nothing to skip
	t.Run("skipexisting_collection", func(t *testing.T) {
		resultAd := upload(t, "/public/existing-dir", pelican_url.QuerySkipExisting)
		transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)
		transferError, ok := classad.GetAs[string](resultAd, "TransferError")
		require.True(t, ok)
		assert.Contains(t, transferError, "already exists")
	})

	// The query means nothing for a download, which carries on as usual even over an existing local file
	t.Run("skipexisting_download_is_ignored", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "existing.txt")
		require.NoError(t, os.WriteFile(dest, []byte("stale local"), 0o644))

		_, err := client.DoGet(fed.Ctx, "pelican://"+host+"/public/existing.txt?skipexisting", dest, false)
		require.NoError(t, err)
		got, err := os.ReadFile(dest)
		require.NoError(t, err)
		assert.Equal(t, "remote content", string(got))
	})

	t.Run("config_parameter_with_overwrites_is_refused", func(t *testing.T) {
		require.NoError(t, param.Client_SkipExistingUploads.Set(true))
		require.NoError(t, param.Client_EnableOverwrites.Set(true))
		t.Cleanup(func() {
			require.NoError(t, param.Client_SkipExistingUploads.Set(false))
			require.NoError(t, param.Client_EnableOverwrites.Set(false))
		})

		_, err := client.DoPut(fed.Ctx, localPath, "pelican://"+host+"/public/existing.txt", false,
			client.WithToken(tkn))
		require.ErrorContains(t, err, "cannot be combined with Client.EnableOverwrites")
	})

	t.Run("skipexisting_with_overwrites_is_refused", func(t *testing.T) {
		require.NoError(t, param.Client_EnableOverwrites.Set(true))
		t.Cleanup(func() { require.NoError(t, param.Client_EnableOverwrites.Set(false)) })

		_, err := client.DoPut(fed.Ctx, localPath, "pelican://"+host+"/public/existing.txt?skipexisting", false,
			client.WithToken(tkn))
		require.ErrorContains(t, err, "cannot be combined with Client.EnableOverwrites")
	})

	got, err := os.ReadFile(stored)
	require.NoError(t, err)
	assert.Equal(t, "remote content", string(got))
}

// TestPluginUploadSkipExistingNeedsReadableToken uploads with ?skipexisting
// to a namespace without public reads, where the existence check needs a
// token that can read.  When a write-only token is found first, skip-existing
// passes it over for one that can also read; with only the write-only token,
// the upload fails rather than going ahead without knowing.
func TestPluginUploadSkipExistingNeedsReadableToken(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	fed := fed_test_utils.NewFedTest(t, `
Origin:
  StorageType: posixv2
  Exports:
    - FederationPrefix: /private
      Capabilities: ["Reads", "Writes", "Listings"]
    - FederationPrefix: /public
      Capabilities: ["PublicReads", "Reads", "Writes", "Listings"]
Director:
  MinStatResponse: 1
  MaxStatResponse: 1
`)
	host := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

	issuer, err := config.GetServerIssuerURL()
	require.NoError(t, err)
	makeToken := func(t *testing.T, scopes ...token_scopes.TokenScope) string {
		tokenConfig := token.NewWLCGToken()
		tokenConfig.Lifetime = time.Minute
		tokenConfig.Issuer = issuer
		tokenConfig.Subject = "origin"
		tokenConfig.AddAudienceAny()
		for _, scope := range scopes {
			resourceScope, err := scope.Path("/")
			require.NoError(t, err)
			tokenConfig.AddScopes(resourceScope)
		}
		tkn, err := tokenConfig.CreateToken()
		require.NoError(t, err)
		return tkn
	}
	writeOnly := makeToken(t, token_scopes.Wlcg_Storage_Create)
	readWrite := makeToken(t, token_scopes.Wlcg_Storage_Read, token_scopes.Wlcg_Storage_Create)

	var stored []string
	for _, export := range fed.Exports {
		path := filepath.Join(export.StoragePrefix, "existing.txt")
		require.NoError(t, os.WriteFile(path, []byte("remote content"), fs.FileMode(0644)))
		stored = append(stored, path)
	}
	localPath := filepath.Join(t.TempDir(), "existing.txt")
	require.NoError(t, os.WriteFile(localPath, []byte("local content"), fs.FileMode(0644)))

	upload := func(t *testing.T, prefix string) *classad.ClassAd {
		uploadUrl := url.URL{Scheme: "pelican", Host: host, Path: prefix + "/existing.txt", RawQuery: pelican_url.QuerySkipExisting}
		workChan := make(chan PluginTransfer, 1)
		workChan <- PluginTransfer{url: &uploadUrl, localFile: localPath}
		close(workChan)

		results := make(chan *classad.ClassAd, 5)
		egrp, ctx := errgroup.WithContext(fed.Ctx)
		egrp.Go(func() error {
			return runPluginWorker(ctx, true, workChan, results)
		})
		var ads []*classad.ClassAd
		for resultAd := range results {
			ads = append(ads, resultAd)
		}
		require.NoError(t, egrp.Wait())
		require.Len(t, ads, 1)
		return ads[0]
	}

	// BEARER_TOKEN is discovered before BEARER_TOKEN_FILE, so the write-only token is found first
	t.Setenv("BEARER_TOKEN", writeOnly)

	t.Run("prefers_token_that_can_read", func(t *testing.T) {
		tokenFile := filepath.Join(t.TempDir(), "token")
		require.NoError(t, os.WriteFile(tokenFile, []byte(readWrite), 0o600))
		t.Setenv("BEARER_TOKEN_FILE", tokenFile)

		resultAd := upload(t, "/private")
		transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
		require.True(t, ok)
		assert.True(t, transferSuccess)
	})

	t.Run("write_only_token_fails_without_uploading", func(t *testing.T) {
		resultAd := upload(t, "/private")
		transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)
		transferError, ok := classad.GetAs[string](resultAd, "TransferError")
		require.True(t, ok)
		assert.Contains(t, transferError, "storage.read")
		retryable, ok := classad.GetAs[bool](resultAd, "TransferRetryable")
		require.True(t, ok)
		assert.False(t, retryable, "retrying cannot give the token a scope it lacks")
	})

	// Anyone may check existence where reads are public, so a token that can only write is all the upload asks for
	t.Run("write_only_token_suffices_with_public_reads", func(t *testing.T) {
		hook := logrustest.NewLocal(log.StandardLogger())
		t.Cleanup(hook.Reset)

		resultAd := upload(t, "/public")
		transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
		require.True(t, ok)
		assert.True(t, transferSuccess)
		for _, entry := range hook.AllEntries() {
			assert.NotContains(t, entry.Message, "does not appear to be acceptable")
		}
	})

	for _, path := range stored {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "remote content", string(got))
	}
}

// We ran into a bug where the start time for the transfer was not recorded correctly and was almost always the same as the end time
// (since they were set at similar sections of code). This test ensures that they are different and that the start time is before the end time.
func TestPluginCorrectStartAndEndTime(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetOriginExports()
	defer server_utils.ResetTestState()
	var storageName string

	// Set up our http backend so that we can sleep during transfer
	body := "Hello, World!"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" && r.URL.Path == storageName {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusOK)
			return
		} else if r.Method == "GET" && r.URL.Path == storageName {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusPartialContent)
			time.Sleep(1 * time.Second)
			_, err := w.Write([]byte(body))
			require.NoError(t, err)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	require.NoError(t, param.Origin_HttpServiceUrl.Set(srv.URL))

	fed := fed_test_utils.NewFedTest(t, httpsOriginConfig)
	storageName = fed.Exports[0].StoragePrefix + "/hello_world"
	discoveryHost := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

	downloadUrl := url.URL{
		Scheme: "pelican",
		Host:   discoveryHost,
		Path:   "/my-prefix/hello_world",
	}

	tmpPath := t.TempDir()
	workChan := make(chan PluginTransfer, 2)
	workChan <- PluginTransfer{url: &downloadUrl, localFile: tmpPath}
	close(workChan)

	results := make(chan *classad.ClassAd, 5)
	fed.Egrp.Go(func() error {
		return runPluginWorker(fed.Ctx, false, workChan, results)
	})

	done := false
	for !done {
		select {
		case <-fed.Ctx.Done():
			done = true
		case resultAd, ok := <-results:
			if !ok {
				done = true
				break
			}
			// Process results as soon as we get them
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.True(t, transferSuccess)

			// Assert that our start time is different from end time (and less than the end time)
			startTime, ok := classad.GetAs[int64](resultAd, "TransferStartTime")
			require.True(t, ok)
			assert.True(t, startTime > 0)

			endTime, ok := classad.GetAs[int64](resultAd, "TransferEndTime")
			require.True(t, ok)
			assert.True(t, endTime > 0)
			require.True(t, startTime < endTime)
		}
	}
}

// Test the functionality of the failTransfer function, ensuring the proper classads are being set and returned
func TestFailTransfer(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	// Test when we call failTransfer with an upload
	t.Run("TestWithUpload", func(t *testing.T) {
		results := make(chan *classad.ClassAd, 1)
		failTransfer("pelican://some/example.txt", "/path/to/local.txt", results, true, errors.New("test error"))
		result := <-results

		// Check TransferUrl set
		transferUrl, ok := classad.GetAs[string](result, "TransferUrl")
		require.True(t, ok)
		assert.Equal(t, "pelican://some/example.txt", transferUrl)

		// Check TransferType set
		transferType, ok := classad.GetAs[string](result, "TransferType")
		require.True(t, ok)
		assert.Equal(t, "upload", transferType)

		// Check TransferFileName set
		transferFileName, ok := classad.GetAs[string](result, "TransferFileName")
		require.True(t, ok)
		assert.Equal(t, "local.txt", transferFileName)

		// Check TransferRetryable set
		transferRetryable, ok := classad.GetAs[bool](result, "TransferRetryable")
		require.True(t, ok)
		assert.False(t, transferRetryable)

		// Check TransferSuccess set
		transferSuccess, ok := classad.GetAs[bool](result, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)

		// Check TransferError set
		transferError, ok := classad.GetAs[string](result, "TransferError")
		require.True(t, ok)
		assert.Equal(t, "test error", transferError)

		// Check DeveloperData is now populated
		devData, ok := classad.GetAs[*classad.ClassAd](result, "DeveloperData")
		require.True(t, ok)
		attempts, ok := classad.GetAs[int](devData, "Attempts")
		require.True(t, ok)
		assert.Equal(t, 1, attempts)
		transferError1, ok := classad.GetAs[string](devData, "TransferError1")
		require.True(t, ok)
		assert.Equal(t, "test error", transferError1)
		isRetryable1, ok := classad.GetAs[bool](devData, "IsRetryable1")
		require.True(t, ok)
		assert.False(t, isRetryable1)
		pelicanClientVersion, ok := classad.GetAs[string](devData, "PelicanClientVersion")
		require.True(t, ok)
		assert.NotEmpty(t, pelicanClientVersion)

		// Check TransferErrorData is now populated (bug fix)
		errorDataList, ok := classad.GetAs[[]*classad.ClassAd](result, "TransferErrorData")
		require.True(t, ok)
		require.Equal(t, 1, len(errorDataList))
	})

	// Test when we call failTransfer with a download
	t.Run("TestWithDownload", func(t *testing.T) {
		results := make(chan *classad.ClassAd, 1)
		failTransfer("pelican://some/example.txt", "/path/to/local.txt", results, false, errors.New("test error"))
		result := <-results

		// Check TransferUrl set
		transferUrl, ok := classad.GetAs[string](result, "TransferUrl")
		require.True(t, ok)
		assert.Equal(t, "pelican://some/example.txt", transferUrl)

		// Check TransferType set
		transferType, ok := classad.GetAs[string](result, "TransferType")
		require.True(t, ok)
		assert.Equal(t, "download", transferType)

		// Check TransferFileName set
		transferFileName, ok := classad.GetAs[string](result, "TransferFileName")
		require.True(t, ok)
		assert.Equal(t, "example.txt", transferFileName)

		// Check TransferRetryable set
		transferRetryable, ok := classad.GetAs[bool](result, "TransferRetryable")
		require.True(t, ok)
		assert.False(t, transferRetryable)

		// Check TransferSuccess set
		transferSuccess, ok := classad.GetAs[bool](result, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)

		// Check TransferError set
		transferError, ok := classad.GetAs[string](result, "TransferError")
		require.True(t, ok)
		assert.Equal(t, "test error", transferError)
	})

	// Test when we call failTransfer with a retryable error
	t.Run("TestWithRetry", func(t *testing.T) {
		results := make(chan *classad.ClassAd, 1)
		failTransfer("pelican://some/example.txt", "/path/to/local.txt", results, false, error_codes.NewTransfer_SlowTransferError(&client.SlowTransferError{}))
		result := <-results

		// Check TransferUrl set
		transferUrl, ok := classad.GetAs[string](result, "TransferUrl")
		require.True(t, ok)
		assert.Equal(t, "pelican://some/example.txt", transferUrl)

		// Check TransferType set
		transferType, ok := classad.GetAs[string](result, "TransferType")
		require.True(t, ok)
		assert.Equal(t, "download", transferType)

		// Check TransferFileName set
		transferFileName, ok := classad.GetAs[string](result, "TransferFileName")
		require.True(t, ok)
		assert.Equal(t, "example.txt", transferFileName)

		// Check TransferRetryable set
		transferRetryable, ok := classad.GetAs[bool](result, "TransferRetryable")
		require.True(t, ok)
		assert.True(t, transferRetryable)

		// Check TransferSuccess set
		transferSuccess, ok := classad.GetAs[bool](result, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)

		// Check TransferError set
		transferError, ok := classad.GetAs[string](result, "TransferError")
		require.True(t, ok)
		assert.Contains(t, transferError, "cancelled transfer, too slow; detected speed=0 B/s, total transferred=0 B, total transfer time=0s, cache miss")
	})

	// Test that DeveloperData and TransferErrorData are populated for director timeout errors
	t.Run("TestDirectorTimeoutError", func(t *testing.T) {
		results := make(chan *classad.ClassAd, 1)
		innerErr := errors.New("Get \"https://osdf-director.osg-htc.org/test\": dial tcp 128.105.82.132:443: i/o timeout")
		directorErr := error_codes.NewTransfer_DirectorTimeoutError(innerErr)
		failTransfer("osdf://test/file", "/path/to/local.txt", results, false, directorErr)
		result := <-results

		// Check that DeveloperData exists and has expected fields
		developerData, ok := classad.GetAs[*classad.ClassAd](result, "DeveloperData")
		require.True(t, ok)
		version, ok := classad.GetAs[string](developerData, "PelicanClientVersion")
		require.True(t, ok)
		assert.NotEmpty(t, version)
		attempts, ok := classad.GetAs[int](developerData, "Attempts")
		require.True(t, ok)
		assert.Equal(t, 1, attempts)
		// Check that TransferErrorData exists and has expected fields
		transferErrorDataList, ok := classad.GetAs[[]*classad.ClassAd](result, "TransferErrorData")
		require.True(t, ok)
		require.Len(t, transferErrorDataList, 1)
		errorType, ok := classad.GetAs[string](transferErrorDataList[0], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", errorType)
		// PelicanErrorCode and Retryable are stored inside the nested DeveloperData
		teDevData, ok := classad.GetAs[*classad.ClassAd](transferErrorDataList[0], "DeveloperData")
		require.True(t, ok)
		errorCode, ok := classad.GetAs[int64](teDevData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(directorErr.Code()), errorCode)
		errType, ok := classad.GetAs[string](transferErrorDataList[0], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", errType)

		// Check Retryable
		retryable, ok := classad.GetAs[bool](teDevData, "Retryable")
		require.True(t, ok)
		assert.Equal(t, directorErr.IsRetryable(), retryable)
	})

	// Test that DeveloperData and TransferErrorData are populated for file not found errors
	t.Run("TestFileNotFoundError", func(t *testing.T) {
		results := make(chan *classad.ClassAd, 1)
		innerErr := errors.New("local object \"/path/to/missing.txt\" does not exist")
		fileNotFoundErr := error_codes.NewSpecification_FileNotFoundError(innerErr)
		failTransfer("osdf://test/file", "/path/to/missing.txt", results, true, fileNotFoundErr)
		result := <-results

		// Check that DeveloperData exists
		developerData, ok := classad.GetAs[*classad.ClassAd](result, "DeveloperData")
		require.True(t, ok)
		version, ok := classad.GetAs[string](developerData, "PelicanClientVersion")
		require.True(t, ok)
		assert.NotEmpty(t, version)
		attempts, ok := classad.GetAs[int](developerData, "Attempts")
		require.True(t, ok)
		assert.Equal(t, 1, attempts)

		// Check that TransferErrorData exists and has expected fields
		transferErrorDataList, ok := classad.GetAs[[]*classad.ClassAd](result, "TransferErrorData")
		require.True(t, ok)
		require.Equal(t, 1, len(transferErrorDataList))
		errorType, ok := classad.GetAs[string](transferErrorDataList[0], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Specification", errorType)
		teDevData, ok := classad.GetAs[*classad.ClassAd](transferErrorDataList[0], "DeveloperData")
		require.True(t, ok)
		errorCode, ok := classad.GetAs[int64](teDevData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(fileNotFoundErr.Code()), errorCode)

		// Check ErrorType
		errType, ok := classad.GetAs[string](transferErrorDataList[0], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Specification", errType)

		// Check Retryable
		retryable, ok := classad.GetAs[bool](teDevData, "Retryable")
		require.True(t, ok)
		assert.Equal(t, fileNotFoundErr.IsRetryable(), retryable)
	})
}

// Test that addDataToClassAd includes DirectorDecision in DeveloperData when
// the TransferResults carry a non-nil DirectorDecision.
func TestAddDataToClassAdDirectorDecision(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	redirectInfo := &server_structs.RedirectInfo{
		ClientInfo: server_structs.ClientRedirectInfo{
			Coordinate: server_structs.Coordinate{Lat: 43.07, Long: -89.41},
			IpAddr:     "1.2.3.4",
		},
		ServersInfo:        map[string]*server_structs.ServerRedirectInfo{},
		DirectorSortMethod: "distance",
	}

	t.Run("WithDirectorDecision", func(t *testing.T) {
		resultAd := classad.New()
		result := &client.TransferResults{
			DirectorDecision: redirectInfo,
			Attempts:         []client.TransferResult{},
		}
		addDataToClassAd(resultAd, result, nil, 0, nil, nil)

		devData, ok := classad.GetAs[*classad.ClassAd](resultAd, "DeveloperData")
		require.True(t, ok, "DeveloperData should be present")

		decisionAd, ok := classad.GetAs[*classad.ClassAd](devData, "DirectorDecision")
		require.True(t, ok, "DirectorDecision should be present as a ClassAd in DeveloperData")
		sortMethod, ok := classad.GetAs[string](decisionAd, "DirectorSortMethod")
		require.True(t, ok)
		assert.Equal(t, "distance", sortMethod)
		clientInfo, ok := classad.GetAs[*classad.ClassAd](decisionAd, "ClientInfo")
		require.True(t, ok)
		ipAddr, ok := classad.GetAs[string](clientInfo, "IpAddr")
		require.True(t, ok)
		assert.Equal(t, "1.2.3.4", ipAddr)
	})

	t.Run("WithoutDirectorDecision", func(t *testing.T) {
		resultAd := classad.New()
		result := &client.TransferResults{
			Attempts: []client.TransferResult{},
		}
		addDataToClassAd(resultAd, result, nil, 0, nil, nil)

		devData, ok := classad.GetAs[*classad.ClassAd](resultAd, "DeveloperData")
		require.True(t, ok, "DeveloperData should be present")

		_, ok = classad.GetAs[*classad.ClassAd](devData, "DirectorDecision")
		assert.False(t, ok, "DirectorDecision should not be present when nil")
	})

	t.Run("NilResult", func(t *testing.T) {
		resultAd := classad.New()
		addDataToClassAd(resultAd, nil, errors.New("some error"), 1, nil, nil)

		devData, ok := classad.GetAs[*classad.ClassAd](resultAd, "DeveloperData")
		require.True(t, ok, "DeveloperData should be present")

		_, ok = classad.GetAs[*classad.ClassAd](devData, "DirectorDecision")
		assert.False(t, ok, "DirectorDecision should not be present for nil result")
	})
}

// Test that DirectorDecision appears in the transfer ad DeveloperData when
// Plugin.DirectorDecisionPercentage is set to 100 during an actual transfer.
func TestPluginDirectorDecision(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	dirName := t.TempDir()

	fed := fed_test_utils.NewFedTest(t, publicTestOrigin)
	host := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

	destDir := filepath.Join(fed.Exports[0].StoragePrefix, "test")
	require.NoError(t, os.MkdirAll(destDir, os.FileMode(0755)))
	err := os.WriteFile(filepath.Join(destDir, "decision_test.txt"), []byte("decision test content"), fs.FileMode(0644))
	require.NoError(t, err)

	downloadUrl := url.URL{
		Scheme: "pelican",
		Host:   host,
		Path:   "/test/test/decision_test.txt",
	}
	localPath := filepath.Join(dirName, "decision_test.txt")

	require.NoError(t, param.Plugin_DirectorDecisionPercentage.Set(100))

	workChan := make(chan PluginTransfer, 1)
	workChan <- PluginTransfer{url: &downloadUrl, localFile: localPath}
	close(workChan)

	results := make(chan *classad.ClassAd, 5)
	fed.Egrp.Go(func() error {
		return runPluginWorker(fed.Ctx, false, workChan, results)
	})

	done := false
	for !done {
		select {
		case <-fed.Ctx.Done():
			done = true
		case resultAd, ok := <-results:
			if !ok {
				done = true
				break
			}
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.True(t, transferSuccess)

			devData, ok := classad.GetAs[*classad.ClassAd](resultAd, "DeveloperData")
			require.True(t, ok, "DeveloperData should be present")

			decisionAd, ok := classad.GetAs[*classad.ClassAd](devData, "DirectorDecision")
			require.True(t, ok, "DirectorDecision should be present as a JSON string when percentage is 100")

			sortMethod, ok := classad.GetAs[string](decisionAd, "DirectorSortMethod")
			require.True(t, ok)
			assert.Equal(t, "distance", sortMethod)
		}
	}
}

// Test the createTransferError function for proper error classification
func TestCreateTransferError(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	// Test director timeout error
	t.Run("DirectorTimeoutError", func(t *testing.T) {
		innerErr := errors.New("Get \"https://osdf-director.osg-htc.org/test\": dial tcp 128.105.82.132:443: i/o timeout")
		err := error_codes.NewTransfer_DirectorTimeoutError(innerErr)
		transferError := createTransferError(err)

		errorType, ok := classad.GetAs[string](transferError, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", errorType)

		developerData, ok := classad.GetAs[*classad.ClassAd](transferError, "DeveloperData")
		require.True(t, ok)
		pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
		require.True(t, ok)

		assert.Equal(t, int64(err.Code()), pelicanErrorCode)
		// Full error type is stored inside DeveloperData
		devErrType, ok := classad.GetAs[string](developerData, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, err.ErrorType(), devErrType)
		errMsg, ok := classad.GetAs[string](developerData, "ErrorMessage")
		require.True(t, ok)
		assert.Contains(t, errMsg, "dial tcp")
		retryable, ok := classad.GetAs[bool](developerData, "Retryable")
		require.True(t, ok)
		assert.True(t, retryable)
	})

	// Test file not found error
	t.Run("FileNotFoundError", func(t *testing.T) {
		innerErr := errors.New("local object \"/path/to/file.txt\" does not exist")
		err := error_codes.NewSpecification_FileNotFoundError(innerErr)
		transferError := createTransferError(err)

		errorType, ok := classad.GetAs[string](transferError, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Specification", errorType)

		developerData, ok := classad.GetAs[*classad.ClassAd](transferError, "DeveloperData")
		require.True(t, ok)
		pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(err.Code()), pelicanErrorCode)
		devErrType, ok := classad.GetAs[string](developerData, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, err.ErrorType(), devErrType)
		errMsg, ok := classad.GetAs[string](developerData, "ErrorMessage")
		require.True(t, ok)
		assert.Contains(t, errMsg, "does not exist")
		retryable, ok := classad.GetAs[bool](developerData, "Retryable")
		require.True(t, ok)
		assert.Equal(t, err.IsRetryable(), retryable)
	})

	// Test 404 error
	t.Run("RemoteFileNotFoundError", func(t *testing.T) {
		innerErr := errors.New("server returned 404 Not Found")
		err := error_codes.NewSpecification_FileNotFoundError(innerErr)
		transferError := createTransferError(err)

		errorType, ok := classad.GetAs[string](transferError, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Specification", errorType)

		developerData, ok := classad.GetAs[*classad.ClassAd](transferError, "DeveloperData")
		require.True(t, ok)

		pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(err.Code()), pelicanErrorCode)

		devErrType, ok := classad.GetAs[string](developerData, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, err.ErrorType(), devErrType)

		errMsg, ok := classad.GetAs[string](developerData, "ErrorMessage")
		require.True(t, ok)
		assert.Contains(t, errMsg, "404 Not Found")

		retryable, ok := classad.GetAs[bool](developerData, "Retryable")
		require.True(t, ok)
		assert.Equal(t, err.IsRetryable(), retryable)
	})

	// Test slow transfer error
	t.Run("SlowTransferError", func(t *testing.T) {
		innerErr := &client.SlowTransferError{}
		err := error_codes.NewTransfer_SlowTransferError(innerErr)
		transferError := createTransferError(err)

		errorType, ok := classad.GetAs[string](transferError, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", errorType)

		developerData, ok := classad.GetAs[*classad.ClassAd](transferError, "DeveloperData")
		require.True(t, ok)
		pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
		require.True(t, ok)

		assert.Equal(t, int64(err.Code()), pelicanErrorCode)
		devErrType, ok := classad.GetAs[string](developerData, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, err.ErrorType(), devErrType)
		retryable, ok := classad.GetAs[bool](developerData, "Retryable")
		require.True(t, ok)
		assert.True(t, retryable)
	})

	// Test unprocessed error
	t.Run("UnprocessedError", func(t *testing.T) {
		err := errors.New("some random error message")
		transferError := createTransferError(err)

		developerData, ok := classad.GetAs[*classad.ClassAd](transferError, "DeveloperData")
		require.True(t, ok)
		pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
		require.True(t, ok)

		assert.Equal(t, int64(0), pelicanErrorCode)
		errorType, ok := classad.GetAs[string](transferError, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Unprocessed", errorType)
		errorMessage, ok := classad.GetAs[string](developerData, "ErrorMessage")
		require.True(t, ok)
		assert.Equal(t, "Unprocessed error type", errorMessage)
		retryable, ok := classad.GetAs[bool](developerData, "Retryable")
		require.True(t, ok)
		assert.Equal(t, client.IsRetryable(err), retryable)
		pelicanErrorType, ok := classad.GetAs[string](transferError, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Unprocessed", pelicanErrorType)
	})
}

// Test that addDataToClassAd classifies result-level (post-transfer) errors.
// A checksum mismatch is set on result.Error after the download attempts have all
// succeeded (attempt.Error == nil), so it must still populate TransferErrorData with
// the proper ErrorType/PelicanErrorCode rather than being reported with no code.
func TestAddDataToClassAdResultLevelError(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	// Checksum mismatch: attempts succeeded, error lives only on result.Error.
	t.Run("ChecksumMismatch", func(t *testing.T) {
		checksumErr := error_codes.NewTransfer_ChecksumMismatchError(errors.New("checksum mismatch for md5"))
		result := &client.TransferResults{
			Error: checksumErr,
			Attempts: []client.TransferResult{
				{Number: 0, Endpoint: "cache.example.com", TransferFileBytes: 1024},
			},
		}
		resultAd := classad.New()
		addDataToClassAd(resultAd, result, result.Error, len(result.Attempts), nil, nil)

		errorDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
		require.True(t, ok)
		require.Len(t, errorDataList, 1)

		errorType, ok := classad.GetAs[string](errorDataList[0], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", errorType)

		teDevData, ok := classad.GetAs[*classad.ClassAd](errorDataList[0], "DeveloperData")
		require.True(t, ok)
		errorCode, ok := classad.GetAs[int64](teDevData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(checksumErr.Code()), errorCode)
		devErrType, ok := classad.GetAs[string](teDevData, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, checksumErr.ErrorType(), devErrType)
	})

	// Regression: when a per-attempt error already captured the failure, the
	// result-level branch must not add a duplicate TransferErrorData entry.
	t.Run("PerAttemptErrorNotDuplicated", func(t *testing.T) {
		attemptErr := error_codes.NewContact_ConnectionSetupError(errors.New("connection refused"))
		result := &client.TransferResults{
			Error: attemptErr,
			Attempts: []client.TransferResult{
				{Number: 0, Endpoint: "cache.example.com", Error: attemptErr},
			},
		}
		resultAd := classad.New()
		addDataToClassAd(resultAd, result, result.Error, len(result.Attempts), nil, nil)

		errorDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
		require.True(t, ok)
		require.Len(t, errorDataList, 1)
	})

	// Failover then post-transfer failure: an early attempt fails (e.g. a stale cache
	// connection), a later attempt succeeds, and only then does the checksum fail. The
	// download-level error must not stand in for the fatal result-level error; both are
	// recorded, in the order they occurred (attempt errors first, result-level error last).
	t.Run("FailoverThenChecksumMismatch", func(t *testing.T) {
		connErr := error_codes.NewContact_ConnectionSetupError(errors.New("connection refused"))
		checksumErr := error_codes.NewTransfer_ChecksumMismatchError(errors.New("checksum mismatch for md5"))
		result := &client.TransferResults{
			// On a successful download the client clears the aggregate error and sets
			// result.Error only from post-transfer verification (the checksum failure).
			Error: checksumErr,
			Attempts: []client.TransferResult{
				{Number: 0, Endpoint: "cache.example.com", Error: connErr},
				{Number: 1, Endpoint: "origin.example.com", TransferFileBytes: 1024},
			},
		}
		resultAd := classad.New()
		addDataToClassAd(resultAd, result, result.Error, len(result.Attempts), nil, nil)

		errorDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
		require.True(t, ok)
		require.Len(t, errorDataList, 2)

		// Entry 0: the recovered per-attempt connection error.
		firstType, ok := classad.GetAs[string](errorDataList[0], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Contact", firstType)

		// Entry 1: the fatal result-level checksum error, carrying its ErrorType/code.
		secondType, ok := classad.GetAs[string](errorDataList[1], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", secondType)

		teDevData, ok := classad.GetAs[*classad.ClassAd](errorDataList[1], "DeveloperData")
		require.True(t, ok)
		errorCode, ok := classad.GetAs[int64](teDevData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(checksumErr.Code()), errorCode)
	})

	// Same as above but with multiple failed attempts before the successful one
	// (cacheA fails, cacheB fails, originC succeeds, then the checksum fails). Every
	// per-attempt error is recorded, followed by the fatal result-level error, all in
	// the order they occurred.
	t.Run("MultipleFailoversThenChecksumMismatch", func(t *testing.T) {
		cacheAErr := error_codes.NewContact_ConnectionSetupError(errors.New("cacheA: connection refused"))
		cacheBErr := error_codes.NewContact_ConnectionSetupError(errors.New("cacheB: connection reset"))
		checksumErr := error_codes.NewTransfer_ChecksumMismatchError(errors.New("checksum mismatch for md5"))
		result := &client.TransferResults{
			// The download ultimately succeeded on originC, so result.Error carries only
			// the post-transfer checksum failure, not the earlier attempt errors.
			Error: checksumErr,
			Attempts: []client.TransferResult{
				{Number: 0, Endpoint: "cacheA.example.com", Error: cacheAErr},
				{Number: 1, Endpoint: "cacheB.example.com", Error: cacheBErr},
				{Number: 2, Endpoint: "originC.example.com", TransferFileBytes: 1024},
			},
		}
		resultAd := classad.New()
		addDataToClassAd(resultAd, result, result.Error, len(result.Attempts), nil, nil)

		errorDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
		require.True(t, ok)
		require.Len(t, errorDataList, 3)

		// Entries 0 and 1: the two recovered per-attempt connection errors.
		for i := 0; i < 2; i++ {
			attemptType, ok := classad.GetAs[string](errorDataList[i], "ErrorType")
			require.True(t, ok)
			assert.Equal(t, "Contact", attemptType)
		}

		// Entry 2: the fatal result-level checksum error, carrying its ErrorType/code.
		lastType, ok := classad.GetAs[string](errorDataList[2], "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", lastType)

		teDevData, ok := classad.GetAs[*classad.ClassAd](errorDataList[2], "DeveloperData")
		require.True(t, ok)
		errorCode, ok := classad.GetAs[int64](teDevData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(checksumErr.Code()), errorCode)
	})
}

// Test recursive downloads from the plugin
func TestPluginRecursiveDownload(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	dirName := t.TempDir()

	fed := fed_test_utils.NewFedTest(t, publicTestOrigin)
	host := param.Server_Hostname.GetString() + ":" + strconv.Itoa(param.Server_WebPort.GetInt())

	// Drop the testFileContent into the origin directory
	destDir := filepath.Join(fed.Exports[0].StoragePrefix, "test")
	require.NoError(t, os.MkdirAll(destDir, os.FileMode(0755)))
	log.Debugln("Will create origin file at", destDir)
	err := os.WriteFile(filepath.Join(destDir, "test.txt"), []byte("test file content"), fs.FileMode(0644))
	require.NoError(t, err)
	downloadUrl1 := url.URL{
		Scheme:   "pelican",
		Host:     host,
		Path:     "/test/test",
		RawQuery: "recursive=true",
	}
	localPath1 := filepath.Join(dirName, "test.txt")
	err = os.WriteFile(filepath.Join(destDir, "test2.txt"), []byte("second test file content"), fs.FileMode(0644))
	require.NoError(t, err)

	// Test recursive download succeeds
	t.Run("TestRecursiveSuccess", func(t *testing.T) {
		workChan := make(chan PluginTransfer, 1)
		workChan <- PluginTransfer{url: &downloadUrl1, localFile: localPath1}
		//workChan <- PluginTransfer{url: &downloadUrl2, localFile: localPath2}
		close(workChan)

		results := make(chan *classad.ClassAd, 5)
		fed.Egrp.Go(func() error {
			return runPluginWorker(fed.Ctx, false, workChan, results)
		})

		resultAds := []*classad.ClassAd{}
		done := false
		for !done {
			select {
			case <-fed.Ctx.Done():
				done = true
			case resultAd, ok := <-results:
				if !ok {
					done = true
					break
				}
				// Process results as soon as we get them
				transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
				require.True(t, ok)
				assert.True(t, transferSuccess)
				resultAds = append(resultAds, resultAd)
			}
		}
		// Check we get 2 result ads back (each file has been downloaded)
		assert.Equal(t, 2, len(resultAds))
	})

	t.Run("TestRecursiveFailureDirNotFound", func(t *testing.T) {
		// Change the downloadUrl to be a path to a file instead of a directory
		downloadUrl1 := url.URL{
			Scheme:   "pelican",
			Host:     host,
			Path:     "/test/SomeDirectoryThatDoesNotExist",
			RawQuery: "recursive",
		}

		workChan := make(chan PluginTransfer, 1)
		workChan <- PluginTransfer{url: &downloadUrl1, localFile: localPath1}
		close(workChan)

		results := make(chan *classad.ClassAd, 5)
		err = runPluginWorker(fed.Ctx, false, workChan, results)
		assert.Error(t, err)
	})
}

func TestWriteOutfile(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	t.Run("TestOutfileSuccess", func(t *testing.T) {
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(t.TempDir(), "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		assert.NoError(t, err, "Error writing to temp file")
		defer tempFile.Close()
		defer os.Remove(tempFile.Name())

		// Set up test result ads
		var resultAds []*classad.ClassAd
		for i := 0; i < 4; i++ {
			resultAd := classad.New()
			err := resultAd.Set("TransferSuccess", true)
			assert.NoError(t, err)
			err = resultAd.Set("TransferLocalMachineName", "abcdefghijk")
			assert.NoError(t, err)
			err = resultAd.Set("TransferFileBytes", 12)
			assert.NoError(t, err)
			err = resultAd.Set("TransferTotalBytes", 27538253)
			assert.NoError(t, err)
			err = resultAd.Set("TransferUrl", "foo.txt")
			assert.NoError(t, err)
			resultAds = append(resultAds, resultAd)
		}
		success, retryable, err := writeOutfile(nil, resultAds, tempFile)
		assert.NoError(t, err)
		assert.True(t, success, "writeOutfile failed :(")
		assert.False(t, retryable, "writeOutfile returned retryable true when it should be false")
		tempFileContent, err := os.ReadFile(tempFile.Name())
		assert.NoError(t, err)

		// assert the output file contains some of our result ads
		assert.Contains(t, string(tempFileContent), "TransferFileBytes = 12;")
		assert.Contains(t, string(tempFileContent), "TransferTotalBytes = 27538253;")
		assert.Contains(t, string(tempFileContent), "TransferSuccess = true;")
		assert.Contains(t, string(tempFileContent), "TransferUrl = \"foo.txt\";")
	})

	t.Run("TestOutfileAlwaysIncludeUrlAndFileName", func(t *testing.T) {
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(t.TempDir(), "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		assert.NoError(t, err, "Error writing to temp file")
		defer tempFile.Close()
		defer os.Remove(tempFile.Name())

		// Set up test result ads
		var resultAds []*classad.ClassAd
		for i := 0; i < 4; i++ {
			resultAd := classad.New()
			err := resultAd.Set("TransferSuccess", true)
			assert.NoError(t, err)
			err = resultAd.Set("TransferLocalMachineName", "abcdefghijk")
			assert.NoError(t, err)
			err = resultAd.Set("TransferFileBytes", 12)
			assert.NoError(t, err)
			err = resultAd.Set("TransferTotalBytes", 27538253)
			assert.NoError(t, err)
			resultAds = append(resultAds, resultAd)
		}
		success, retryable, err := writeOutfile(nil, resultAds, tempFile)
		assert.NoError(t, err)
		assert.True(t, success, "writeOutfile failed :(")
		assert.False(t, retryable, "writeOutfile returned retryable true when it should be false")
		tempFileContent, err := os.ReadFile(tempFile.Name())
		assert.NoError(t, err)

		reader := classad.NewReader(bytes.NewReader(tempFileContent))
		reader.Next()

		readAd := reader.ClassAd()

		transferBytes, ok := classad.GetAs[int64](readAd, "TransferFileBytes")
		require.True(t, ok)
		assert.Equal(t, int64(12), transferBytes)
		transferTotalBytes, ok := classad.GetAs[int64](readAd, "TransferTotalBytes")
		require.True(t, ok)
		assert.Equal(t, int64(27538253), transferTotalBytes)
		transferSuccess, ok := classad.GetAs[bool](readAd, "TransferSuccess")
		require.True(t, ok)
		assert.True(t, transferSuccess)
	})

	t.Run("TestOutfileFailureNoRetry", func(t *testing.T) {
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(t.TempDir(), "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		assert.NoError(t, err, "Error writing to temp file")
		defer tempFile.Close()
		defer os.Remove(tempFile.Name())

		// Set up test result ads
		var resultAds []*classad.ClassAd
		for i := 0; i < 4; i++ {
			resultAd := classad.New()
			err := resultAd.Set("TransferSuccess", false)
			assert.NoError(t, err)
			err = resultAd.Set("TransferRetryable", false)
			assert.NoError(t, err)
			err = resultAd.Set("TransferLocalMachineName", "abcdefghijk")
			assert.NoError(t, err)
			err = resultAd.Set("TransferFileBytes", 12)
			assert.NoError(t, err)
			err = resultAd.Set("TransferTotalBytes", 27538253)
			assert.NoError(t, err)
			err = resultAd.Set("TransferUrl", "foo.txt")
			assert.NoError(t, err)
			resultAds = append(resultAds, resultAd)
		}
		success, retryable, err := writeOutfile(nil, resultAds, tempFile)
		assert.NoError(t, err)
		assert.False(t, success, "writeOutfile failed :(")
		assert.False(t, retryable, "writeOutfile returned retryable true when it should be false")
		tempFileContent, err := os.ReadFile(tempFile.Name())
		assert.NoError(t, err)

		reader := classad.NewReader(bytes.NewReader(tempFileContent))
		reader.Next()
		readAd := reader.ClassAd()

		transferBytes, ok := classad.GetAs[int64](readAd, "TransferFileBytes")
		require.True(t, ok)
		assert.Equal(t, int64(12), transferBytes)
		transferSuccess, ok := classad.GetAs[bool](readAd, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)
		transferRetryable, ok := classad.GetAs[bool](readAd, "TransferRetryable")
		require.True(t, ok)
		assert.False(t, transferRetryable)
		transferUrl, ok := classad.GetAs[string](readAd, "TransferUrl")
		require.True(t, ok)
		assert.Equal(t, "foo.txt", transferUrl)
	})

	t.Run("TestOutfileFailureWithRetry", func(t *testing.T) {
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(t.TempDir(), "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		assert.NoError(t, err, "Error writing to temp file")
		defer tempFile.Close()
		defer os.Remove(tempFile.Name())

		// Set up test result ads
		var resultAds []*classad.ClassAd
		for i := 0; i < 4; i++ {
			resultAd := classad.New()
			err := resultAd.Set("TransferSuccess", false)
			assert.NoError(t, err)
			err = resultAd.Set("TransferRetryable", true)
			assert.NoError(t, err)
			err = resultAd.Set("TransferLocalMachineName", "abcdefghijk")
			assert.NoError(t, err)
			err = resultAd.Set("TransferFileBytes", 12)
			assert.NoError(t, err)
			err = resultAd.Set("TransferTotalBytes", 27538253)
			assert.NoError(t, err)
			err = resultAd.Set("TransferUrl", "foo.txt")
			assert.NoError(t, err)
			resultAds = append(resultAds, resultAd)
		}
		success, retryable, err := writeOutfile(nil, resultAds, tempFile)
		assert.NoError(t, err)
		assert.False(t, success, "writeOutfile failed :(")
		assert.True(t, retryable, "writeOutfile returned retryable true when it should be true")
		tempFileContent, err := os.ReadFile(tempFile.Name())
		assert.NoError(t, err)

		reader := classad.NewReader(bytes.NewReader(tempFileContent))
		reader.Next()
		readAd := reader.ClassAd()

		transferBytes, ok := classad.GetAs[int64](readAd, "TransferFileBytes")
		require.True(t, ok)
		assert.Equal(t, int64(12), transferBytes)
		transferSuccess, ok := classad.GetAs[bool](readAd, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)
		transferRetryable, ok := classad.GetAs[bool](readAd, "TransferRetryable")
		require.True(t, ok)
		assert.True(t, transferRetryable)
	})

	// Test the check in writeOutfile if we have an error sent to the function and have an error in our resultAds
	// In this case, the TransferError should not be overwritten
	t.Run("TestAlreadyFailed", func(t *testing.T) {
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(t.TempDir(), "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		assert.NoError(t, err, "Error writing to temp file")
		defer tempFile.Close()
		defer os.Remove(tempFile.Name())

		// Set up test result ads
		var resultAds []*classad.ClassAd
		for i := 0; i < 4; i++ {
			resultAd := classad.New()
			err := resultAd.Set("TransferSuccess", false)
			assert.NoError(t, err)
			err = resultAd.Set("TransferError", "This is some error here")
			assert.NoError(t, err)
			resultAds = append(resultAds, resultAd)
		}
		writeErr := errors.New("This is the error that is passed to writeOutfile")
		success, _, err := writeOutfile(writeErr, resultAds, tempFile)
		assert.NoError(t, err)
		assert.False(t, success, "writeOutfile failed :(")
		tempFileContent, err := os.ReadFile(tempFile.Name())
		assert.NoError(t, err)

		reader := classad.NewReader(bytes.NewReader(tempFileContent))
		reader.Next()
		readAd := reader.ClassAd()

		// assert the output file contains some of our result ads
		transferSuccess, ok := classad.GetAs[bool](readAd, "TransferSuccess")
		require.True(t, ok)
		assert.False(t, transferSuccess)
		transferError, ok := classad.GetAs[string](readAd, "TransferError")
		require.True(t, ok)
		assert.Equal(t, "This is some error here", transferError)
	})

	// In this case, we have an error sent to writeOutFile but no errors in the resultAds, we want to ensure
	// TransferSuccess is false and TransferError is populated with the error
	t.Run("TestNotAlreadyFailed", func(t *testing.T) {
		// Drop the testFileContent into the origin directory
		tempFile, err := os.Create(filepath.Join(t.TempDir(), "test.txt"))
		assert.NoError(t, err, "Error creating temp file")
		assert.NoError(t, err, "Error writing to temp file")
		defer tempFile.Close()
		defer os.Remove(tempFile.Name())

		// Set up test result ads
		var resultAds []*classad.ClassAd
		for i := 0; i < 4; i++ {
			resultAd := classad.New()
			err := resultAd.Set("TransferSuccess", true)
			assert.NoError(t, err)
			resultAds = append(resultAds, resultAd)
		}
		writeErr := errors.New("This is the error that is passed to writeOutfile")
		success, _, err := writeOutfile(writeErr, resultAds, tempFile)
		assert.NoError(t, err)
		assert.False(t, success, "writeOutfile failed :(")
		tempFileContent, err := os.ReadFile(tempFile.Name())
		assert.NoError(t, err)

		// assert the output file contains some of our result ads
		assert.Contains(t, string(tempFileContent), "TransferSuccess = false;")
		assert.Contains(t, string(tempFileContent), "TransferError = \"This is the error that is passed to writeOutfile\";")
	})

}

// This test checks if the destination (local file) is parsed correctly
// and we get the direct path to the file or source added to the destination for directories
func TestParseDestination(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	// Create a temporary directory for testing
	tempDir, err := os.MkdirTemp("", "test")
	if err != nil {
		t.Fatal(err)
	}
	// clean up
	defer os.RemoveAll(tempDir)

	// Create a temporary file in the temporary directory
	tempFile, err := os.CreateTemp(tempDir, "test")
	if err != nil {
		t.Fatal(err)
	}
	tempFile.Close()

	tests := []struct {
		name     string
		transfer PluginTransfer
		want     string
		wantErr  bool
	}{
		{
			name: "destination is a directory",
			transfer: PluginTransfer{
				localFile: tempDir,
				url:       &url.URL{Path: "/path/to/source"},
			},
			want: filepath.Join(tempDir, "source"),
		},
		{
			// A source ending in "/.." has no usable base name; joining it onto
			// the sandbox directory would name the sandbox's parent.
			name: "destination is a directory and source ends in dot-dot",
			transfer: PluginTransfer{
				localFile: tempDir,
				url:       &url.URL{Path: "/path/to/source/.."},
			},
			wantErr: true,
		},
		{
			name: "destination is a file",
			transfer: PluginTransfer{
				localFile: tempFile.Name(),
				url:       &url.URL{Path: "/path/to/source"},
			},
			want: tempFile.Name(),
		},
		{
			name: "destination is unpacked file",
			transfer: PluginTransfer{
				localFile: filepath.Join(tempDir, "test.tar"),
				url:       &url.URL{Path: "/path/to/source", RawQuery: "pack=auto", Scheme: "pelican"},
			},
			want: tempDir,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseDestination(test.transfer)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestWriteTransferErrorMessage(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	currentDir, err := os.Getwd()
	require.NoError(t, err)

	tmpFile := currentDir + "/.machine.ad"

	testCases := []struct {
		name          string
		content       string
		resultMessage string
	}{
		{
			name: "TestTransferErrorMsgSiteAndHost",
			content: "GLIDEIN_ResourceName = \"TestResourceName\"" + "\n" +
				"GLIDEIN_Site = \"TestResourceSite\"" + "\n" +
				"GPUs = 0" + "\n" +
				"K8SNamespace = \"TestNamespaceName\"" + "\n" +
				"K8SPhysicalHostName = \"TestHostName\"" + "\n" +
				"K8SPodName = \"osg-direct-67854503-000001-xbr5r\"",
			resultMessage: "; Site: TestResourceSite; Hostname: TestHostName)",
		},
		{
			name: "TestTransferErrorMsgSite",
			content: "GLIDEIN_ResourceName = \"TestResourceName\"" + "\n" +
				"GLIDEIN_Site = \"TestResourceSite\"" + "\n" +
				"GPUs = 0",
			resultMessage: "; Site: TestResourceSite)",
		},
		{
			name: "TestTransferErrorMsgHost",
			content: "K8SNamespace = \"TestNamespaceName\"" + "\n" +
				"K8SPhysicalHostName = \"TestHostName\"" + "\n" +
				"K8SPodName = \"osg-direct-67854503-000001-xbr5r\"",
			resultMessage: "; Hostname: TestHostName)",
		},
		{
			name: "TestTransferErrorMsgNoSiteOrHost",
			content: "GLIDEIN_ResourceName = \"TestResourceName\"" + "\n" +
				"GPUs = 0" + "\n" +
				"K8SNamespace = \"TestNamespaceName\"" + "\n" +
				"K8SPodName = \"osg-direct-67854503-000001-xbr5r\"",
			resultMessage: ")",
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			err := os.WriteFile(tmpFile, []byte(test.content), 0644)
			require.NoError(t, err)
			defer os.Remove(tmpFile)

			errMsg := writeTransferErrorMessage("Test Error Message", "")
			baseResultMessage := fmt.Sprintf("Pelican Client Error: Test Error Message (Version: %s", config.GetVersion())
			require.Equal(t, errMsg, fmt.Sprintf("%s%s", baseResultMessage, test.resultMessage))
		})
	}
}

func TestTransferError404(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	// Isolate the test so it doesn't use system config
	require.NoError(t, param.ConfigBase.Set(t.TempDir()))
	err := config.InitClient()
	require.NoError(t, err)

	// Second server that returns 404
	secondServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer secondServer.Close()

	// First server returns Link header pointing to second server
	directorServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", secondServer.URL)
		w.Header().Set("X-Pelican-Namespace", "namespace=/test-namespace, require-token=false")
		linkHeader := fmt.Sprintf(`<%s>; rel="duplicate"; pri=1; depth=0`, secondServer.URL)
		w.Header().Set("Link", linkHeader)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer directorServer.Close()

	fInfo := pelican_url.FederationDiscovery{
		DirectorEndpoint: directorServer.URL,
	}

	require.NoError(t, param.TLSSkipVerify.Set(true))

	test_utils.MockFederationRoot(t, &fInfo, nil)
	ctx, _, egrp := test_utils.TestContext(context.Background(), t)
	objectUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	if err != nil {
		t.Fatalf("Error parsing URL: %v", err)
	}

	objectUrl.Path = "/test-namespace/object"
	objectUrl.Scheme = "pelican"

	workChan := make(chan PluginTransfer, 1)
	workChan <- PluginTransfer{url: objectUrl, localFile: "/tmp/targetfile"}
	close(workChan)
	results := make(chan *classad.ClassAd, 2)
	egrp.Go(func() error {
		return runPluginWorker(ctx, false, workChan, results)
	})

	done := false
	for !done {
		select {
		case <-ctx.Done():
			done = true
		case resultAd, ok := <-results:
			if !ok {
				done = true
				break
			}
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.False(t, transferSuccess)

			log.Debugln("Got result ad:", resultAd)

			errDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
			require.True(t, ok)
			require.Equal(t, 1, len(errDataList))
			errData := errDataList[0]
			errorType, ok := classad.GetAs[string](errData, "ErrorType")
			require.True(t, ok)
			assert.Equal(t, "Specification", errorType)
			developerData, ok := classad.GetAs[*classad.ClassAd](errData, "DeveloperData")
			require.True(t, ok)

			// Create the expected error to get the expected values
			// Simulate what the actual code does: StatusCodeError gets wrapped
			sce := client.StatusCodeError(http.StatusNotFound)
			expectedErr := error_codes.NewSpecification_FileNotFoundError(&sce)

			pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
			require.True(t, ok)
			assert.Equal(t, int64(expectedErr.Code()), pelicanErrorCode)

			pelicanErrorMessage, ok := classad.GetAs[string](developerData, "ErrorMessage")
			require.True(t, ok)
			assert.Contains(t, pelicanErrorMessage, expectedErr.Unwrap().Error())

			pelicanErrorType, ok := classad.GetAs[string](developerData, "ErrorType")
			require.True(t, ok)
			assert.Equal(t, expectedErr.ErrorType(), pelicanErrorType)

			retryable, ok := classad.GetAs[bool](developerData, "Retryable")
			require.True(t, ok)
			assert.Equal(t, expectedErr.IsRetryable(), retryable)
		}
	}
}

func TestTransferErrorSlowTransfer(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	// Isolate the test so it doesn't use system config
	require.NoError(t, param.ConfigBase.Set(t.TempDir()))
	err := config.InitClient()
	require.NoError(t, err)

	// Create a server that sends data very slowly
	body := strings.Repeat("Hello, World!", 1000) // ~13KB of data
	slowServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		// Write small chunks with long delays to ensure we trigger the slow transfer detection
		chunk := make([]byte, 100)
		for i := 0; i < len(body); i += len(chunk) {
			end := i + len(chunk)
			if end > len(body) {
				end = len(body)
			}
			time.Sleep(500 * time.Millisecond) // Long delay between chunks
			_, err := w.Write([]byte(body[i:end]))
			if err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	defer slowServer.Close()

	// Create a director server that points to our slow server
	directorServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", slowServer.URL+r.URL.Path)
		w.Header().Set("X-Pelican-Namespace", "namespace=/test-namespace, require-token=false")
		linkHeader := fmt.Sprintf(`<%s%s>; rel="duplicate"; pri=1; depth=0`, slowServer.URL, r.URL.Path)
		w.Header().Set("Link", linkHeader)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer directorServer.Close()

	// Set up federation info pointing to our slow server
	fInfo := pelican_url.FederationDiscovery{
		DirectorEndpoint: directorServer.URL,
	}

	require.NoError(t, param.TLSSkipVerify.Set(true))
	require.NoError(t, param.Client_StoppedTransferTimeout.Set(1*time.Second))
	require.NoError(t, param.Client_MinimumDownloadSpeed.Set(10000))                  // 10KB/s minimum speed
	require.NoError(t, param.Client_SlowTransferWindow.Set(500*time.Millisecond))     // Short window to detect slow transfer quickly
	require.NoError(t, param.Client_SlowTransferRampupTime.Set(100*time.Millisecond)) // Short rampup time

	test_utils.MockFederationRoot(t, &fInfo, nil)
	ctx, _, egrp := test_utils.TestContext(context.Background(), t)
	objectUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	require.NoError(t, err)

	objectUrl.Path = "/test-namespace/object"
	objectUrl.Scheme = "pelican"

	workChan := make(chan PluginTransfer, 1)
	workChan <- PluginTransfer{url: objectUrl, localFile: "/tmp/targetfile"}
	close(workChan)
	results := make(chan *classad.ClassAd, 2)
	egrp.Go(func() error {
		return runPluginWorker(ctx, false, workChan, results)
	})

	done := false
	for !done {
		select {
		case <-ctx.Done():
			done = true
		case resultAd, ok := <-results:
			if !ok {
				done = true
				break
			}
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.False(t, transferSuccess)

			errDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
			require.True(t, ok)
			require.Equal(t, 1, len(errDataList))
			errData := errDataList[0]
			errorType, ok := classad.GetAs[string](errData, "ErrorType")
			require.True(t, ok)
			assert.Equal(t, "Transfer", errorType)

			// Create the expected error to get the expected values
			expectedErr := error_codes.NewTransfer_SlowTransferError(nil)

			// Check top-level ErrorType (should be base type like "Transfer")
			assert.Equal(t, "Transfer", errorType)

			developerData, ok := classad.GetAs[*classad.ClassAd](errData, "DeveloperData")
			require.True(t, ok)
			pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
			require.True(t, ok)
			assert.Equal(t, int64(expectedErr.Code()), pelicanErrorCode)

			retryable, ok := classad.GetAs[bool](developerData, "Retryable")
			require.True(t, ok)
			assert.Equal(t, expectedErr.IsRetryable(), retryable)

			pelicanErrorType, ok := classad.GetAs[string](developerData, "ErrorType")
			require.True(t, ok)
			assert.Equal(t, expectedErr.ErrorType(), pelicanErrorType)
		}
	}
}

func TestTransferErrorDirectorTimeout(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	testErr := errors.New("dial tcp 128.105.82.132:443: i/o timeout")
	testErr = errors.Wrap(testErr, "error while querying the director at https://osdf-director.osg-htc.org")
	testErr = error_codes.NewTransfer_DirectorTimeoutError(testErr)

	results := make(chan *classad.ClassAd, 1)
	failTransfer("osdf://osg-htc.org/chtc/PUBLIC/test.txt", "/tmp/test.txt", results, false, testErr)
	resultAd := <-results

	// Basic fields should be set
	transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
	require.True(t, ok)
	assert.False(t, transferSuccess)

	transferRetryable, ok := classad.GetAs[bool](resultAd, "TransferRetryable")
	require.True(t, ok)
	assert.True(t, transferRetryable, "Director timeout should be retryable")

	// Verify DeveloperData is populated
	devData, ok := classad.GetAs[*classad.ClassAd](resultAd, "DeveloperData")
	require.True(t, ok)
	attempts, ok := classad.GetAs[int](devData, "Attempts")
	require.True(t, ok)
	assert.Equal(t, 1, attempts)
	transferError1, ok := classad.GetAs[string](devData, "TransferError1")
	require.True(t, ok)
	assert.NotEmpty(t, transferError1)
	isRetryable1, ok := classad.GetAs[bool](devData, "IsRetryable1")
	require.True(t, ok)
	assert.Equal(t, true, isRetryable1, "Director timeout should be retryable")
	pelicanClientVersion, ok := classad.GetAs[string](devData, "PelicanClientVersion")
	require.True(t, ok)
	assert.NotEmpty(t, pelicanClientVersion)

	// Verify TransferErrorData is populated
	errDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
	require.True(t, ok)
	require.Equal(t, 1, len(errDataList))
	errData := errDataList[0]
	errorType, ok := classad.GetAs[string](errData, "ErrorType")
	require.True(t, ok)
	assert.Equal(t, "Transfer", errorType)
	developerData, ok := classad.GetAs[*classad.ClassAd](errData, "DeveloperData")
	require.True(t, ok)
	// Verify it's wrapped with Transfer.DirectorTimeout PelicanError
	expectedErr := error_codes.NewTransfer_DirectorTimeoutError(errors.New("timeout"))
	pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
	require.True(t, ok)
	assert.Equal(t, int64(expectedErr.Code()), pelicanErrorCode, "Should have Transfer.DirectorTimeout code 6005")

	pelicanErrorType, ok := classad.GetAs[string](developerData, "ErrorType")
	require.True(t, ok)
	assert.Equal(t, expectedErr.ErrorType(), pelicanErrorType, "Should be Transfer.DirectorTimeout")

	retryable, ok := classad.GetAs[bool](developerData, "Retryable")
	require.True(t, ok)
	assert.True(t, retryable, "Director timeout should be retryable")
}

func TestTransferErrorHeaderTimeout(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	// Isolate the test so it doesn't use system config
	require.NoError(t, param.ConfigBase.Set(t.TempDir()))
	err := config.InitClient()
	require.NoError(t, err)

	// Create a server that sleeps before sending any response
	timeoutServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			// HEAD requests succeed quickly so we can get past the director phase
			w.Header().Set("Content-Length", "13")
			w.WriteHeader(http.StatusOK)
			return
		}
		// Sleep longer than the response header timeout
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte("Hello, World!"))
		if err != nil {
			t.Errorf("Failed to write response: %v", err)
		}
	}))
	defer timeoutServer.Close()

	// Create a director server that points to our timeout server
	directorServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", timeoutServer.URL+r.URL.Path)
		w.Header().Set("X-Pelican-Namespace", "namespace=/test-namespace, require-token=false")
		linkHeader := fmt.Sprintf(`<%s%s>; rel="duplicate"; pri=1; depth=0`, timeoutServer.URL, r.URL.Path)
		w.Header().Set("Link", linkHeader)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer directorServer.Close()

	// Set up federation info pointing to our timeout server
	fInfo := pelican_url.FederationDiscovery{
		DirectorEndpoint: directorServer.URL,
	}

	require.NoError(t, param.TLSSkipVerify.Set(true))
	// Set a very short response header timeout to ensure we hit it first
	require.NoError(t, param.Transport_ResponseHeaderTimeout.SetString("100ms"))
	// Set a longer stopped transfer timeout to ensure we don't hit it first
	require.NoError(t, param.Client_StoppedTransferTimeout.SetString("30s"))
	// Set a longer idle timeout to ensure we don't hit it first
	require.NoError(t, param.Transport_IdleConnTimeout.SetString("30s"))
	// Set a longer TLS handshake timeout to ensure we don't hit it first
	require.NoError(t, param.Transport_TLSHandshakeTimeout.SetString("30s"))

	test_utils.MockFederationRoot(t, &fInfo, nil)
	ctx, _, egrp := test_utils.TestContext(context.Background(), t)
	objectUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	require.NoError(t, err)

	objectUrl.Path = "/test-namespace/object"
	objectUrl.Scheme = "pelican"

	workChan := make(chan PluginTransfer, 1)
	workChan <- PluginTransfer{url: objectUrl, localFile: "/tmp/targetfile"}
	close(workChan)
	results := make(chan *classad.ClassAd, 2)
	egrp.Go(func() error {
		return runPluginWorker(ctx, false, workChan, results)
	})

	done := false
	for !done {
		select {
		case <-ctx.Done():
			done = true
		case resultAd, ok := <-results:
			if !ok {
				done = true
				break
			}
			transferSuccess, ok := classad.GetAs[bool](resultAd, "TransferSuccess")
			require.True(t, ok)
			assert.False(t, transferSuccess)

			errDataList, ok := classad.GetAs[[]*classad.ClassAd](resultAd, "TransferErrorData")
			require.True(t, ok)
			require.Equal(t, 1, len(errDataList))
			errData := errDataList[0]
			errorType, ok := classad.GetAs[string](errData, "ErrorType")
			require.True(t, ok)
			assert.Equal(t, "Transfer", errorType)

			// Create the expected error to get the expected values
			expectedErr := error_codes.NewTransfer_HeaderTimeoutError(&client.HeaderTimeoutError{})

			// Check top-level ErrorType (should be base type like "Transfer")
			assert.Equal(t, "Transfer", errorType)

			developerData, ok := classad.GetAs[*classad.ClassAd](errData, "DeveloperData")
			require.True(t, ok)
			pelicanErrorCode, ok := classad.GetAs[int64](developerData, "PelicanErrorCode")
			require.True(t, ok)
			assert.Equal(t, int64(expectedErr.Code()), pelicanErrorCode)

			retryable, ok := classad.GetAs[bool](developerData, "Retryable")
			assert.True(t, ok)
			assert.Equal(t, expectedErr.IsRetryable(), retryable)

			pelicanErrorType, ok := classad.GetAs[string](developerData, "ErrorType")
			require.True(t, ok)
			assert.Equal(t, expectedErr.ErrorType(), pelicanErrorType)
		}
	}
}

// TestCreateTransferErrorThrottle pins the HTCondor result-ad contract for a
// transfer shed by a cache's fair scheduler (HTTP 429).
//
// The plugin protocol has no retry-delay field and the plugin must never sleep
// (HTCondor is timing it), so the backoff hint and the machine-parseable shed
// reason are only visible to external retriers and operators if they are
// carried in DeveloperData. Dropping either one leaves the job ad saying
// nothing more than "it failed", and a retrier has no way to distinguish an
// overloaded cache from an origin that is genuinely broken.
func TestCreateTransferErrorThrottle(t *testing.T) {
	newThrottle := func(reason string, retryAfter time.Duration, inner error) *client.CacheThrottleError {
		return &client.CacheThrottleError{
			Reason:     reason,
			RetryAfter: retryAfter,
			Endpoint:   "cache.example.org:8443",
			Err:        inner,
		}
	}

	t.Run("ReasonAndBackoffSurfaced", func(t *testing.T) {
		originSlow := error_codes.NewTransfer_OriginSlowError(errors.New("origin is over its share of the transfer pool"))
		throttled := newThrottle(string(client.ShedOriginSlow), 30*time.Second, originSlow)

		transferError := createTransferError(throttled)
		devData, ok := classad.GetAs[*classad.ClassAd](transferError, "DeveloperData")
		require.True(t, ok)

		retryAfterSeconds, ok := classad.GetAs[int64](devData, "RetryAfterSeconds")
		require.True(t, ok, "a throttled transfer must advertise its backoff hint")
		assert.Equal(t, int64(30), retryAfterSeconds)

		throttleReason, ok := classad.GetAs[string](devData, "ThrottleReason")
		require.True(t, ok, "a throttled transfer must advertise the shed reason")
		assert.Equal(t, string(client.ShedOriginSlow), throttleReason)

		// The shed classification must survive as the Pelican error code, so
		// the job ad distinguishes a slow origin from a generic transfer
		// failure.
		pelicanErrorCode, ok := classad.GetAs[int64](devData, "PelicanErrorCode")
		require.True(t, ok)
		assert.Equal(t, int64(6009), pelicanErrorCode)
		assert.Equal(t, int64(originSlow.Code()), pelicanErrorCode)

		// A shed request is worth retrying; if the ad said otherwise HTCondor
		// would give up on a transfer that would have succeeded moments later.
		retryable, ok := classad.GetAs[bool](devData, "Retryable")
		require.True(t, ok)
		assert.True(t, retryable)

		errorType, ok := classad.GetAs[string](devData, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer.OriginSlow", errorType)
		topErrorType, ok := classad.GetAs[string](transferError, "ErrorType")
		require.True(t, ok)
		assert.Equal(t, "Transfer", topErrorType)
	})

	t.Run("SubSecondBackoffRoundsUp", func(t *testing.T) {
		// Retry-After is whole seconds. A sub-second hint truncated to 0 reads
		// as "no hint given" rather than "retry almost immediately", so it must
		// round up.
		throttled := newThrottle(string(client.ShedCacheOverloaded), 500*time.Millisecond,
			error_codes.NewTransfer_CacheOverloadedError(errors.New("cache is shedding load")))

		devData, ok := classad.GetAs[*classad.ClassAd](createTransferError(throttled), "DeveloperData")
		require.True(t, ok)
		retryAfterSeconds, ok := classad.GetAs[int64](devData, "RetryAfterSeconds")
		require.True(t, ok)
		assert.Equal(t, int64(1), retryAfterSeconds)
	})

	t.Run("NoHintMeansNoAttribute", func(t *testing.T) {
		// A cache that shed the request without a Retry-After header leaves the
		// attribute out entirely rather than claiming a zero-second backoff.
		throttled := newThrottle(string(client.ShedOriginUnresponsive), 0,
			error_codes.NewTransfer_OriginUnresponsiveError(errors.New("origin is not answering")))

		devData, ok := classad.GetAs[*classad.ClassAd](createTransferError(throttled), "DeveloperData")
		require.True(t, ok)
		_, ok = classad.GetAs[int64](devData, "RetryAfterSeconds")
		assert.False(t, ok, "no backoff hint means no RetryAfterSeconds attribute")
		throttleReason, ok := classad.GetAs[string](devData, "ThrottleReason")
		require.True(t, ok)
		assert.Equal(t, string(client.ShedOriginUnresponsive), throttleReason)
	})

	t.Run("NonThrottleErrorHasNoThrottleAttributes", func(t *testing.T) {
		// The throttle attributes must be specific to a shed request; a
		// retrier keying off them would otherwise back off on failures that
		// have nothing to do with load.
		notFound := error_codes.NewSpecification_FileNotFoundError(errors.New("object does not exist"))

		devData, ok := classad.GetAs[*classad.ClassAd](createTransferError(notFound), "DeveloperData")
		require.True(t, ok)
		_, ok = classad.GetAs[int64](devData, "RetryAfterSeconds")
		assert.False(t, ok)
		_, ok = classad.GetAs[string](devData, "ThrottleReason")
		assert.False(t, ok)
	})

	t.Run("RetryableReachesTheExitCode", func(t *testing.T) {
		// The retryable flag on the result ad is what the plugin turns into
		// exit code 11, which is how HTCondor learns to reschedule the
		// transfer instead of holding the job.
		throttled := newThrottle(string(client.ShedOriginSlow), 30*time.Second,
			error_codes.NewTransfer_OriginSlowError(errors.New("origin is over its share of the transfer pool")))

		results := make(chan *classad.ClassAd, 1)
		failTransfer("pelican://example.org/namespace/object.txt", "/path/to/local.txt", results, false, throttled)
		resultAd := <-results

		transferRetryable, ok := classad.GetAs[bool](resultAd, "TransferRetryable")
		require.True(t, ok)
		assert.True(t, transferRetryable)

		tempFile, err := os.Create(filepath.Join(t.TempDir(), "results.ad"))
		require.NoError(t, err)
		defer tempFile.Close()
		success, retryable, err := writeOutfile(nil, []*classad.ClassAd{resultAd}, tempFile)
		require.NoError(t, err)
		assert.False(t, success)
		assert.True(t, retryable, "a shed transfer must be reported to HTCondor as retryable (exit code 11)")
	})
}
