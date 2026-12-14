//go:build client && !windows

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

package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pelicanplatform/pelican/client"
	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/fed_test_utils"
	"github.com/pelicanplatform/pelican/param"
	"github.com/pelicanplatform/pelican/pelican_url"
	"github.com/pelicanplatform/pelican/server_utils"
	"github.com/pelicanplatform/pelican/test_utils"
	"github.com/pelicanplatform/pelican/token"
	"github.com/pelicanplatform/pelican/token_scopes"
)

var (
	bothAuthOriginCfg = `
Origin:
  Exports:
    - FederationPrefix: /test
      StoragePrefix: /tmp/test
      Capabilities: [Reads, Writes, DirectReads, Listings]
`
)

// Helper function to get a temporary token file
func getTempTokenForTest(t *testing.T) (tempToken *os.File, tkn string) {
	require.NoError(t, param.IssuerKeysDirectory.Set(t.TempDir()))

	issuer, err := config.GetServerIssuerURL()
	require.NoError(t, err)

	// Create a token file
	tokenConfig := token.NewWLCGToken()
	tokenConfig.Lifetime = time.Minute
	tokenConfig.Issuer = issuer
	tokenConfig.Subject = "origin"
	tokenConfig.AddAudienceAny()

	scopes := []token_scopes.TokenScope{}
	readScope, err := token_scopes.Wlcg_Storage_Read.Path("/")
	assert.NoError(t, err)
	scopes = append(scopes, readScope)
	modScope, err := token_scopes.Wlcg_Storage_Modify.Path("/")
	assert.NoError(t, err)
	scopes = append(scopes, modScope)
	tokenConfig.AddScopes(scopes...)
	tkn, err = tokenConfig.CreateToken()
	assert.NoError(t, err)
	tmpTok := filepath.Join(t.TempDir(), "token")
	tempToken, err = os.OpenFile(tmpTok, os.O_CREATE|os.O_RDWR, 0644)
	assert.NoError(t, err, "Error opening the temp token file")
	_, err = tempToken.WriteString(tkn)
	assert.NoError(t, err, "Error writing to temp token file")

	return
}

// TestObjectPutToDirectoryInfersFilename tests that uploading to a directory
// infers the destination filename from the source file, similar to cp/scp behavior.
func TestObjectPutToDirectoryInfersFilename(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))

	server_utils.ResetTestState()
	defer server_utils.ResetTestState()

	// Use an authenticated origin configuration
	fed := fed_test_utils.NewFedTest(t, bothAuthOriginCfg)

	// Create test files
	testFileContent1 := "test file content for directory inference"
	tempFile1, err := os.CreateTemp(t.TempDir(), "test1-*.txt")
	require.NoError(t, err)
	defer os.Remove(tempFile1.Name())
	_, err = tempFile1.WriteString(testFileContent1)
	require.NoError(t, err)
	tempFile1.Close()

	testFileContent2 := "second test file content"
	tempFile2, err := os.CreateTemp(t.TempDir(), "test2-*.txt")
	require.NoError(t, err)
	defer os.Remove(tempFile2.Name())
	_, err = tempFile2.WriteString(testFileContent2)
	require.NoError(t, err)
	tempFile2.Close()

	// Get token
	tempToken, _ := getTempTokenForTest(t)
	defer tempToken.Close()
	defer os.Remove(tempToken.Name())

	// Disable progress bars
	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	namespacePrefix := fed.Exports[0].FederationPrefix
	discoveryUrl, err := url.Parse(param.Federation_DiscoveryUrl.GetString())
	require.NoError(t, err)
	host := discoveryUrl.Host

	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetContext(context.TODO())
		// Cobra only copies the root's context onto a subcommand whose own
		// context is nil, so putCmd would otherwise pin this test's
		// cancelled context for every later test in the package.
		putCmd.SetContext(nil)
	})

	// First upload a file to create a "directory" at the destination
	subdirUploadURL := fmt.Sprintf("pelican://%s%s/testdir/%s", host, namespacePrefix, filepath.Base(tempFile1.Name()))

	rootCmd.SetContext(fed.Ctx)
	rootCmd.SetArgs([]string{"object", "put", "-t", tempToken.Name(), tempFile1.Name(), subdirUploadURL})

	err = rootCmd.Execute()
	require.NoError(t, err)

	// Now test that uploading to just the namespace/testdir infers the filename
	dirUploadURL := fmt.Sprintf("pelican://%s%s/testdir", host, namespacePrefix)

	rootCmd.SetContext(fed.Ctx)
	rootCmd.SetArgs([]string{"object", "put", "-t", tempToken.Name(), tempFile2.Name(), dirUploadURL})

	err = rootCmd.Execute()
	require.NoError(t, err)

	// Verify the file was uploaded to testdir/<inferred-filename>
	inferredUploadURL := fmt.Sprintf("pelican://%s%s/testdir/%s", host, namespacePrefix, filepath.Base(tempFile2.Name()))

	downloadDir := t.TempDir()
	downloadPath := filepath.Join(downloadDir, "downloaded-file.txt")

	_, err = client.DoGet(fed.Ctx, inferredUploadURL, downloadPath, false, client.WithTokenLocation(tempToken.Name()))
	require.NoError(t, err)

	// Verify the downloaded file has the correct content
	downloadedContent, err := os.ReadFile(downloadPath)
	require.NoError(t, err)
	assert.Equal(t, testFileContent2, string(downloadedContent))
}

// putSemanticsCLIOriginConfig backs the CLI-level rows of the transfer
// semantics matrix.  The /nolist export withholds Listings so uploads can be
// exercised against a namespace whose destination pre-flight has nothing to
// answer with (row P10).
const putSemanticsCLIOriginConfig = `
Origin:
  StorageType: posixv2
  Exports:
    - FederationPrefix: /public
      Capabilities: ["PublicReads", "Writes", "Listings"]
    - FederationPrefix: /nolist
      Capabilities: ["PublicReads", "Writes"]
Director:
  MinStatResponse: 1
  MaxStatResponse: 1
`

// TestObjectPutSemanticsCLI pins the rows of
// docs/object-transfer-semantics.md that cmd/object_put.go implements rather
// than client.DoPut: filename inference into a collection (P3-cli), the
// multi-source container rules (P8, P9), a pre-flight that cannot answer
// (P10), and the flat layout a recursive upload has to keep (P6).
//
// Every subtest drives a command line that succeeds.  putMain reports failure
// by calling os.Exit, so failure paths cannot be asserted through rootCmd;
// they live in TestInferRemoteObjectName and in the library-level
// TestObjectTransferSemantics.
func TestObjectPutSemanticsCLI(t *testing.T) {
	t.Cleanup(test_utils.SetupTestLogging(t))
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	ft := fed_test_utils.NewFedTest(t, putSemanticsCLIOriginConfig)
	require.NotNil(t, ft)
	require.Len(t, ft.Exports, 2)

	require.NoError(t, param.Logging_Client_DisableProgressBars.Set(true))

	publicStorage := ft.Exports[0].StoragePrefix
	nolistStorage := ft.Exports[1].StoragePrefix
	remoteBase := fmt.Sprintf("pelican://%s:%d",
		param.Server_Hostname.GetString(), param.Server_WebPort.GetInt())

	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetContext(context.TODO())
	})

	// Cobra keeps flag values between Execute calls, and putMain reports a
	// failed upload with os.Exit -- a stale --token left behind by another
	// test in this package would take the whole test binary down here.  Set
	// every flag this test depends on before each run rather than trusting
	// what the last caller left.
	runPut := func(t *testing.T, args ...string) {
		t.Helper()
		// Not "pack": Set marks a flag as Changed, and putMain reads
		// Changed("pack") to mean "an archive was requested".
		for name, value := range map[string]string{
			"token": "", "dest-token": "", "recursive": "false", "dry-run": "false", "skip-existing": "false",
		} {
			require.NoError(t, putCmd.Flags().Set(name, value))
		}
		// Cobra propagates the root's context to a subcommand only while
		// the subcommand's own context is nil (command.go: `if cmd.ctx ==
		// nil`).  Once any test in this package has executed `object put`,
		// putCmd holds that test's context for the life of the process, so
		// setting it on rootCmd alone would silently run against a
		// cancelled federation.  Set it where it is read.
		rootCmd.SetContext(ft.Ctx)
		putCmd.SetContext(ft.Ctx)
		rootCmd.SetArgs(append([]string{"object", "put"}, args...))
		defer rootCmd.SetArgs(nil)
		require.NoError(t, rootCmd.Execute())
	}

	writeLocal := func(t *testing.T, dir, name, contents string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(contents), 0o644))
		return p
	}

	// The second upload of each pair would fail with "already exists" (row
	// P2) and take the test binary down through os.Exit, so returning at all
	// shows the skip; the unchanged contents show nothing was written.
	t.Run("P2_skip_put_file_to_existing_object_is_skipped", func(t *testing.T) {
		for name, second := range map[string]func(src, dest string) []string{
			"flag":  func(src, dest string) []string { return []string{"--skip-existing", src, dest} },
			"query": func(src, dest string) []string { return []string{src, dest + "?skipexisting"} },
		} {
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				dest := remoteBase + "/public/p2-skip-" + name + ".txt"
				stored := filepath.Join(publicStorage, "p2-skip-"+name+".txt")

				// Nothing is there yet, so the option must not get in the way.
				runPut(t, second(writeLocal(t, dir, "first.txt", "first body"), dest)...)
				got, err := os.ReadFile(stored)
				require.NoError(t, err)
				assert.Equal(t, "first body", string(got))

				runPut(t, second(writeLocal(t, dir, "second.txt", "second body"), dest)...)
				got, err = os.ReadFile(stored)
				require.NoError(t, err)
				assert.Equal(t, "first body", string(got), "an existing object must be left as it was")
			})
		}
	})

	t.Run("P6_skip_recursive_put_uploads_only_missing_objects", func(t *testing.T) {
		require.NoError(t, os.MkdirAll(filepath.Join(publicStorage, "p6-skip"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(publicStorage, "p6-skip", "old.txt"), []byte("old remote"), 0o644))

		tree := filepath.Join(t.TempDir(), "tree")
		require.NoError(t, os.MkdirAll(tree, 0o755))
		writeLocal(t, tree, "old.txt", "old local")
		writeLocal(t, tree, "new.txt", "new local")

		runPut(t, "--skip-existing", "-r", tree, remoteBase+"/public/p6-skip")

		got, err := os.ReadFile(filepath.Join(publicStorage, "p6-skip", "old.txt"))
		require.NoError(t, err)
		assert.Equal(t, "old remote", string(got), "an existing object must be left as it was")
		got, err = os.ReadFile(filepath.Join(publicStorage, "p6-skip", "new.txt"))
		require.NoError(t, err)
		assert.Equal(t, "new local", string(got))
	})

	t.Run("P3_cli_put_file_to_existing_collection_infers_object_name", func(t *testing.T) {
		require.NoError(t, os.MkdirAll(filepath.Join(publicStorage, "p3-cli"), 0o755))

		src := writeLocal(t, t.TempDir(), "inferred.txt", "p3 body")
		runPut(t, src, remoteBase+"/public/p3-cli")

		got, err := os.ReadFile(filepath.Join(publicStorage, "p3-cli", "inferred.txt"))
		require.NoError(t, err, "P3-cli: the object name is inferred from the local basename")
		assert.Equal(t, "p3 body", string(got))
	})

	t.Run("P8_cli_multiple_sources_to_existing_collection", func(t *testing.T) {
		require.NoError(t, os.MkdirAll(filepath.Join(publicStorage, "p8-coll"), 0o755))

		local := t.TempDir()
		first := writeLocal(t, local, "p8-a.txt", "AAA")
		second := writeLocal(t, local, "p8-b.txt", "BBB")
		runPut(t, first, second, remoteBase+"/public/p8-coll")

		gotA, err := os.ReadFile(filepath.Join(publicStorage, "p8-coll", "p8-a.txt"))
		require.NoError(t, err, "P8: every source lands under the collection by its own basename")
		assert.Equal(t, "AAA", string(gotA))
		gotB, err := os.ReadFile(filepath.Join(publicStorage, "p8-coll", "p8-b.txt"))
		require.NoError(t, err,
			"P8: the second source must not collide with the first on the write-once check")
		assert.Equal(t, "BBB", string(gotB))
	})

	t.Run("P9_cli_multiple_sources_to_nonexistent_path", func(t *testing.T) {
		local := t.TempDir()
		first := writeLocal(t, local, "p9-a.txt", "A9")
		second := writeLocal(t, local, "p9-b.txt", "B9")
		runPut(t, first, second, remoteBase+"/public/p9-new")

		gotA, err := os.ReadFile(filepath.Join(publicStorage, "p9-new", "p9-a.txt"))
		require.NoError(t, err,
			"P9: several sources make the destination a container even when it does not exist yet")
		assert.Equal(t, "A9", string(gotA))
		gotB, err := os.ReadFile(filepath.Join(publicStorage, "p9-new", "p9-b.txt"))
		require.NoError(t, err)
		assert.Equal(t, "B9", string(gotB))
	})

	t.Run("P6_cli_recursive_query_param_keeps_flat_layout", func(t *testing.T) {
		// client.DoPut enables recursion from `?recursive` as well as from
		// the flag, so the CLI has to read the query too.  Taking the
		// inference branch for a recursive upload would nest the tree
		// under basename(local) and break the layout object sync depends
		// on.
		require.NoError(t, os.MkdirAll(filepath.Join(publicStorage, "p6-query"), 0o755))

		local := t.TempDir()
		writeLocal(t, local, "leaf.txt", "leaf")
		runPut(t, local, remoteBase+"/public/p6-query?recursive")

		got, err := os.ReadFile(filepath.Join(publicStorage, "p6-query", "leaf.txt"))
		require.NoError(t, err, "P6: ?recursive lays entries flat under the collection")
		assert.Equal(t, "leaf", string(got))

		_, err = os.Stat(filepath.Join(publicStorage, "p6-query", filepath.Base(local)))
		assert.True(t, os.IsNotExist(err),
			"P6: must NOT nest under basename(local); would regress object sync")
	})

	t.Run("P6_cli_recursive_with_multiple_sources_keeps_flat_layout", func(t *testing.T) {
		// Several sources normally force container semantics, but a
		// recursive upload has to stay flat regardless: each tree's
		// contents merge into the collection without its own basename.
		require.NoError(t, os.MkdirAll(filepath.Join(publicStorage, "p6-multi"), 0o755))

		firstTree := t.TempDir()
		writeLocal(t, firstTree, "from-first.txt", "first")
		secondTree := t.TempDir()
		writeLocal(t, secondTree, "from-second.txt", "second")

		runPut(t, "-r", firstTree, secondTree, remoteBase+"/public/p6-multi")

		for name, want := range map[string]string{"from-first.txt": "first", "from-second.txt": "second"} {
			got, err := os.ReadFile(filepath.Join(publicStorage, "p6-multi", name))
			require.NoError(t, err, "P6: recursive sources merge flat into the collection")
			assert.Equal(t, want, string(got))
		}
		for _, tree := range []string{firstTree, secondTree} {
			_, err := os.Stat(filepath.Join(publicStorage, "p6-multi", filepath.Base(tree)))
			assert.True(t, os.IsNotExist(err),
				"P6: recursive uploads must NOT nest under basename(local), even with several sources")
		}
	})

	t.Run("P10_cli_upload_survives_a_namespace_without_listings", func(t *testing.T) {
		// The /nolist export grants writes but no listings, so the
		// destination pre-flight has nothing useful to report.  That must
		// not stop the upload: the destination is used exactly as given.
		src := writeLocal(t, t.TempDir(), "p10.txt", "p10 body")
		runPut(t, src, remoteBase+"/nolist/p10-object.txt")

		got, err := os.ReadFile(filepath.Join(nolistStorage, "p10-object.txt"))
		require.NoError(t, err,
			"P10: a pre-flight that cannot answer leaves the destination as given")
		assert.Equal(t, "p10 body", string(got))
	})
}

// TestInferRemoteObjectName covers the destination rewrite in isolation,
// including the sources it has to refuse.  putMain exits the process on
// failure, so the refusals cannot be reached through rootCmd.
func TestInferRemoteObjectName(t *testing.T) {
	destURL, err := url.Parse("pelican://example.org/namespace/collection?directread")
	require.NoError(t, err)

	t.Run("appends the local basename", func(t *testing.T) {
		got, err := inferRemoteObjectName(destURL, "/data/local/file.txt")
		require.NoError(t, err)
		assert.Equal(t, "pelican://example.org/namespace/collection/file.txt?directread", got)
	})

	t.Run("ignores a trailing separator on the source", func(t *testing.T) {
		got, err := inferRemoteObjectName(destURL, "/data/local/dir/")
		require.NoError(t, err)
		assert.Equal(t, "pelican://example.org/namespace/collection/dir?directread", got)
	})

	t.Run("escapes a name that would otherwise change the URL", func(t *testing.T) {
		// A '?' in a filename must be escaped into the path rather than
		// starting a query string the origin would act on.
		got, err := inferRemoteObjectName(destURL, "/data/local/odd name?recursive")
		require.NoError(t, err)
		assert.Equal(t,
			"pelican://example.org/namespace/collection/odd%20name%3Frecursive?directread", got)
	})

	for _, localSource := range []string{"/data/tree/..", "..", ".", "/", ""} {
		t.Run(fmt.Sprintf("refuses %q", localSource), func(t *testing.T) {
			// path.Join cleans its result, so a ".." here would resolve to
			// the parent of the collection the caller named.
			_, err := inferRemoteObjectName(destURL, localSource)
			require.Error(t, err, "a source with no object name to infer must be refused")
			assert.Contains(t, err.Error(), "cannot infer a remote object name")
		})
	}
}

// TestGetChecksumOptions is a table-driven unit test for the function
// getChecksumOptions(). Note that getChecksumOptions has 2 inputs: one
// is its parameter requireChecksum, the other is a global variable
// param.Client_DefaultChecksumAlgo. This test is a well-scoped unit test
// so it only needs to mint those values instead of caring about how they
// are populated.
func TestWithSkipExistingQuery(t *testing.T) {
	for _, tc := range []struct {
		name string
		dest string
		want string
	}{
		{name: "no query", dest: "pelican://fed.example/ns/obj", want: "pelican://fed.example/ns/obj?skipexisting"},
		{name: "other query", dest: "pelican://fed.example/ns/obj?recursive", want: "pelican://fed.example/ns/obj?recursive&skipexisting"},
		{name: "already set", dest: "pelican://fed.example/ns/obj?skipexisting", want: "pelican://fed.example/ns/obj?skipexisting"},
		{name: "bare path", dest: "/ns/obj", want: "/ns/obj?skipexisting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := withSkipExistingQuery(tc.dest)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)

			gotURL, err := url.Parse(got)
			require.NoError(t, err)
			assert.Contains(t, gotURL.Query(), pelican_url.QuerySkipExisting)
		})
	}

	_, err := withSkipExistingQuery("pelican://fed.example/%zz")
	assert.Error(t, err)
}

func TestCountSkipped(t *testing.T) {
	skipped, total := countSkipped(nil)
	assert.Zero(t, skipped)
	assert.Zero(t, total)

	skipped, total = countSkipped([][]client.TransferResults{
		{{Skipped: true}, {}},
		{},
		{{Skipped: true}},
	})
	assert.Equal(t, 2, skipped)
	assert.Equal(t, 3, total)
}

func TestGetChecksumOptions(t *testing.T) {
	// Clean up to ensure no global states leak in/out
	server_utils.ResetTestState()
	t.Cleanup(server_utils.ResetTestState)

	// The table (three special cases hard-encoded first)
	type testcase struct {
		name          string                  // Name of the subtest
		algoName      string                  // Name of the algo provided in the config yaml file
		reqChksum     bool                    // Is `--require-checksum` provided or not
		expectOptions []client.TransferOption // Expected result
		expectErr     bool                    // Expected error
	}
	testcases := []testcase{
		{"no algo provided", "", false, []client.TransferOption{}, false},
		{"bogus", "bogus", false, nil, true},
		{"--require-checksum only", "", true, []client.TransferOption{client.WithRequireChecksum()}, false},
	}

	// Then fill in the table with all valid checksum algorithms
	for _, reqChksum := range []bool{true, false} {
		for _, checksumTypeHttpDigest := range client.KnownChecksumTypesAsHttpDigest() {
			checksumType := client.ChecksumFromHttpDigest(checksumTypeHttpDigest)
			tt := testcase{
				fmt.Sprintf("%s is provided and --require-checksum is %v", checksumTypeHttpDigest, reqChksum),
				checksumTypeHttpDigest,
				reqChksum,
				[]client.TransferOption{client.WithRequireChecksum(), client.WithRequestChecksums([]client.ChecksumType{checksumType})},
				false,
			}
			testcases = append(testcases, tt)
		}
	}

	// Run tests in loop
	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			require.NoError(t, param.Client_DefaultChecksumAlgo.Set(testcase.algoName))
			options, err := getChecksumOptions(testcase.reqChksum)
			if testcase.expectErr {
				require.ErrorContains(t, err, "Valid algorithms are")
			} else {
				require.NoError(t, err)
			}
			assert.ElementsMatch(t, testcase.expectOptions, options, "TransferOption slice does not match")
		})
	}
}

// TestPutMainBindPFlags ensures that `--checksum-algorithm` is correctly bound to `Client.DefaultChecksumAlgo` config
func TestPutMainBindPFlags(t *testing.T) {
	server_utils.ResetTestState() // This reset pflags bind by viper
	t.Cleanup(server_utils.ResetTestState)

	// We need to re-bind the pflags with a helper function
	putMainBindPFlags(putCmd.Flags())
	require.NoError(t, viper.BindPFlag("config", rootCmd.PersistentFlags().Lookup("config")))

	// We swap the putMain with a stub to only test the helper, not other stuff in putMain
	// The goal is to test when config file and CLI flag is ready, helper can read the correct value
	var gotChecksumAlgo string
	savedRun := putCmd.Run
	putCmd.Run = func(cmd *cobra.Command, args []string) {
		require.NoError(t, config.InitClient()) // config is read here
		gotChecksumAlgo = param.Client_DefaultChecksumAlgo.GetString()
	}
	t.Cleanup(func() { putCmd.Run = savedRun })

	// Setup the path to temp pelican.yaml once and use it in all sub-tests
	cfgPath := filepath.Join(t.TempDir(), "p.yaml")

	type testcase struct {
		name     string // name of the sub-test
		cfgAlgo  string // checksum algorithm name in the temp pelican.yaml file, empty means no --config pelican.yaml is provided
		flagAlgo string // checksum algorithm name provided in CLI flag --checksum-algorithm, empty means not provided
		want     string // expected result
	}

	// Fill in the table of testcases
	testcases := make([]testcase, 0)
	algos := append(client.KnownChecksumTypesAsHttpDigest(), "")
	for _, algo4flag := range algos {
		for _, algo4yaml := range algos {
			// Construct test name and expected result
			var testname string
			var want string
			switch {
			case algo4flag == "" && algo4yaml != "":
				testname = "yaml only: " + algo4yaml
				want = algo4yaml
			case algo4flag != "" && algo4yaml == "":
				testname = "CLI flag only: " + algo4flag
				want = algo4flag
			case algo4flag != "" && algo4yaml != "":
				testname = "yaml: " + algo4yaml + ", CLI flag: " + algo4flag
				want = algo4flag
			default: // both are empty, skip the case entirely
				continue
			}

			// Construct testcase and append
			testcase := testcase{testname, algo4yaml, algo4flag, want}
			testcases = append(testcases, testcase)
		}
	}

	for _, tt := range testcases {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() {
				rootCmd.SetArgs(nil)
				putCmd.SetContext(nil)
				for _, fl := range []*pflag.Flag{putCmd.Flags().Lookup("checksum-algorithm"), rootCmd.PersistentFlags().Lookup("config")} {
					require.NoError(t, fl.Value.Set(fl.DefValue))
					fl.Changed = false
				}
			})

			// Construct CLI arguments and create pelican.yaml file if needed
			args := make([]string, 0)
			args = append(args, "object", "put")
			if tt.cfgAlgo != "" {
				args = append(args, "--config", cfgPath)
				require.NoError(t, os.WriteFile(cfgPath, []byte("Client:\n  DefaultChecksumAlgo: "+tt.cfgAlgo+"\n"), 0644))
			}
			if tt.flagAlgo != "" {
				args = append(args, "--checksum-algorithm", tt.flagAlgo)
			}
			if tt.cfgAlgo == "" && tt.flagAlgo == "" {
				require.Fail(t, "Checksum is provided by neither config yaml nor CLI flag.")
			}
			args = append(args, "dummy_src", "pelican://foo/bar")

			// Drive the test
			rootCmd.SetArgs(args)
			require.NoError(t, rootCmd.Execute())
			assert.Equal(t, tt.want, gotChecksumAlgo)
		})
	}
}
