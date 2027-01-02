/*
Copyright the Velero contributors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package backup

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	kbclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	factorymocks "github.com/velero-io/velero/pkg/client/mocks"
	"github.com/velero-io/velero/pkg/util"
)

func TestDownloadPreservesDestination(t *testing.T) {
	t.Run("in process", func(t *testing.T) { testDownloadPreservesDestination(t, false) })
	t.Run("subprocess", func(t *testing.T) { testDownloadPreservesDestination(t, true) })
}

func testDownloadPreservesDestination(t *testing.T, subprocess bool) {
	t.Helper()
	for _, test := range []struct {
		name     string
		force    bool
		existing bool
		response string
		success  bool
	}{
		{"forced HTTP failure", true, true, "http-error", false},
		{"forced interrupted response", true, true, "partial", false},
		{"forced successful replacement", true, true, "success", true},
		{"new failed download", false, false, "http-error", false},
		{"new forced failed download", true, false, "http-error", false},
		{"new forced successful download", true, false, "success", true},
		{"existing file without force", false, true, "success", false},
		{"new successful download", false, false, "success", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			output := filepath.Join(directory, "backup.tar.gz")
			if test.existing {
				require.NoError(t, os.WriteFile(output, []byte("previous archive"), 0600))
			}
			var err error
			if subprocess {
				command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDownloadOutputHelper$")
				command.Env = append(os.Environ(),
					"VELERO_DOWNLOAD_TEST_OUTPUT="+output,
					"VELERO_DOWNLOAD_TEST_RESPONSE="+test.response,
					fmt.Sprintf("VELERO_DOWNLOAD_TEST_FORCE=%t", test.force))
				logs, commandErr := command.CombinedOutput()
				t.Logf("%s", logs)
				err = commandErr
			} else {
				err = runDownloadOutput(t, output, test.response, test.force, nil, nil)
			}
			if test.success {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			if test.existing || test.success {
				content, err := os.ReadFile(output)
				require.NoError(t, err)
				expected := "previous archive"
				if test.success {
					expected = "new archive"
				}
				require.Equal(t, expected, string(content))
			} else {
				_, err := os.Stat(output)
				require.True(t, os.IsNotExist(err), "%v", err)
			}
			files, err := os.ReadDir(directory)
			require.NoError(t, err)
			for _, file := range files {
				require.Equal(t, "backup.tar.gz", file.Name(), "temporary download file leaked")
			}
		})
	}
}

func TestDownloadOutputHelper(t *testing.T) {
	output := os.Getenv("VELERO_DOWNLOAD_TEST_OUTPUT")
	if output == "" {
		t.Skip("subprocess helper")
	}
	if err := runDownloadOutput(t, output, os.Getenv("VELERO_DOWNLOAD_TEST_RESPONSE"), os.Getenv("VELERO_DOWNLOAD_TEST_FORCE") == "true", nil, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Exercise the same download path in process so package coverage includes it.
func runDownloadOutput(t *testing.T, output, response string, force bool, requests *int, beforeRequest func()) error {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch response {
		case "http-error":
			http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
		case "partial":
			w.Header().Set("Content-Length", "100")
			fmt.Fprint(w, "partial archive")
		default:
			fmt.Fprint(w, "new archive")
		}
	}))
	defer server.Close()
	client := fake.NewClientBuilder().WithScheme(util.VeleroScheme).
		WithObjects(builder.ForBackup("velero", "backup").Result()).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, client kbclient.WithWatch, obj kbclient.Object, opts ...kbclient.CreateOption) error {
				if requests != nil {
					*requests++
				}
				if beforeRequest != nil {
					beforeRequest()
				}
				request := obj.(*velerov1.DownloadRequest)
				request.Status.DownloadURL = server.URL
				return client.Create(ctx, request, opts...)
			},
		}).Build()
	factory := &factorymocks.Factory{}
	factory.On("Namespace").Return("velero")
	factory.On("KubebuilderClient").Return(client, nil)
	options := NewDownloadOptions()
	options.Output = output
	options.Force = force
	options.Timeout = time.Second
	require.NoError(t, options.Complete([]string{"backup"}))
	return options.Run(&cobra.Command{}, factory)
}

func TestForcedDownloadRejectsNonRegularDestination(t *testing.T) {
	for _, kind := range []string{"directory", "symlink", "dangling symlink"} {
		t.Run(kind, func(t *testing.T) {
			directory := t.TempDir()
			output := filepath.Join(directory, "backup.tar.gz")
			target := filepath.Join(directory, "target")
			switch kind {
			case "directory":
				require.NoError(t, os.Mkdir(output, 0700))
			case "symlink":
				require.NoError(t, os.WriteFile(target, []byte("previous archive"), 0600))
				fallthrough
			case "dangling symlink":
				if err := os.Symlink(target, output); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			}
			assertDownloadRejectsOutput(t, output)
			if kind == "symlink" {
				content, err := os.ReadFile(target)
				require.NoError(t, err)
				require.Equal(t, "previous archive", string(content))
			}
			if kind != "directory" {
				link, err := os.Readlink(output)
				require.NoError(t, err)
				require.Equal(t, target, link)
			}
		})
	}
}

func assertDownloadRejectsOutput(t *testing.T, output string) {
	t.Helper()
	before, err := os.Lstat(output)
	require.NoError(t, err)
	requests := 0
	require.Error(t, runDownloadOutput(t, output, "success", true, &requests, nil))
	require.Zero(t, requests, "invalid destinations must fail before requesting a download")
	after, err := os.Lstat(output)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after), "destination must remain unchanged")
	temporary, err := filepath.Glob(filepath.Join(filepath.Dir(output), ".velero-download-*"))
	require.NoError(t, err)
	require.Empty(t, temporary, "temporary download file leaked")
}

func TestForcedDownloadRejectsInvalidParent(t *testing.T) {
	directory := t.TempDir()
	parent := filepath.Join(directory, "not-a-directory")
	require.NoError(t, os.WriteFile(parent, []byte("keep this file"), 0600))
	requests := 0
	require.Error(t, runDownloadOutput(t, filepath.Join(parent, "backup.tar.gz"), "success", true, &requests, nil))
	require.Zero(t, requests)
	content, err := os.ReadFile(parent)
	require.NoError(t, err)
	require.Equal(t, "keep this file", string(content))
}

func TestForcedDownloadCleansUpAfterCommitFailure(t *testing.T) {
	directory := t.TempDir()
	output := filepath.Join(directory, "backup.tar.gz")
	requests := 0
	err := runDownloadOutput(t, output, "success", true, &requests, func() {
		// A destination can become invalid while the download is in flight.
		require.NoError(t, os.Mkdir(output, 0700))
	})
	require.Error(t, err)
	require.Equal(t, 1, requests)
	entries, err := os.ReadDir(output)
	require.NoError(t, err)
	require.Empty(t, entries)
	temporary, err := filepath.Glob(filepath.Join(directory, ".velero-download-*"))
	require.NoError(t, err)
	require.Empty(t, temporary)
}
