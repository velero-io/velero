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
		{"existing file without force", false, true, "success", false},
		{"new successful download", false, false, "success", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			output := filepath.Join(directory, "backup.tar.gz")
			if test.existing {
				require.NoError(t, os.WriteFile(output, []byte("previous archive"), 0600))
			}
			command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDownloadOutputHelper$")
			command.Env = append(os.Environ(),
				"VELERO_DOWNLOAD_TEST_OUTPUT="+output,
				"VELERO_DOWNLOAD_TEST_RESPONSE="+test.response,
				fmt.Sprintf("VELERO_DOWNLOAD_TEST_FORCE=%t", test.force))
			logs, err := command.CombinedOutput()
			if test.success {
				require.NoError(t, err, "%s", logs)
			} else {
				require.Error(t, err, "%s", logs)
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
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch os.Getenv("VELERO_DOWNLOAD_TEST_RESPONSE") {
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
	options.Force = os.Getenv("VELERO_DOWNLOAD_TEST_FORCE") == "true"
	options.Timeout = time.Second
	require.NoError(t, options.Complete([]string{"backup"}))
	if err := options.Run(&cobra.Command{}, factory); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
