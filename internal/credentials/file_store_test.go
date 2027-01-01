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

package credentials

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"

	"github.com/velero-io/velero/pkg/builder"
	velerotest "github.com/velero-io/velero/pkg/test"
	"github.com/velero-io/velero/pkg/util/filesystem"
)

func TestNamespacedFileStore(t *testing.T) {
	testCases := []struct {
		name             string
		namespace        string
		fsRoot           string
		secrets          []*corev1api.Secret
		secretSelector   *corev1api.SecretKeySelector
		wantErr          string
		expectedPath     string
		expectedContents string
	}{
		{
			name:           "returns an error if the secret can't be found",
			secretSelector: builder.ForSecretKeySelector("non-existent-secret", "secret-key").Result(),
			wantErr:        "unable to get key for secret: secrets \"non-existent-secret\" not found",
		},
		{
			name:           "returns a filepath formed using fsRoot, namespace, secret name and key, with secret contents",
			namespace:      "ns1",
			fsRoot:         "/tmp/credentials",
			secretSelector: builder.ForSecretKeySelector("credential", "key2").Result(),
			secrets: []*corev1api.Secret{
				builder.ForSecret("ns1", "credential").Data(map[string][]byte{
					"key1": []byte("ns1-secretdata1"),
					"key2": []byte("ns1-secretdata2"),
					"key3": []byte("ns1-secretdata3"),
				}).Result(),
				builder.ForSecret("ns2", "credential").Data(map[string][]byte{
					"key2": []byte("ns2-secretdata2"),
				}).Result(),
			},
			expectedPath:     "/tmp/credentials/ns1/credential-key2",
			expectedContents: "ns1-secretdata2",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := velerotest.NewFakeControllerRuntimeClient(t)

			for _, secret := range tc.secrets {
				require.NoError(t, client.Create(t.Context(), secret))
			}

			fs := velerotest.NewFakeFileSystem()
			fileStore, err := NewNamespacedFileStore(client, tc.namespace, tc.fsRoot, fs)
			require.NoError(t, err)

			path, err := fileStore.Path(context.Background(), tc.secretSelector)

			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
			} else {
				require.NoError(t, err)
			}

			require.Equal(t, tc.expectedPath, path)

			contents, err := fs.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, []byte(tc.expectedContents), contents)

			if tc.wantErr == "" {
				assertOnlyCredentialsFile(t, fs, path)
			}
		})
	}
}

// assertOnlyCredentialsFile checks that path is the only file in its directory,
// so no temporary file was left behind, and that it isn't world-readable.
func assertOnlyCredentialsFile(t *testing.T, fs filesystem.Interface, path string) {
	t.Helper()

	files, err := fs.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, files, 1)
	assert.Equal(t, filepath.Base(path), files[0].Name())

	// Windows has no Unix permission bits.
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0640), files[0].Mode().Perm())
	}
}

func TestNamespacedFileStoreReplacesChangedCredentials(t *testing.T) {
	secret := builder.ForSecret("ns1", "credential").Data(map[string][]byte{"key": []byte("old")}).Result()
	client := velerotest.NewFakeControllerRuntimeClient(t, secret)
	fs := velerotest.NewFakeFileSystem()
	fileStore, err := NewNamespacedFileStore(client, "ns1", "/tmp/credentials", fs)
	require.NoError(t, err)
	selector := builder.ForSecretKeySelector("credential", "key").Result()

	path, err := fileStore.Path(t.Context(), selector)
	require.NoError(t, err)

	secret.Data["key"] = []byte("new")
	require.NoError(t, client.Update(t.Context(), secret))

	newPath, err := fileStore.Path(t.Context(), selector)
	require.NoError(t, err)
	require.Equal(t, path, newPath)

	contents, err := fs.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "new", string(contents))
	assertOnlyCredentialsFile(t, fs, path)
}

// failingFileSystem fails one step of writing a file: "write", "close" or "rename".
type failingFileSystem struct {
	filesystem.Interface
	failOn string
}

func (fs *failingFileSystem) OpenFile(name string, flag int, perm os.FileMode) (io.WriteCloser, error) {
	file, err := fs.Interface.OpenFile(name, flag, perm)
	return &failingFile{WriteCloser: file, failOn: fs.failOn}, err
}

func (fs *failingFileSystem) Rename(oldpath, newpath string) error {
	if fs.failOn == "rename" {
		return errors.New("rename failed")
	}
	return fs.Interface.Rename(oldpath, newpath)
}

type failingFile struct {
	io.WriteCloser
	failOn string
}

func (f *failingFile) Write(p []byte) (int, error) {
	if f.failOn == "write" {
		return 0, errors.New("write failed")
	}
	return f.WriteCloser.Write(p)
}

func (f *failingFile) Close() error {
	err := f.WriteCloser.Close()
	if f.failOn == "close" {
		return errors.New("close failed")
	}
	return err
}

// TestNamespacedFileStoreKeepsExistingFile checks that the credentials file is
// kept as it is if the credentials did not change or could not be written.
func TestNamespacedFileStoreKeepsExistingFile(t *testing.T) {
	tests := []struct {
		name    string
		creds   string
		failOn  string
		wantErr string
	}{
		{name: "unchanged credentials are not written again", creds: "old", failOn: "write"},
		{name: "write fails", creds: "new", failOn: "write", wantErr: "write failed"},
		{name: "close fails", creds: "new", failOn: "close", wantErr: "close failed"},
		{name: "rename fails", creds: "new", failOn: "rename", wantErr: "rename failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			secret := builder.ForSecret("ns1", "credential").Data(map[string][]byte{"key": []byte("old")}).Result()
			client := velerotest.NewFakeControllerRuntimeClient(t, secret)
			fs := &failingFileSystem{Interface: velerotest.NewFakeFileSystem()}
			fileStore, err := NewNamespacedFileStore(client, "ns1", "/tmp/credentials", fs)
			require.NoError(t, err)
			selector := builder.ForSecretKeySelector("credential", "key").Result()
			path, err := fileStore.Path(t.Context(), selector)
			require.NoError(t, err)

			secret.Data["key"] = []byte(tc.creds)
			require.NoError(t, client.Update(t.Context(), secret))
			fs.failOn = tc.failOn
			_, err = fileStore.Path(t.Context(), selector)
			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}

			contents, err := fs.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "old", string(contents))
			assertOnlyCredentialsFile(t, fs, path)
		})
	}
}

// TestNamespacedFileStorePathConcurrentRead checks that a reader never sees a
// partly written credentials file while Path() replaces it, which made BSL
// validation intermittently fail with "no EC2 IMDS role found" (#10768).
func TestNamespacedFileStorePathConcurrentRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows refuses to open a file while it is being renamed over, and to
		// rename over a file that is open. The Velero server runs on Linux only.
		t.Skip("replacing a file that is open for reading is not possible on Windows")
	}

	credentials := []string{
		"[default]\naws_access_key_id=old\naws_secret_access_key=old-secret\n",
		"[default]\naws_access_key_id=new\naws_secret_access_key=new-secret\n",
	}
	secret := builder.ForSecret("velero", "bsl-credentials").Data(map[string][]byte{"cloud": []byte(credentials[0])}).Result()
	client := velerotest.NewFakeControllerRuntimeClient(t, secret)
	fileStore, err := NewNamespacedFileStore(client, "velero", t.TempDir(), filesystem.NewFileSystem())
	require.NoError(t, err)
	selector := builder.ForSecretKeySelector("bsl-credentials", "cloud").Result()

	path, err := fileStore.Path(t.Context(), selector)
	require.NoError(t, err)

	// Keep reading the file, as a plugin does, while the credentials change.
	var reads, badReads int
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			data, err := os.ReadFile(path)
			reads++
			if err != nil || !slices.Contains(credentials, string(data)) {
				badReads++
			}
		}
	}()

	for i := range 300 {
		secret.Data["cloud"] = []byte(credentials[(i+1)%2])
		require.NoError(t, client.Update(t.Context(), secret))
		_, err := fileStore.Path(t.Context(), selector)
		require.NoError(t, err)
	}
	close(stop)
	<-done

	require.Positive(t, reads)
	assert.Zero(t, badReads, "%d of %d reads did not see complete credentials", badReads, reads)
	assertOnlyCredentialsFile(t, filesystem.NewFileSystem(), path)
}
