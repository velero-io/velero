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

package downloadrequest

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
)

func TestDownloadPreservesObjectEncoding(t *testing.T) {
	original := []byte("backup contents or operation log\n")
	var encoded bytes.Buffer
	compressor := gzip.NewWriter(&encoded)
	_, err := compressor.Write(original)
	require.NoError(t, err)
	require.NoError(t, compressor.Close())

	for _, kind := range []velerov1api.DownloadTargetKind{
		velerov1api.DownloadTargetKindBackupContents,
		velerov1api.DownloadTargetKindBackupLog,
		velerov1api.DownloadTargetKindRestoreLog,
	} {
		for _, contentEncoding := range []string{"", "gzip"} {
			t.Run(string(kind)+"/encoding="+contentEncoding, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
					if contentEncoding != "" {
						w.Header().Set("Content-Encoding", contentEncoding)
					}
					w.Header().Set("Content-Type", "application/octet-stream")
					_, _ = w.Write(encoded.Bytes())
				}))
				defer server.Close()

				var output bytes.Buffer
				err := download(t.Context(), server.URL, kind, &output, false, "", "", "")
				require.NoError(t, err)
				expected := original
				if kind == velerov1api.DownloadTargetKindBackupContents {
					expected = encoded.Bytes()
				}
				require.Equal(t, expected, output.Bytes())
			})
		}
	}
}

func TestDownloadEncodedError(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		for _, encoding := range []string{"", "gzip"} {
			t.Run(http.StatusText(status)+"/encoding="+encoding, func(t *testing.T) {
				const diagnostic = "<Error><Code>AccessDenied</Code></Error>"
				var body bytes.Buffer
				if encoding == "gzip" {
					writer := gzip.NewWriter(&body)
					_, err := writer.Write([]byte(diagnostic))
					require.NoError(t, err)
					require.NoError(t, writer.Close())
				} else {
					body.WriteString(diagnostic)
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if encoding != "" {
						w.Header().Set("Content-Encoding", encoding)
					}
					w.WriteHeader(status)
					_, _ = w.Write(body.Bytes())
				}))
				defer server.Close()
				var output bytes.Buffer
				err := download(t.Context(), server.URL, velerov1api.DownloadTargetKindBackupContents, &output, false, "", "", "")
				if status == http.StatusNotFound {
					require.ErrorIs(t, err, ErrNotFound)
				} else {
					require.EqualError(t, err, "request failed: "+diagnostic)
				}
				require.Empty(t, output.Bytes())
			})
		}
	}
}

func TestDownloadInvalidEncodedError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("invalid gzip"))
	}))
	defer server.Close()
	var output bytes.Buffer
	err := download(t.Context(), server.URL, velerov1api.DownloadTargetKindBackupContents, &output, false, "", "", "")
	require.ErrorContains(t, err, "request failed: unable to decode response body")
	require.Empty(t, output.Bytes())
}
