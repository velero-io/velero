/*
Copyright The Velero Contributors.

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

package datapath

import (
	"context"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	velerotest "github.com/velero-io/velero/pkg/test"
	"github.com/velero-io/velero/pkg/uploader/provider"
	providerMock "github.com/velero-io/velero/pkg/uploader/provider/mocks"
)

func TestAsyncBackup(t *testing.T) {
	var asyncErr error
	var asyncResult Result
	finish := make(chan struct{})
	var failErr = errors.New("fake-fail-error")
	tests := []struct {
		name         string
		uploaderProv provider.Provider
		callbacks    Callbacks
		err          error
		result       Result
		path         string
	}{
		{
			name: "async backup fail",
			callbacks: Callbacks{
				OnCompleted: nil,
				OnCancelled: nil,
				OnFailed: func(ctx context.Context, namespace string, job string, err error) {
					asyncErr = failErr
					asyncResult = Result{}
					finish <- struct{}{}
				},
			},
			err: failErr,
		},
		{
			name: "async backup cancel",
			callbacks: Callbacks{
				OnCompleted: nil,
				OnFailed:    nil,
				OnCancelled: func(ctx context.Context, namespace string, job string) {
					asyncErr = provider.ErrorCanceled
					asyncResult = Result{}
					finish <- struct{}{}
				},
			},
			err: provider.ErrorCanceled,
		},
		{
			name: "async backup complete with totalBytes larger than sourceSize",
			callbacks: Callbacks{
				OnFailed:    nil,
				OnCancelled: nil,
				OnCompleted: func(ctx context.Context, namespace string, job string, result Result) {
					asyncResult = result
					asyncErr = nil
					finish <- struct{}{}
				},
			},
			result: Result{
				Backup: BackupResult{
					SnapshotID:       "fake-snapshot",
					EmptySnapshot:    false,
					Source:           AccessPoint{ByPath: "fake-path"},
					TotalBytes:       3000,
					IncrementalBytes: ptr.To(int64(200)),
					SourceSize:       2000,
					FallbackFull:     true,
				},
			},
			path: "fake-path",
		},
		{
			name: "async backup complete with totalBytes equal to sourceSize",
			callbacks: Callbacks{
				OnFailed:    nil,
				OnCancelled: nil,
				OnCompleted: func(ctx context.Context, namespace string, job string, result Result) {
					asyncResult = result
					asyncErr = nil
					finish <- struct{}{}
				},
			},
			result: Result{
				Backup: BackupResult{
					SnapshotID:       "fake-snapshot",
					EmptySnapshot:    false,
					Source:           AccessPoint{ByPath: "fake-path"},
					TotalBytes:       2000,
					IncrementalBytes: ptr.To(int64(200)),
					SourceSize:       2000,
					FallbackFull:     false,
				},
			},
			path: "fake-path",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dp := newGeneralDataPath("job-1", "test", nil, "velero", Callbacks{}, velerotest.NewLogger()).(*generalDataPath)
			mockProvider := providerMock.NewProvider(t)
			var incrementalBytes int64
			if test.result.Backup.IncrementalBytes != nil {
				incrementalBytes = *test.result.Backup.IncrementalBytes
			}
			mockProvider.On("RunBackup", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(test.result.Backup.SnapshotID, test.result.Backup.EmptySnapshot, test.result.Backup.TotalBytes, incrementalBytes, test.result.Backup.SourceSize, test.result.Backup.FallbackFull, test.err)
			mockProvider.On("Close", mock.Anything).Return(nil)
			dp.uploaderProv = mockProvider
			dp.initialized = true
			dp.callbacks = test.callbacks

			err := dp.StartBackup(AccessPoint{ByPath: test.path}, map[string]string{}, &BackupStartParam{})
			require.NoError(t, err)

			<-finish

			// Ensure the goroutine finishes so deferred fs.close executes, satisfying mock expectations.
			dp.wgDataPath.Wait()

			assert.Equal(t, test.err, asyncErr)
			assert.Equal(t, test.result, asyncResult)
		})
	}

	close(finish)
}

func TestAsyncRestore(t *testing.T) {
	var asyncErr error
	var asyncResult Result
	finish := make(chan struct{})
	var failErr = errors.New("fake-fail-error")
	tests := []struct {
		name         string
		uploaderProv provider.Provider
		callbacks    Callbacks
		err          error
		result       Result
		path         string
		snapshot     string
	}{
		{
			name: "async restore fail",
			callbacks: Callbacks{
				OnCompleted: nil,
				OnCancelled: nil,
				OnFailed: func(ctx context.Context, namespace string, job string, err error) {
					asyncErr = failErr
					asyncResult = Result{}
					finish <- struct{}{}
				},
			},
			err: failErr,
		},
		{
			name: "async restore cancel",
			callbacks: Callbacks{
				OnCompleted: nil,
				OnFailed:    nil,
				OnCancelled: func(ctx context.Context, namespace string, job string) {
					asyncErr = provider.ErrorCanceled
					asyncResult = Result{}
					finish <- struct{}{}
				},
			},
			err: provider.ErrorCanceled,
		},
		{
			name: "async restore complete",
			callbacks: Callbacks{
				OnFailed:    nil,
				OnCancelled: nil,
				OnCompleted: func(ctx context.Context, namespace string, job string, result Result) {
					asyncResult = result
					asyncErr = nil
					finish <- struct{}{}
				},
			},
			result: Result{
				Restore: RestoreResult{
					Target:           AccessPoint{ByPath: "fake-path"},
					TotalBytes:       1000,
					IncrementalBytes: 500,
					FallbackFull:     true,
				},
			},
			path:     "fake-path",
			snapshot: "fake-snapshot",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dp := newGeneralDataPath("job-1", "test", nil, "velero", Callbacks{}, velerotest.NewLogger()).(*generalDataPath)
			mockProvider := providerMock.NewProvider(t)
			mockProvider.On("RunRestore", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(test.result.Restore.IncrementalBytes, test.result.Restore.TotalBytes, test.result.Restore.FallbackFull, test.err)
			mockProvider.On("Close", mock.Anything).Return(nil)
			dp.uploaderProv = mockProvider
			dp.initialized = true
			dp.callbacks = test.callbacks

			err := dp.StartRestore(test.snapshot, AccessPoint{ByPath: test.path}, map[string]string{}, &RestoreStartParam{})
			require.NoError(t, err)

			<-finish

			// Ensure the goroutine finishes so deferred fs.close executes, satisfying mock expectations.
			dp.wgDataPath.Wait()

			assert.Equal(t, asyncErr, test.err)
			assert.Equal(t, asyncResult, test.result)
		})
	}

	close(finish)
}

// handleReportingProvider is an uploader provider that also reports the
// handle of the parent's snapshot, as the block uploader does.
type handleReportingProvider struct {
	*providerMock.Provider
	handle string
}

func (p *handleReportingProvider) ParentSnapshotHandle() string {
	return p.handle
}

// The result carries the handle of the parent's snapshot only for a provider
// that reports one; the Provider interface itself does not return it.
func TestAsyncBackupParentSnapshotHandle(t *testing.T) {
	tests := []struct {
		name     string
		wrap     func(*providerMock.Provider) provider.Provider
		expected string
	}{
		{
			name: "provider reports the handle",
			wrap: func(m *providerMock.Provider) provider.Provider {
				return &handleReportingProvider{Provider: m, handle: "parent-handle"}
			},
			expected: "parent-handle",
		},
		{
			name:     "provider does not report a handle",
			wrap:     func(m *providerMock.Provider) provider.Provider { return m },
			expected: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			finish := make(chan struct{}, 1)
			var asyncResult Result

			dp := newGeneralDataPath("job-1", "test", nil, "velero", Callbacks{}, velerotest.NewLogger()).(*generalDataPath)
			mockProvider := providerMock.NewProvider(t)
			mockProvider.On("RunBackup", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("fake-snapshot", false, int64(0), int64(0), int64(0), false, nil)
			mockProvider.On("Close", mock.Anything).Return(nil)
			dp.uploaderProv = test.wrap(mockProvider)
			dp.initialized = true
			dp.callbacks = Callbacks{
				OnCompleted: func(_ context.Context, _ string, _ string, result Result) {
					asyncResult = result
					finish <- struct{}{}
				},
			}

			require.NoError(t, dp.StartBackup(AccessPoint{ByPath: "fake-path"}, map[string]string{}, &BackupStartParam{}))
			<-finish
			dp.wgDataPath.Wait()

			assert.Equal(t, test.expected, asyncResult.Backup.ParentSnapshotHandle)
		})
	}
}
