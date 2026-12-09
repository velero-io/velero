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

package kopia

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/kopia/kopia/fs"
	"github.com/kopia/kopia/fs/ignorefs"
	"github.com/kopia/kopia/fs/virtualfs"
	"github.com/kopia/kopia/repo"
	"github.com/kopia/kopia/repo/manifest"
	"github.com/kopia/kopia/snapshot"
	"github.com/kopia/kopia/snapshot/policy"
	"github.com/kopia/kopia/snapshot/restore"
	"github.com/kopia/kopia/snapshot/snapshotfs"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	repomocks "github.com/velero-io/velero/pkg/repository/mocks"
	"github.com/velero-io/velero/pkg/uploader"
	uploadermocks "github.com/velero-io/velero/pkg/uploader/mocks"
)

type snapshotMockes struct {
	policyMock     *uploadermocks.Policy
	snapshotMock   *uploadermocks.Snapshot
	uploderMock    *uploadermocks.Uploader
	repoWriterMock *repomocks.RepositoryWriter
}

type mockArgs struct {
	methodName string
	returns    []any
}

func injectSnapshotFuncs() *snapshotMockes {
	s := &snapshotMockes{
		policyMock:     &uploadermocks.Policy{},
		snapshotMock:   &uploadermocks.Snapshot{},
		uploderMock:    &uploadermocks.Uploader{},
		repoWriterMock: &repomocks.RepositoryWriter{},
	}

	applyRetentionPolicyFunc = s.policyMock.ApplyRetentionPolicy
	setPolicyFunc = s.policyMock.SetPolicy
	treeForSourceFunc = s.policyMock.TreeForSource
	loadSnapshotFunc = s.snapshotMock.LoadSnapshot
	saveSnapshotFunc = s.snapshotMock.SaveSnapshot
	return s
}

func MockFuncs(s *snapshotMockes, args []mockArgs) {
	s.snapshotMock.On("LoadSnapshot", mock.Anything, mock.Anything, mock.Anything).Return(args[0].returns...)
	s.snapshotMock.On("SaveSnapshot", mock.Anything, mock.Anything, mock.Anything).Return(args[1].returns...)
	s.policyMock.On("TreeForSource", mock.Anything, mock.Anything, mock.Anything).Return(args[2].returns...)
	s.policyMock.On("ApplyRetentionPolicy", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(args[3].returns...)
	s.policyMock.On("SetPolicy", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(args[4].returns...)
	s.uploderMock.On("Upload", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(args[5].returns...)
	s.repoWriterMock.On("Flush", mock.Anything).Return(args[6].returns...)
}

func TestSnapshotSource(t *testing.T) {
	ctx := t.Context()
	sourceInfo := snapshot.SourceInfo{
		UserName: "testUserName",
		Host:     "testHost",
		Path:     "/var",
	}
	rootDir, err := getLocalFSEntry(sourceInfo.Path)
	require.NoError(t, err)
	log := logrus.New()
	manifest := &snapshot.Manifest{
		ID:        "test",
		RootEntry: &snapshot.DirEntry{},
	}

	testCases := []struct {
		name        string
		args        []mockArgs
		uploaderCfg map[string]string
		notError    bool
	}{
		{
			name: "regular test",
			args: []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, nil}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, nil}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{nil}},
				{methodName: "Upload", returns: []any{manifest, nil}},
				{methodName: "Flush", returns: []any{nil}},
			},
			notError: true,
		},
		{
			name: "failed to load snapshot, should fallback to full backup and not error",
			args: []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, errors.New("failed to load snapshot")}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, nil}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{nil}},
				{methodName: "Upload", returns: []any{manifest, nil}},
				{methodName: "Flush", returns: []any{nil}},
			},
			notError: true,
		},
		{
			name: "failed to save snapshot",
			args: []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, nil}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, errors.New("failed to save snapshot")}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{nil}},
				{methodName: "Upload", returns: []any{manifest, nil}},
				{methodName: "Flush", returns: []any{nil}},
			},
			notError: false,
		},
		{
			name: "failed to set policy",
			args: []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, nil}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, nil}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{errors.New("failed to set policy")}},
				{methodName: "Upload", returns: []any{manifest, nil}},
				{methodName: "Flush", returns: []any{nil}},
			},
			notError: false,
		},
		{
			name: "set policy with parallel files upload",
			args: []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, nil}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, nil}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{nil}},
				{methodName: "Upload", returns: []any{manifest, nil}},
				{methodName: "Flush", returns: []any{nil}},
			},
			uploaderCfg: map[string]string{
				"ParallelFilesUpload": "10",
			},
			notError: true,
		},
		{
			name: "failed to upload snapshot",
			args: []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, nil}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, nil}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{nil}},
				{methodName: "Upload", returns: []any{manifest, errors.New("failed to upload snapshot")}},
				{methodName: "Flush", returns: []any{nil}},
			},
			notError: false,
		},
		{
			name: "failed to flush repo",
			args: []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, nil}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, errors.New("failed to save snapshot")}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{nil}},
				{methodName: "Upload", returns: []any{manifest, nil}},
				{methodName: "Flush", returns: []any{errors.New("failed to flush repo")}},
			},
			notError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := injectSnapshotFuncs()
			MockFuncs(s, tc.args)
			_, _, _, err = SnapshotSource(ctx, s.repoWriterMock, s.uploderMock, sourceInfo, rootDir, false, "/", nil, tc.uploaderCfg, &fakeProgressUpdater{}, log, "TestSnapshotSource")
			if tc.notError {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestSnapshotSourceIncomplete(t *testing.T) {
	// Restore the package-level hooks after exercising the mocked repository.
	originalSave, originalLoad := saveSnapshotFunc, loadSnapshotFunc
	originalSetPolicy, originalTree := setPolicyFunc, treeForSourceFunc
	originalRetention := applyRetentionPolicyFunc
	t.Cleanup(func() {
		saveSnapshotFunc, loadSnapshotFunc = originalSave, originalLoad
		setPolicyFunc, treeForSourceFunc = originalSetPolicy, originalTree
		applyRetentionPolicyFunc = originalRetention
	})

	rootDir, err := getLocalFSEntry(t.TempDir())
	require.NoError(t, err)

	for _, tc := range []struct {
		name          string
		reason        string
		failedEntries []*fs.EntryWithError
		fallback      bool
		expectedError string
	}{
		{
			name:          "canceled without entry errors",
			reason:        "canceled",
			expectedError: "kopia upload incomplete: canceled",
		},
		{
			name:   "canceled with entry errors preserves cause and fallback",
			reason: "canceled",
			failedEntries: []*fs.EntryWithError{
				{EntryPath: "data/file.txt", Error: "no such file or directory"},
			},
			fallback:      true,
			expectedError: "Error when processing data/file.txt: no such file or directory",
		},
		{
			name:   "canceled with only ignored unknown type errors",
			reason: "canceled",
			failedEntries: []*fs.EntryWithError{
				{EntryPath: "data/socket", Error: fs.ErrUnknown.Error()},
			},
			expectedError: "kopia upload incomplete: canceled",
		},
		{
			name:          "other incomplete reason",
			reason:        "limit reached",
			expectedError: "kopia upload incomplete: limit reached",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := injectSnapshotFuncs()
			ctx := t.Context()
			sourceInfo := snapshot.SourceInfo{UserName: "user", Host: "host", Path: "/data"}
			policyTree := policy.BuildTree(nil, getDefaultPolicy())
			incomplete := &snapshot.Manifest{
				ID:               "unsaved-snapshot",
				IncompleteReason: tc.reason,
				Stats:            snapshot.Stats{TotalFileSize: 1024},
				RootEntry: &snapshot.DirEntry{
					DirSummary: &fs.DirectorySummary{FailedEntries: tc.failedEntries},
				},
			}
			if tc.fallback {
				s.snapshotMock.On("LoadSnapshot", mock.Anything, mock.Anything, mock.Anything).
					Return(nil, errors.New("parent snapshot unavailable")).Once()
			}
			s.policyMock.On("SetPolicy", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
			s.policyMock.On("TreeForSource", mock.Anything, mock.Anything, mock.Anything).Return(policyTree, nil).Once()
			// Policy setup flushes once; an incomplete snapshot must not be flushed again.
			s.repoWriterMock.On("Flush", mock.Anything).Return(nil).Once()
			s.uploderMock.On("Upload", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Return(incomplete, nil).Once()

			id, size, fallback, err := SnapshotSource(ctx, s.repoWriterMock, s.uploderMock,
				sourceInfo, rootDir, !tc.fallback, "parent", nil, nil,
				&fakeProgressUpdater{}, logrus.New(), "test")

			require.EqualError(t, err, tc.expectedError)
			assert.Empty(t, id)
			assert.Zero(t, size)
			assert.Equal(t, tc.fallback, fallback)
			assert.Empty(t, incomplete.Pins)
			s.snapshotMock.AssertNotCalled(t, "SaveSnapshot", mock.Anything, mock.Anything, mock.Anything)
			s.policyMock.AssertNotCalled(t, "ApplyRetentionPolicy", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			s.snapshotMock.AssertExpectations(t)
			s.policyMock.AssertExpectations(t)
			s.repoWriterMock.AssertExpectations(t)
			s.uploderMock.AssertExpectations(t)
		})
	}
}

func TestReportSnapshotStatus(t *testing.T) {
	testCases := []struct {
		fallback         bool
		shouldError      bool
		expectedResult   string
		expectedSize     int64
		directorySummary *fs.DirectorySummary
		expectedErrors   []string
	}{
		{
			fallback:       false,
			shouldError:    false,
			expectedResult: "sample-manifest-id",
			expectedSize:   1024,
			directorySummary: &fs.DirectorySummary{
				TotalFileSize: 1024,
			},
		},
		{
			fallback:       true,
			shouldError:    true,
			expectedResult: "sample-manifest-id",
			expectedSize:   1024,
			directorySummary: &fs.DirectorySummary{
				FailedEntries: []*fs.EntryWithError{
					{
						EntryPath: "/path/to/file.txt",
						Error:     "Unknown file error",
					},
				},
			},
			expectedErrors: []string{"Error when processing /path/to/file.txt: Unknown file error"},
		},
	}

	for _, tc := range testCases {
		manifest := &snapshot.Manifest{
			ID: manifest.ID("sample-manifest-id"),
			Stats: snapshot.Stats{
				TotalFileSize: 1024,
			},
			RootEntry: &snapshot.DirEntry{
				DirSummary: tc.directorySummary,
			},
		}

		result, size, fallback, err := reportSnapshotStatus(manifest, policy.BuildTree(nil, getDefaultPolicy()), tc.fallback)

		switch {
		case tc.shouldError && err == nil:
			t.Errorf("expected error, but got nil")
		case !tc.shouldError && err != nil:
			t.Errorf("unexpected error: %v", err)
		case tc.shouldError && err != nil:
			expectedErr := strings.Join(tc.expectedErrors, "\n")
			if err.Error() != expectedErr {
				t.Errorf("unexpected error: got %v, want %v", err, expectedErr)
			}
		}

		if result != tc.expectedResult {
			t.Errorf("unexpected result: got %v, want %v", result, tc.expectedResult)
		}

		if size != tc.expectedSize {
			t.Errorf("unexpected size: got %v, want %v", size, tc.expectedSize)
		}

		if fallback != tc.fallback {
			t.Errorf("unexpected fallback: got %v, want %v", fallback, tc.fallback)
		}
	}
}

func TestFindPreviousSnapshotManifest(t *testing.T) {
	// Prepare test data
	sourceInfo := snapshot.SourceInfo{
		UserName: "user1",
		Host:     "host1",
		Path:     "/path/to/dir1",
	}
	snapshotTags := map[string]string{
		uploader.SnapshotRequesterTag: "user1",
		uploader.SnapshotUploaderTag:  "uploader1",
	}
	noLaterThan := fs.UTCTimestampFromTime(time.Now())

	testCases := []struct {
		name              string
		listSnapshotsFunc func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error)
		expectedSnapshots []*snapshot.Manifest
		expectedError     error
	}{
		// No matching snapshots
		{
			name: "No matching snapshots",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     nil,
		},
		{
			name: "Error getting manifest",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{}, errors.New("Error getting manifest")
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     errors.New("Error getting manifest"),
		},
		// Only one matching snapshot
		{
			name: "One matching snapshot",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value",
							"anotherCustomTag":            "123",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{
				{
					Tags: map[string]string{
						uploader.SnapshotRequesterTag: "user1",
						uploader.SnapshotUploaderTag:  "uploader1",
						"otherTag":                    "value",
						"anotherCustomTag":            "123",
						"snapshotRequestor":           "user1",
						"snapshotUploader":            "uploader1",
					},
				},
			},
			expectedError: nil,
		},
		// Multiple matching snapshots
		{
			name: "Multiple matching snapshots",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value1",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
					},
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value2",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{
				{
					Tags: map[string]string{
						uploader.SnapshotRequesterTag: "user1",
						uploader.SnapshotUploaderTag:  "uploader1",
						"otherTag":                    "value1",
						"snapshotRequestor":           "user1",
						"snapshotUploader":            "uploader1",
					},
				},
			},
			expectedError: nil,
		},
		// Snapshot with different requester
		{
			name: "Snapshot with different requester",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user2",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value",
							"snapshotRequestor":           "user2",
							"snapshotUploader":            "uploader1",
						},
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     nil,
		},
		// Snapshot with different uploader
		{
			name: "Snapshot with different uploader",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader2",
							"otherTag":                    "value",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader2",
						},
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     nil,
		},
		// Snapshot with a later start time
		{
			name: "Snapshot with a later start time",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
						StartTime: fs.UTCTimestampFromTime(time.Now().Add(time.Hour)),
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     nil,
		},
		// Snapshot with incomplete reason
		{
			name: "Snapshot with incomplete reason",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
						IncompleteReason: "reason",
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     nil,
		},
		// Multiple snapshots with some matching conditions
		{
			name: "Multiple snapshots with matching conditions",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value1",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
					},
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value2",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
						StartTime:        fs.UTCTimestampFromTime(time.Now().Add(-time.Hour)),
						IncompleteReason: "reason",
					},
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							uploader.SnapshotUploaderTag:  "uploader1",
							"otherTag":                    "value3",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
						StartTime: fs.UTCTimestampFromTime(time.Now().Add(-time.Hour)),
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{
				{
					Tags: map[string]string{
						uploader.SnapshotRequesterTag: "user1",
						uploader.SnapshotUploaderTag:  "uploader1",
						"otherTag":                    "value3",
						"snapshotRequestor":           "user1",
						"snapshotUploader":            "uploader1",
					},
					StartTime: fs.UTCTimestampFromTime(time.Now().Add(-time.Hour)),
				},
			},
			expectedError: nil,
		},
		// Snapshot with manifest SnapshotRequesterTag not found
		{
			name: "Snapshot with manifest SnapshotRequesterTag not found",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							"requester":                  "user1",
							uploader.SnapshotUploaderTag: "uploader1",
							"otherTag":                   "value",
							"snapshotRequestor":          "user1",
							"snapshotUploader":           "uploader1",
						},
						IncompleteReason: "reason",
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     nil,
		},
		// Snapshot with manifest SnapshotRequesterTag not found
		{
			name: "Snapshot with manifest SnapshotUploaderTag not found",
			listSnapshotsFunc: func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) ([]*snapshot.Manifest, error) {
				return []*snapshot.Manifest{
					{
						Tags: map[string]string{
							uploader.SnapshotRequesterTag: "user1",
							"uploader":                    "uploader1",
							"otherTag":                    "value",
							"snapshotRequestor":           "user1",
							"snapshotUploader":            "uploader1",
						},
						IncompleteReason: "reason",
					},
				}, nil
			},
			expectedSnapshots: []*snapshot.Manifest{},
			expectedError:     nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var repo repo.Repository
			listSnapshotsFunc = tc.listSnapshotsFunc
			snapshots, err := findPreviousSnapshotManifest(t.Context(), repo, sourceInfo, snapshotTags, &noLaterThan, logrus.New())

			// Check if the returned error matches the expected error
			if tc.expectedError != nil {
				require.ErrorContains(t, err, tc.expectedError.Error())
			} else {
				require.NoError(t, err)
			}

			// Check the number of returned snapshots
			if len(snapshots) != len(tc.expectedSnapshots) {
				t.Errorf("Expected %d snapshots, got %d", len(tc.expectedSnapshots), len(snapshots))
			}
		})
	}
}

func TestBackup(t *testing.T) {
	type testCase struct {
		name                  string
		sourcePath            string
		forceFull             bool
		parentSnapshot        string
		tags                  map[string]string
		isEmptyUploader       bool
		isSnapshotSourceError bool
		expectedError         error
		expectedEmpty         bool
		volMode               uploader.PersistentVolumeMode
	}
	manifest := &snapshot.Manifest{
		ID:        "test",
		RootEntry: &snapshot.DirEntry{},
	}
	// Define test cases
	testCases := []testCase{
		{
			name:          "Successful backup",
			sourcePath:    "/",
			tags:          map[string]string{},
			expectedError: nil,
		},
		{
			name:            "Empty fsUploader",
			isEmptyUploader: true,
			sourcePath:      "/",
			tags:            nil,
			expectedError:   errors.New("get empty kopia uploader"),
		},
		{
			name:          "Unable to read directory",
			sourcePath:    "/invalid/path",
			tags:          nil,
			expectedError: errors.New("no such file or directory"),
		},
		{
			name:          "Source path is not a block device",
			sourcePath:    "/",
			tags:          nil,
			volMode:       uploader.PersistentVolumeBlock,
			expectedError: errors.New("source path / is not a block device"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.volMode == "" {
				tc.volMode = uploader.PersistentVolumeFilesystem
			}
			s := injectSnapshotFuncs()
			args := []mockArgs{
				{methodName: "LoadSnapshot", returns: []any{manifest, nil}},
				{methodName: "SaveSnapshot", returns: []any{manifest.ID, nil}},
				{methodName: "TreeForSource", returns: []any{nil, nil}},
				{methodName: "ApplyRetentionPolicy", returns: []any{nil, nil}},
				{methodName: "SetPolicy", returns: []any{nil}},
				{methodName: "Upload", returns: []any{manifest, nil}},
				{methodName: "Flush", returns: []any{nil}},
			}
			MockFuncs(s, args)
			if tc.isSnapshotSourceError {
				s.repoWriterMock.On("FindManifests", mock.Anything, mock.Anything).Return(nil, errors.New("Failed to get manifests"))
				s.repoWriterMock.On("Flush", mock.Anything).Return(errors.New("Failed to get manifests"))
			} else {
				s.repoWriterMock.On("FindManifests", mock.Anything, mock.Anything).Return(nil, nil)
			}

			var isSnapshotEmpty bool
			var snapshotInfo *uploader.SnapshotInfo
			var err error
			if tc.isEmptyUploader {
				snapshotInfo, isSnapshotEmpty, err = Backup(t.Context(), nil, s.repoWriterMock, tc.sourcePath, "", tc.forceFull, tc.parentSnapshot, tc.volMode, map[string]string{}, tc.tags, &fakeProgressUpdater{}, &logrus.Logger{})
			} else {
				snapshotInfo, isSnapshotEmpty, err = Backup(t.Context(), s.uploderMock, s.repoWriterMock, tc.sourcePath, "", tc.forceFull, tc.parentSnapshot, tc.volMode, map[string]string{}, tc.tags, &fakeProgressUpdater{}, &logrus.Logger{})
			}
			// Check if the returned error matches the expected error
			if tc.expectedError != nil {
				require.ErrorContains(t, err, tc.expectedError.Error())
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tc.expectedEmpty, isSnapshotEmpty)

			if err == nil {
				assert.NotNil(t, snapshotInfo)
			}
		})
	}
}

func TestRestore(t *testing.T) {
	type testCase struct {
		name                string
		snapshotID          string
		invalidManifestType bool
		filesystemEntryFunc func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error)
		restoreEntryFunc    func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error)
		flushVolumeFunc     func(string) error
		dest                string
		expectedBytes       int64
		expectedCount       int32
		expectedError       error
		volMode             uploader.PersistentVolumeMode
		incremental         bool
	}

	// Define test cases
	testCases := []testCase{
		{
			name:                "manifest is not a snapshot",
			invalidManifestType: true,
			dest:                "/path/to/destination",
			expectedError:       errors.New("unable to load snapshot"),
		},
		{
			name:          "Failed to get filesystem entry",
			snapshotID:    "snapshot-123",
			expectedError: errors.New("unable to get filesystem entry"),
		},
		{
			name: "Failed to restore with filesystem entry",
			filesystemEntryFunc: func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return snapshotfs.EntryFromDirEntry(rep, &snapshot.DirEntry{Type: snapshot.EntryTypeFile}), nil
			},
			restoreEntryFunc: func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				return restore.Stats{}, errors.New("unable to get filesystem entry")
			},
			snapshotID:    "snapshot-123",
			expectedError: errors.New("unable to get filesystem entry"),
		},
		{
			name: "Expect successful",
			filesystemEntryFunc: func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return snapshotfs.EntryFromDirEntry(rep, &snapshot.DirEntry{Type: snapshot.EntryTypeFile}), nil
			},
			restoreEntryFunc: func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				return restore.Stats{}, nil
			},
			snapshotID:    "snapshot-123",
			expectedError: nil,
		},
		{
			name: "Expect block volume successful",
			filesystemEntryFunc: func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return snapshotfs.EntryFromDirEntry(rep, &snapshot.DirEntry{Type: snapshot.EntryTypeFile}), nil
			},
			restoreEntryFunc: func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				return restore.Stats{}, nil
			},
			snapshotID:    "snapshot-123",
			expectedError: nil,
			volMode:       uploader.PersistentVolumeBlock,
		},
		{
			name: "Unable to evaluate symlinks for block volume",
			filesystemEntryFunc: func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return snapshotfs.EntryFromDirEntry(rep, &snapshot.DirEntry{Type: snapshot.EntryTypeFile}), nil
			},
			restoreEntryFunc: func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				err := output.BeginDirectory(ctx, "fake-dir", virtualfs.NewStaticDirectory("fake-dir", nil))
				return restore.Stats{}, err
			},
			snapshotID:    "snapshot-123",
			expectedError: errors.New("unable to evaluate symlinks for"),
			volMode:       uploader.PersistentVolumeBlock,
			dest:          "/wrong-dest",
		},
		{
			name: "Target file is not a block device",
			filesystemEntryFunc: func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return snapshotfs.EntryFromDirEntry(rep, &snapshot.DirEntry{Type: snapshot.EntryTypeFile}), nil
			},
			restoreEntryFunc: func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				err := output.BeginDirectory(ctx, "fake-dir", virtualfs.NewStaticDirectory("fake-dir", nil))
				return restore.Stats{}, err
			},
			snapshotID:    "snapshot-123",
			expectedError: errors.New("target file /tmp is not a block device"),
			volMode:       uploader.PersistentVolumeBlock,
			dest:          "/tmp",
		},
		{
			name: "Flush is not supported",
			filesystemEntryFunc: func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return snapshotfs.EntryFromDirEntry(rep, &snapshot.DirEntry{Type: snapshot.EntryTypeFile}), nil
			},
			restoreEntryFunc: func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				return restore.Stats{}, nil
			},
			flushVolumeFunc: func(string) error { return errFlushUnsupported },
			snapshotID:      "snapshot-123",
			expectedError:   nil,
		},
		{
			name: "Flush fails",
			filesystemEntryFunc: func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return snapshotfs.EntryFromDirEntry(rep, &snapshot.DirEntry{Type: snapshot.EntryTypeFile}), nil
			},
			restoreEntryFunc: func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				return restore.Stats{}, nil
			},
			flushVolumeFunc: func(string) error { return errors.New("fake-flush-error") },
			snapshotID:      "snapshot-123",
			expectedError:   errors.New("fake-flush-error"),
		},
	}

	em := &manifest.EntryMetadata{
		ID:     "test",
		Labels: map[string]string{},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.volMode == "" {
				tc.volMode = uploader.PersistentVolumeFilesystem
			}

			if tc.invalidManifestType {
				em.Labels[manifest.TypeLabelKey] = ""
			} else {
				em.Labels[manifest.TypeLabelKey] = snapshot.ManifestType
			}

			if tc.filesystemEntryFunc != nil {
				filesystemEntryFunc = tc.filesystemEntryFunc
			}

			if tc.restoreEntryFunc != nil {
				restoreEntryFunc = tc.restoreEntryFunc
			}

			if tc.flushVolumeFunc != nil {
				flushVolumeFunc = tc.flushVolumeFunc
			}

			repoWriterMock := &repomocks.RepositoryWriter{}
			repoWriterMock.On("GetManifest", mock.Anything, mock.Anything, mock.Anything).Return(em, nil)
			repoWriterMock.On("OpenObject", mock.Anything, mock.Anything).Return(em, nil)

			progress := new(Progress)
			bytesRestored, fileCount, fallback, err := Restore(t.Context(), repoWriterMock, progress, tc.snapshotID, tc.dest, tc.incremental, tc.volMode, map[string]string{}, logrus.New(), nil)

			// Check if the returned error matches the expected error
			if tc.expectedError != nil {
				require.ErrorContains(t, err, tc.expectedError.Error())
			} else {
				require.NoError(t, err)
			}

			// Check the number of bytes restored
			assert.Equal(t, tc.expectedBytes, bytesRestored)

			// Check the number of files restored
			assert.Equal(t, tc.expectedCount, fileCount)
			assert.False(t, fallback)
		})
	}
}

func TestFileUploadConcurrency(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	originalSetPolicy := setPolicyFunc
	t.Cleanup(func() { setPolicyFunc = originalSetPolicy })
	for _, tc := range []struct {
		name    string
		config  map[string]string
		want    int
		invalid bool
	}{
		{name: "nil config", want: 2},
		{name: "empty config", config: map[string]string{}, want: 2},
		{name: "unrelated option", config: map[string]string{"ParallelBlocksUpload": "9"}, want: 2},
		{name: "zero", config: map[string]string{"ParallelFilesUpload": "0"}, want: 2},
		{name: "negative", config: map[string]string{"ParallelFilesUpload": "-1"}, want: 2},
		{name: "explicit one", config: map[string]string{"ParallelFilesUpload": "1"}, want: 1},
		{name: "explicit above GOMAXPROCS", config: map[string]string{"ParallelFilesUpload": "9"}, want: 9},
		{name: "invalid", config: map[string]string{"ParallelFilesUpload": "bad"}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			stop := errors.New("stop before persisting policy")
			setPolicyFunc = func(ctx context.Context, rep repo.RepositoryWriter, source snapshot.SourceInfo, pol *policy.Policy) error {
				called = true
				assert.Equal(t, tc.want, pol.UploadPolicy.MaxParallelFileReads.OrDefault(0))
				return stop
			}
			_, err := setupPolicy(t.Context(), nil, snapshot.SourceInfo{}, tc.config, logrus.New())
			if tc.invalid {
				require.ErrorContains(t, err, "failed to get uploader config")
				require.False(t, called)
			} else {
				require.ErrorIs(t, err, stop)
				require.True(t, called)
			}
		})
	}
}

func TestFileRestoreConcurrency(t *testing.T) {
	// Deliberately differ from NumCPU so the previous default fails this test.
	defaultParallel := 2
	if runtime.NumCPU() == defaultParallel {
		defaultParallel = 1
	}
	previous := runtime.GOMAXPROCS(defaultParallel)
	originalFilesystemEntry, originalRestoreEntry := filesystemEntryFunc, restoreEntryFunc
	t.Cleanup(func() {
		runtime.GOMAXPROCS(previous)
		filesystemEntryFunc, restoreEntryFunc = originalFilesystemEntry, originalRestoreEntry
	})

	for _, tc := range []struct {
		name    string
		config  map[string]string
		want    int
		invalid bool
	}{
		{name: "nil config", want: defaultParallel},
		{name: "empty config", config: map[string]string{}, want: defaultParallel},
		{name: "unrelated option", config: map[string]string{"WriteSparseFiles": "true"}, want: defaultParallel},
		{name: "zero", config: map[string]string{"ParallelFilesDownload": "0"}, want: defaultParallel},
		{name: "negative", config: map[string]string{"ParallelFilesDownload": "-1"}, want: defaultParallel},
		{name: "explicit one", config: map[string]string{"ParallelFilesDownload": "1"}, want: 1},
		{name: "explicit above GOMAXPROCS", config: map[string]string{"ParallelFilesDownload": "9"}, want: 9},
		{name: "invalid", config: map[string]string{"ParallelFilesDownload": "bad"}, invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := &repomocks.RepositoryWriter{}
			rep.On("GetManifest", mock.Anything, mock.Anything, mock.Anything).Return(&manifest.EntryMetadata{
				ID:     "test",
				Labels: map[string]string{manifest.TypeLabelKey: snapshot.ManifestType},
			}, nil).Once()
			t.Cleanup(func() { rep.AssertExpectations(t) })
			filesystemEntryFunc = func(ctx context.Context, rep repo.Repository, rootID string, consistentAttributes bool) (fs.Entry, error) {
				return virtualfs.NewStaticDirectory("root", nil), nil
			}
			called := false
			stop := errors.New("stop before restoring data")
			restoreEntryFunc = func(ctx context.Context, rep repo.Repository, output restore.Output, rootEntry fs.Entry, options restore.Options) (restore.Stats, error) {
				called = true
				assert.Equal(t, tc.want, options.Parallel)
				return restore.Stats{}, stop
			}
			_, _, _, err := Restore(t.Context(), rep, new(Progress), "test", t.TempDir(), false,
				uploader.PersistentVolumeFilesystem, tc.config, logrus.New(), nil)
			if tc.invalid {
				require.ErrorContains(t, err, "failed to get parallel restore uploader config")
				require.False(t, called)
			} else {
				require.ErrorIs(t, err, stop)
				require.True(t, called)
			}
		})
	}
}

func TestSetupPolicy(t *testing.T) {
	origSet := setPolicyFunc
	origTree := treeForSourceFunc
	t.Cleanup(func() {
		setPolicyFunc = origSet
		treeForSourceFunc = origTree
	})

	var captured *policy.Policy
	setPolicyFunc = func(ctx context.Context, rep repo.RepositoryWriter, si snapshot.SourceInfo, p *policy.Policy) error {
		captured = p
		return nil
	}
	treeForSourceFunc = func(ctx context.Context, rep repo.Repository, si snapshot.SourceInfo) (*policy.Tree, error) {
		return nil, nil
	}

	repoWriter := &repomocks.RepositoryWriter{}
	repoWriter.On("Flush", mock.Anything).Return(nil)
	sourceInfo := snapshot.SourceInfo{UserName: "u", Host: "h", Path: "/var"}

	windowsMandatory := []string{"/System Volume Information/", "/$Recycle.Bin/"}

	t.Run("exclude JSON appears in ignore rules", func(t *testing.T) {
		captured = nil
		var buf strings.Builder
		log := logrus.New()
		log.SetOutput(&buf)
		_, err := setupPolicy(t.Context(), repoWriter, sourceInfo, map[string]string{
			"Exclude": `["*.tmp","/cache/*"]`,
		}, log)
		require.NoError(t, err)
		require.NotNil(t, captured)
		wantRules := []string{"*.tmp", "/cache/*"}
		if runtime.GOOS == "windows" {
			wantRules = append(wantRules, windowsMandatory...)
		}
		assert.Equal(t, wantRules, captured.FilesPolicy.IgnoreRules)
		assert.Contains(t, buf.String(), "resolved filesystem exclude patterns")
		assert.Contains(t, buf.String(), "*.tmp")
	})

	t.Run("malformed JSON returns error", func(t *testing.T) {
		log := logrus.New()
		log.SetOutput(io.Discard)
		_, err := setupPolicy(t.Context(), repoWriter, sourceInfo, map[string]string{
			"Exclude": "not-json",
		}, log)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read Exclude uploader config")
	})

	t.Run("no Exclude key retains mandatory platform rules", func(t *testing.T) {
		captured = nil
		log := logrus.New()
		log.SetOutput(io.Discard)
		_, err := setupPolicy(t.Context(), repoWriter, sourceInfo, map[string]string{}, log)
		require.NoError(t, err)
		require.NotNil(t, captured)
		if runtime.GOOS == "windows" {
			assert.Equal(t, windowsMandatory, captured.FilesPolicy.IgnoreRules)
		} else {
			assert.Empty(t, captured.FilesPolicy.IgnoreRules)
		}
	})
}

func TestFilesystemIgnoreRulesMandatoryWindowsExclusions(t *testing.T) {
	rootPath := t.TempDir()
	for _, name := range []string{"System Volume Information", "$Recycle.Bin"} {
		require.NoError(t, os.Mkdir(filepath.Join(rootPath, name), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(rootPath, name, "protected.txt"), []byte("protected"), 0600))
	}
	for _, name := range []string{"data.txt", "keep.tmp", "drop.tmp"} {
		require.NoError(t, os.WriteFile(filepath.Join(rootPath, name), []byte(name), 0600))
	}
	ordinary := []string{"data.txt", "keep.tmp", "drop.tmp"}
	for _, tc := range []struct {
		name     string
		goos     string
		patterns []string
		want     []string
	}{
		{name: "no policy patterns", goos: "windows", want: ordinary},
		{name: "broad re-inclusion", goos: "windows", patterns: []string{"*.tmp", "!**"}, want: ordinary},
		{name: "include everything", goos: "windows", patterns: []string{"/*", "!**"}, want: ordinary},
		{name: "targeted re-inclusion", goos: "windows", patterns: []string{"!/System Volume Information/", "!/$Recycle.Bin/"}, want: ordinary},
		{name: "ordinary negation still works", goos: "windows", patterns: []string{"*.tmp", "!keep.tmp"}, want: []string{"data.txt", "keep.tmp"}},
		{name: "Linux has no Windows exclusions", goos: "linux", patterns: []string{"*.tmp", "!**"}, want: []string{"data.txt", "keep.tmp", "drop.tmp", "System Volume Information", "$Recycle.Bin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := getDefaultPolicy()
			p.FilesPolicy.IgnoreRules = filesystemIgnoreRules(tc.patterns, tc.goos)
			if tc.goos == "windows" {
				assert.Equal(t, []string{"/System Volume Information/", "/$Recycle.Bin/"}, p.FilesPolicy.IgnoreRules[len(tc.patterns):])
			}
			assert.True(t, slices.Equal(tc.patterns, p.FilesPolicy.IgnoreRules[:len(tc.patterns)]))
			root, err := getLocalFSEntry(rootPath)
			require.NoError(t, err)
			filtered := ignorefs.New(root.(fs.Directory), policy.BuildTree(map[string]*policy.Policy{".": p}, policy.DefaultPolicy))
			entries, err := fs.GetAllEntries(t.Context(), filtered)
			require.NoError(t, err)
			var names []string
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			assert.ElementsMatch(t, tc.want, names)
		})
	}
}

func TestBackupRawBlockIgnoresExclude(t *testing.T) {
	originalBlock := localBlockEntryFunc
	originalSet, originalTree := setPolicyFunc, treeForSourceFunc
	originalLoad, originalSave := loadSnapshotFunc, saveSnapshotFunc
	originalRetention := applyRetentionPolicyFunc
	t.Cleanup(func() {
		localBlockEntryFunc = originalBlock
		setPolicyFunc, treeForSourceFunc = originalSet, originalTree
		loadSnapshotFunc, saveSnapshotFunc = originalLoad, originalSave
		applyRetentionPolicyFunc = originalRetention
	})
	entry := virtualfs.NewStaticDirectory("device", []fs.Entry{
		virtualfs.StreamingFileFromReader("device", io.NopCloser(strings.NewReader("full device payload"))),
	})
	localBlockEntryFunc = func(string) (fs.Entry, error) { return entry, nil }
	s := injectSnapshotFuncs()
	manifest := &snapshot.Manifest{ID: "full-block", RootEntry: &snapshot.DirEntry{}}
	MockFuncs(s, []mockArgs{
		{returns: []any{manifest, nil}},
		{returns: []any{manifest.ID, nil}},
		{returns: []any{nil, nil}},
		{returns: []any{nil, nil}},
		{returns: []any{nil}},
		{returns: []any{manifest, nil}},
		{returns: []any{nil}},
	})
	var logs strings.Builder
	log := logrus.New()
	log.SetOutput(&logs)
	cfg := map[string]string{"Exclude": `["*"]`, "ParallelFilesUpload": "3"}
	info, _, err := Backup(t.Context(), s.uploderMock, s.repoWriterMock, "/dev/test", "", true, "",
		uploader.PersistentVolumeBlock, cfg, nil, &fakeProgressUpdater{}, log)
	require.NoError(t, err)
	assert.Equal(t, "full-block", info.ID)
	assert.Equal(t, `["*"]`, cfg["Exclude"])
	assert.Contains(t, logs.String(), "level=warning")
	assert.Contains(t, logs.String(), "backing up the full volume")
	s.policyMock.AssertCalled(t, "SetPolicy", mock.Anything, mock.Anything, mock.Anything,
		mock.MatchedBy(func(p *policy.Policy) bool {
			return !slices.Contains(p.FilesPolicy.IgnoreRules, "*") && *p.UploadPolicy.MaxParallelFileReads == 3
		}))
	s.uploderMock.AssertCalled(t, "Upload", mock.Anything, entry, mock.Anything, mock.Anything, mock.Anything)
}

// Walk the public ignorefs wrapper recursively: inspecting IgnoreRules alone
// cannot establish pruning, anchoring, nested filters, or matcher errors.
func TestFilesystemExcludeTraversal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rules   []string
		files   map[string]string
		want    []string
		wantErr bool
	}{
		{name: "root anchoring", rules: []string{"/cache/*"}, files: map[string]string{"cache/a": "a", "nested/cache/b": "b"}, want: []string{"nested/cache/b"}},
		{name: "directory prune", rules: []string{"cache/", "!cache/keep"}, files: map[string]string{"cache/keep": "a", "data": "b"}, want: []string{"data"}},
		{name: "reachable negation", rules: []string{"cache/*", "!cache/keep"}, files: map[string]string{"cache/keep": "a", "cache/drop": "b"}, want: []string{"cache/keep"}},
		{name: "include subtree", rules: []string{"/*", "!/important/"}, files: map[string]string{"important/deep/data": "a", "other": "b"}, want: []string{"important/deep/data"}},
		{name: "double star and hash", rules: []string{"a/**/b", "#literal"}, files: map[string]string{"a/b": "a", "a/x/y/b": "b", "#literal": "c", "data": "d"}, want: []string{"data"}},
		{name: "nested ignore override", rules: []string{"*.tmp"}, files: map[string]string{"nested/.kopiaignore": "!keep.tmp\n", "nested/keep.tmp": "a", "nested/drop.tmp": "b"}, want: []string{"nested/.kopiaignore", "nested/keep.tmp"}},
		{name: "root ignore override", rules: []string{"*.tmp"}, files: map[string]string{".kopiaignore": "!keep.tmp\n", "keep.tmp": "a", "drop.tmp": "b"}, want: []string{".kopiaignore", "keep.tmp"}},
		{name: "pruned ignore unreachable", rules: []string{"cache/"}, files: map[string]string{"cache/.kopiaignore": "!**\n", "cache/keep": "a", "data": "b"}, want: []string{"data"}},
		{name: "cache tag independent of negation", rules: []string{"!**"}, files: map[string]string{"tag/CACHEDIR.TAG": "Signature: 8a477f597d28d172789f06886806bc55\n", "tag/data": "a", "data": "b"}, want: []string{"data"}},
		{name: "no policy preserves filters", files: map[string]string{".kopiaignore": "*.tmp\n", "drop.tmp": "a", "keep": "b"}, want: []string{".kopiaignore", "keep"}},
		{name: "malformed matcher", rules: []string{"bad\\"}, files: map[string]string{"data": "a"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootPath := t.TempDir()
			for name, content := range tc.files {
				path := filepath.Join(rootPath, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
				require.NoError(t, os.WriteFile(path, []byte(content), 0600))
			}
			p := getDefaultPolicy()
			p.FilesPolicy.IgnoreRules = tc.rules
			p, _ = policy.MergePolicies([]*policy.Policy{p}, snapshot.SourceInfo{})
			root, err := getLocalFSEntry(rootPath)
			require.NoError(t, err)
			filtered := ignorefs.New(root.(fs.Directory), policy.BuildTree(map[string]*policy.Policy{".": p}, policy.DefaultPolicy))
			var got []string
			var walk func(fs.Directory, string) error
			walk = func(dir fs.Directory, prefix string) error {
				entries, err := fs.GetAllEntries(t.Context(), dir)
				if err != nil {
					return err
				}
				for _, entry := range entries {
					name := prefix + entry.Name()
					if child, ok := entry.(fs.Directory); ok {
						if err := walk(child, name+"/"); err != nil {
							return err
						}
					} else {
						got = append(got, name)
					}
				}
				return nil
			}
			err = walk(filtered, "")
			if tc.wantErr {
				require.ErrorContains(t, err, "invalid pattern")
				return
			}
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

type traversingSnapshotUploader struct{}

func (traversingSnapshotUploader) Upload(ctx context.Context, root fs.Entry, tree *policy.Tree, _ snapshot.SourceInfo, _ ...*snapshot.Manifest) (*snapshot.Manifest, error) {
	_, err := fs.GetAllEntries(ctx, ignorefs.New(root.(fs.Directory), tree))
	return nil, err
}

func TestMalformedExcludeFailsBeforeCacheDirectoryCanBypassValidation(t *testing.T) {
	oldSet, oldTree := setPolicyFunc, treeForSourceFunc
	t.Cleanup(func() { setPolicyFunc, treeForSourceFunc = oldSet, oldTree })
	var configured *policy.Policy
	setPolicyFunc = func(_ context.Context, _ repo.RepositoryWriter, _ snapshot.SourceInfo, p *policy.Policy) error {
		configured = p
		return nil
	}
	treeForSourceFunc = func(_ context.Context, _ repo.Repository, _ snapshot.SourceInfo) (*policy.Tree, error) {
		effective, _ := policy.MergePolicies([]*policy.Policy{configured}, snapshot.SourceInfo{})
		return policy.BuildTree(map[string]*policy.Policy{".": effective}, policy.DefaultPolicy), nil
	}
	rep := &repomocks.RepositoryWriter{}
	rep.On("Flush", mock.Anything).Return(nil)
	sourcePath := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(sourcePath, "CACHEDIR.TAG"), []byte("Signature: 8a477f597d28d172789f06886806bc55\n"), 0600))
	root, err := getLocalFSEntry(sourcePath)
	require.NoError(t, err)
	_, _, _, err = SnapshotSource(t.Context(), rep, traversingSnapshotUploader{}, snapshot.SourceInfo{}, root, true, "", nil, map[string]string{"Exclude": `["bad\\"]`}, &fakeProgressUpdater{}, logrus.New(), "invalid rules")
	require.ErrorContains(t, err, "invalid filesystem exclude patterns")
	require.ErrorContains(t, err, "invalid pattern")
}

func TestCacheTaggedRootBypassesLazyMatcherCompilation(t *testing.T) {
	path := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(path, "CACHEDIR.TAG"), []byte("Signature: 8a477f597d28d172789f06886806bc55\n"), 0600))
	root, err := getLocalFSEntry(path)
	require.NoError(t, err)
	p := getDefaultPolicy()
	p.FilesPolicy.IgnoreRules = []string{"bad\\"}
	effective, _ := policy.MergePolicies([]*policy.Policy{p}, snapshot.SourceInfo{})
	entries, err := fs.GetAllEntries(t.Context(), ignorefs.New(root.(fs.Directory), policy.BuildTree(map[string]*policy.Policy{".": effective}, policy.DefaultPolicy)))
	require.NoError(t, err)
	require.Empty(t, entries)
}
