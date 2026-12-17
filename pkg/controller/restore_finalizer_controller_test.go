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

package controller

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"

	volumegroupsnapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumegroupsnapshot/v1"
	snapshotv1api "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	testclocks "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/velero-io/velero/internal/hook"
	"github.com/velero-io/velero/internal/volume"
	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	velerov2alpha1 "github.com/velero-io/velero/pkg/apis/velero/v2alpha1"
	"github.com/velero-io/velero/pkg/builder"
	"github.com/velero-io/velero/pkg/itemoperation"
	"github.com/velero-io/velero/pkg/label"
	"github.com/velero-io/velero/pkg/metrics"
	persistencemocks "github.com/velero-io/velero/pkg/persistence/mocks"
	"github.com/velero-io/velero/pkg/plugin/clientmgmt"
	pluginmocks "github.com/velero-io/velero/pkg/plugin/mocks"
	"github.com/velero-io/velero/pkg/plugin/velero"
	velerotest "github.com/velero-io/velero/pkg/test"
	"github.com/velero-io/velero/pkg/util/boolptr"
	csiutil "github.com/velero-io/velero/pkg/util/csi"
	pkgUtilKubeMocks "github.com/velero-io/velero/pkg/util/kube/mocks"
	"github.com/velero-io/velero/pkg/util/results"
)

func TestRestoreFinalizerReconcile(t *testing.T) {
	defaultStorageLocation := builder.ForBackupStorageLocation("velero", "default").Provider("myCloud").Bucket("bucket").Result()
	now, err := time.Parse(time.RFC1123Z, time.RFC1123Z)
	require.NoError(t, err)
	now = now.Local()
	timestamp := metav1.NewTime(now)
	assert.NotNil(t, timestamp)

	rfrTests := []struct {
		name                     string
		restore                  *velerov1api.Restore
		backup                   *velerov1api.Backup
		location                 *velerov1api.BackupStorageLocation
		expectError              bool
		expectPhase              velerov1api.RestorePhase
		expectWarningsCnt        int
		expectErrsCnt            int
		statusCompare            bool
		expectedCompletedTime    *metav1.Time
		getRestoreVolumeInfosErr error
	}{
		{
			name:          "Restore is not awaiting finalization, skip",
			restore:       builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseInProgress).Result(),
			expectError:   false,
			expectPhase:   velerov1api.RestorePhaseInProgress,
			statusCompare: false,
		},
		{
			name:                  "Upon completion of all finalization tasks in the 'FinalizingPartiallyFailed' phase, the restore process transit to the 'PartiallyFailed' phase.",
			restore:               builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizingPartiallyFailed).Backup("backup-1").Result(),
			backup:                defaultBackup().StorageLocation("default").Result(),
			location:              defaultStorageLocation,
			expectError:           false,
			expectPhase:           velerov1api.RestorePhasePartiallyFailed,
			statusCompare:         true,
			expectedCompletedTime: &timestamp,
			expectWarningsCnt:     0,
			expectErrsCnt:         0,
		},
		{
			name:                  "Upon completion of all finalization tasks in the 'Finalizing' phase, the restore process transit to the 'Completed' phase.",
			restore:               builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Backup("backup-1").Result(),
			backup:                defaultBackup().StorageLocation("default").Result(),
			location:              defaultStorageLocation,
			expectError:           false,
			expectPhase:           velerov1api.RestorePhaseCompleted,
			statusCompare:         true,
			expectedCompletedTime: &timestamp,
			expectWarningsCnt:     0,
			expectErrsCnt:         0,
		},
		{
			name:        "Backup not exist",
			restore:     builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Backup("backup-2").Result(),
			expectError: false,
		},
		{
			name:          "Restore not exist",
			restore:       builder.ForRestore("unknown", "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Result(),
			expectError:   false,
			statusCompare: false,
		},
		{
			name:                     "Fail to get restore volume infos from backup store",
			restore:                  builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Backup("backup-1").Result(),
			backup:                   defaultBackup().StorageLocation("default").Result(),
			location:                 defaultStorageLocation,
			expectError:              true,
			statusCompare:            false,
			getRestoreVolumeInfosErr: errors.New("failed to get restore volume infos"),
		},
	}

	for _, test := range rfrTests {
		t.Run(test.name, func(t *testing.T) {
			if test.restore == nil {
				return
			}

			var (
				fakeClient    = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
				logger        = velerotest.NewLogger()
				pluginManager = &pluginmocks.Manager{}
				backupStore   = &persistencemocks.BackupStore{}
			)

			defer func() {
				// reset defaultStorageLocation resourceVersion
				defaultStorageLocation.ObjectMeta.ResourceVersion = ""
			}()

			r := NewRestoreFinalizerReconciler(
				logger,
				velerov1api.DefaultNamespace,
				fakeClient,
				func(logrus.FieldLogger) clientmgmt.Manager { return pluginManager },
				NewFakeSingleObjectBackupStoreGetter(backupStore),
				metrics.NewServerMetrics(),
				fakeClient,
				hook.NewMultiHookTracker(),
				10*time.Minute,
			)
			r.clock = testclocks.NewFakeClock(now)

			if test.restore != nil && test.restore.Namespace == velerov1api.DefaultNamespace {
				require.NoError(t, r.Client.Create(t.Context(), test.restore))
				if test.getRestoreVolumeInfosErr != nil {
					backupStore.On("GetRestoreVolumeInfos", test.restore.Name).Return(nil, test.getRestoreVolumeInfosErr)
				} else {
					backupStore.On("GetRestoreVolumeInfos", test.restore.Name).Return([]*volume.RestoreVolumeInfo{}, nil)
					backupStore.On("GetRestoredResourceList", test.restore.Name).Return(map[string][]string{}, nil)
					backupStore.On("GetRestoreItemOperations", test.restore.Name).Return([]*itemoperation.RestoreOperation{}, nil)
					backupStore.On("PutRestoreVolumeInfo", test.restore.Name, mock.Anything).Return(nil)
				}
			}
			if test.backup != nil {
				require.NoError(t, r.Client.Create(t.Context(), test.backup))
				backupStore.On("GetBackupVolumeInfos", test.backup.Name).Return(nil, nil)
				pluginManager.On("GetRestoreItemActionsV2").Return(nil, nil)
				pluginManager.On("CleanupClients")
			}
			if test.location != nil {
				require.NoError(t, r.Client.Create(t.Context(), test.location))
			}

			_, err = r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{
				Namespace: test.restore.Namespace,
				Name:      test.restore.Name,
			}})

			assert.Equal(t, test.expectError, err != nil)
			if test.expectError {
				return
			}

			if test.statusCompare {
				restoreAfter := velerov1api.Restore{}
				err = fakeClient.Get(t.Context(), types.NamespacedName{
					Namespace: test.restore.Namespace,
					Name:      test.restore.Name,
				}, &restoreAfter)

				require.NoError(t, err)

				assert.Equal(t, test.expectPhase, restoreAfter.Status.Phase)
				assert.Equal(t, test.expectErrsCnt, restoreAfter.Status.Errors)
				assert.Equal(t, test.expectWarningsCnt, restoreAfter.Status.Warnings)
				require.True(t, test.expectedCompletedTime.Equal(restoreAfter.Status.CompletionTimestamp))
			}
		})
	}
}

func TestRestoreFinalizerReconcileResultsUploadFails(t *testing.T) {
	// When the backup storage location rejects writes (e.g. the bucket is over
	// quota), the restore must still reach a terminal phase instead of retrying
	// the results upload in FinalizingPartiallyFailed forever.
	origBackoff := objectStorageBackoff
	objectStorageBackoff = wait.Backoff{Duration: time.Millisecond, Factor: 1.0, Steps: 3}
	t.Cleanup(func() { objectStorageBackoff = origBackoff })

	now := time.Now().Truncate(time.Second)
	quotaErr := errors.New("PutObject: 403 QuotaExceeded")

	var (
		fakeClient    = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
		logger        = velerotest.NewLogger()
		pluginManager = &pluginmocks.Manager{}
		backupStore   = &persistencemocks.BackupStore{}
	)

	r := NewRestoreFinalizerReconciler(
		logger,
		velerov1api.DefaultNamespace,
		fakeClient,
		func(logrus.FieldLogger) clientmgmt.Manager { return pluginManager },
		NewFakeSingleObjectBackupStoreGetter(backupStore),
		metrics.NewServerMetrics(),
		fakeClient,
		hook.NewMultiHookTracker(),
		10*time.Minute,
	)
	r.clock = testclocks.NewFakeClock(now)

	restore := builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Backup("backup-1").Result()
	backup := defaultBackup().StorageLocation("default").Result()
	location := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Provider("myCloud").Bucket("bucket").Result()

	require.NoError(t, r.Client.Create(t.Context(), restore))
	require.NoError(t, r.Client.Create(t.Context(), backup))
	require.NoError(t, r.Client.Create(t.Context(), location))

	backupStore.On("GetBackupVolumeInfos", backup.Name).Return(nil, nil)
	backupStore.On("GetRestoreVolumeInfos", restore.Name).Return([]*volume.RestoreVolumeInfo{}, nil)
	backupStore.On("GetRestoredResourceList", restore.Name).Return(map[string][]string{}, nil)
	backupStore.On("GetRestoreItemOperations", restore.Name).Return([]*itemoperation.RestoreOperation{}, nil)
	// Both writes the finalizer performs are rejected by the object store.
	backupStore.On("PutRestoreVolumeInfo", restore.Name, mock.Anything).Return(quotaErr)
	backupStore.On("GetRestoreResults", restore.Name).Return(map[string]results.Result{}, nil)
	backupStore.On("PutRestoreResults", mock.Anything, restore.Name, mock.Anything).Return(quotaErr)
	pluginManager.On("GetRestoreItemActionsV2").Return(nil, nil)
	pluginManager.On("CleanupClients")

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{
		Namespace: restore.Namespace,
		Name:      restore.Name,
	}})
	require.NoError(t, err)

	restoreAfter := velerov1api.Restore{}
	require.NoError(t, fakeClient.Get(t.Context(), types.NamespacedName{Namespace: restore.Namespace, Name: restore.Name}, &restoreAfter))
	assert.Equal(t, velerov1api.RestorePhasePartiallyFailed, restoreAfter.Status.Phase)
	// One error from the volume info upload, one from the results upload.
	assert.Equal(t, 2, restoreAfter.Status.Errors)
	require.NotNil(t, restoreAfter.Status.CompletionTimestamp)
	expectedCompletedTime := metav1.NewTime(now)
	require.True(t, expectedCompletedTime.Equal(restoreAfter.Status.CompletionTimestamp))
	backupStore.AssertNumberOfCalls(t, "PutRestoreResults", objectStorageBackoff.Steps)
}

func TestRestoreFinalizerReconcileResultsReadFailsOnce(t *testing.T) {
	origBackoff := objectStorageBackoff
	objectStorageBackoff = wait.Backoff{Duration: time.Millisecond, Factor: 1.0, Steps: 3}
	t.Cleanup(func() { objectStorageBackoff = origBackoff })

	var (
		fakeClient    = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
		logger        = velerotest.NewLogger()
		pluginManager = &pluginmocks.Manager{}
		backupStore   = &persistencemocks.BackupStore{}
	)
	r := NewRestoreFinalizerReconciler(logger, velerov1api.DefaultNamespace, fakeClient,
		func(logrus.FieldLogger) clientmgmt.Manager { return pluginManager },
		NewFakeSingleObjectBackupStoreGetter(backupStore), metrics.NewServerMetrics(), fakeClient,
		hook.NewMultiHookTracker(), 10*time.Minute)
	r.clock = testclocks.NewFakeClock(time.Now().Truncate(time.Second))

	restore := builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Backup("backup-1").Result()
	backup := defaultBackup().StorageLocation("default").Result()
	location := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Provider("myCloud").Bucket("bucket").Result()
	require.NoError(t, r.Client.Create(t.Context(), restore))
	require.NoError(t, r.Client.Create(t.Context(), backup))
	require.NoError(t, r.Client.Create(t.Context(), location))

	backupStore.On("GetBackupVolumeInfos", backup.Name).Return(nil, nil)
	backupStore.On("GetRestoreVolumeInfos", restore.Name).Return([]*volume.RestoreVolumeInfo{}, nil)
	backupStore.On("GetRestoredResourceList", restore.Name).Return(map[string][]string{}, nil)
	backupStore.On("GetRestoreItemOperations", restore.Name).Return([]*itemoperation.RestoreOperation{}, nil)
	// The volume info upload fails, so finalizing has one error to record.
	backupStore.On("PutRestoreVolumeInfo", restore.Name, mock.Anything).Return(errors.New("volume info put failed"))
	// The results read fails once, then storage works again.
	backupStore.On("GetRestoreResults", restore.Name).Return(map[string]results.Result{}, errors.New("503 SlowDown")).Once()
	backupStore.On("GetRestoreResults", restore.Name).Return(map[string]results.Result{}, nil)
	backupStore.On("PutRestoreResults", mock.Anything, restore.Name, mock.Anything).Return(nil)
	pluginManager.On("GetRestoreItemActionsV2").Return(nil, nil)
	pluginManager.On("CleanupClients")

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: restore.Namespace, Name: restore.Name}})
	require.NoError(t, err)

	got := velerov1api.Restore{}
	require.NoError(t, fakeClient.Get(t.Context(), types.NamespacedName{Namespace: restore.Namespace, Name: restore.Name}, &got))
	assert.Equal(t, velerov1api.RestorePhasePartiallyFailed, got.Status.Phase)
	assert.Equal(t, 1, got.Status.Errors)
	backupStore.AssertNumberOfCalls(t, "GetRestoreResults", 2)
	backupStore.AssertNumberOfCalls(t, "PutRestoreResults", 1)
}

func TestRestoreFinalizerReconcileWarningsResultsUploadFails(t *testing.T) {
	// A warning alone leaves the restore Finalizing; a failed results upload
	// must still change the terminal phase to PartiallyFailed.
	origBackoff := objectStorageBackoff
	objectStorageBackoff = wait.Backoff{Duration: time.Millisecond, Factor: 1.0, Steps: 3}
	t.Cleanup(func() { objectStorageBackoff = origBackoff })

	now := time.Now().Truncate(time.Second)
	quotaErr := errors.New("PutObject: 403 QuotaExceeded")

	var (
		fakeClient    = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
		logger        = velerotest.NewLogger()
		pluginManager = &pluginmocks.Manager{}
		backupStore   = &persistencemocks.BackupStore{}
	)

	warningsClient := velerotest.NewFakeControllerRuntimeClientBuilder(t).
		WithRESTMapper(velerotest.VGSTestRESTMapper("v1")).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, _ crclient.WithWatch, obj crclient.Object, patch crclient.Patch, opts ...crclient.PatchOption) error {
				return fakeClient.Patch(ctx, obj, patch, opts...)
			},
			List: func(ctx context.Context, client crclient.WithWatch, list crclient.ObjectList, opts ...crclient.ListOption) error {
				if list.GetObjectKind().GroupVersionKind().Kind == "VolumeGroupSnapshotContentList" {
					return errors.New("listing group snapshots failed")
				}
				return fakeClient.List(ctx, list, opts...)
			},
		}).Build()

	r := NewRestoreFinalizerReconciler(
		logger,
		velerov1api.DefaultNamespace,
		fakeClient,
		func(logrus.FieldLogger) clientmgmt.Manager { return pluginManager },
		NewFakeSingleObjectBackupStoreGetter(backupStore),
		metrics.NewServerMetrics(),
		warningsClient,
		hook.NewMultiHookTracker(),
		10*time.Minute,
	)
	r.clock = testclocks.NewFakeClock(now)

	restore := builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Backup("backup-1").Result()
	backup := defaultBackup().StorageLocation("default").Result()
	location := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Provider("myCloud").Bucket("bucket").Result()

	require.NoError(t, r.Client.Create(t.Context(), restore))
	require.NoError(t, r.Client.Create(t.Context(), backup))
	require.NoError(t, r.Client.Create(t.Context(), location))

	backupStore.On("GetBackupVolumeInfos", backup.Name).Return([]*volume.BackupVolumeInfo{{
		CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-snapshot"},
	}}, nil)
	backupStore.On("GetRestoreVolumeInfos", restore.Name).Return([]*volume.RestoreVolumeInfo{}, nil)
	backupStore.On("GetRestoredResourceList", restore.Name).Return(map[string][]string{}, nil)
	backupStore.On("GetRestoreItemOperations", restore.Name).Return([]*itemoperation.RestoreOperation{}, nil)
	// Volume information uploads successfully; only the results write fails.
	backupStore.On("PutRestoreVolumeInfo", restore.Name, mock.Anything).Return(nil)
	backupStore.On("GetRestoreResults", restore.Name).Return(map[string]results.Result{}, nil)
	backupStore.On("PutRestoreResults", mock.Anything, restore.Name, mock.Anything).Return(quotaErr)
	pluginManager.On("GetRestoreItemActionsV2").Return(nil, nil)
	pluginManager.On("CleanupClients")

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{
		Namespace: restore.Namespace,
		Name:      restore.Name,
	}})
	require.NoError(t, err)

	restoreAfter := velerov1api.Restore{}
	require.NoError(t, fakeClient.Get(t.Context(), types.NamespacedName{Namespace: restore.Namespace, Name: restore.Name}, &restoreAfter))
	assert.Equal(t, velerov1api.RestorePhasePartiallyFailed, restoreAfter.Status.Phase)
	// The warning is retained, and the failed results write is the only error.
	assert.Equal(t, 1, restoreAfter.Status.Warnings)
	assert.Equal(t, 1, restoreAfter.Status.Errors)
	require.NotNil(t, restoreAfter.Status.CompletionTimestamp)
	expectedCompletedTime := metav1.NewTime(now)
	require.True(t, expectedCompletedTime.Equal(restoreAfter.Status.CompletionTimestamp))
	backupStore.AssertNumberOfCalls(t, "PutRestoreResults", objectStorageBackoff.Steps)
}

// A transient object storage error must not fail the restore: the results
// upload is retried, and because the retry succeeds the upload failure is not
// counted in status.errors.
func TestRestoreFinalizerReconcileResultsUploadRetried(t *testing.T) {
	origBackoff := objectStorageBackoff
	objectStorageBackoff = wait.Backoff{Duration: time.Millisecond, Factor: 1.0, Steps: 3}
	t.Cleanup(func() { objectStorageBackoff = origBackoff })

	now := time.Now().Truncate(time.Second)
	quotaErr := errors.New("PutObject: 403 QuotaExceeded")

	var (
		fakeClient    = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
		logger        = velerotest.NewLogger()
		pluginManager = &pluginmocks.Manager{}
		backupStore   = &persistencemocks.BackupStore{}
	)

	r := NewRestoreFinalizerReconciler(
		logger,
		velerov1api.DefaultNamespace,
		fakeClient,
		func(logrus.FieldLogger) clientmgmt.Manager { return pluginManager },
		NewFakeSingleObjectBackupStoreGetter(backupStore),
		metrics.NewServerMetrics(),
		fakeClient,
		hook.NewMultiHookTracker(),
		10*time.Minute,
	)
	r.clock = testclocks.NewFakeClock(now)

	restore := builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Phase(velerov1api.RestorePhaseFinalizing).Backup("backup-1").Result()
	backup := defaultBackup().StorageLocation("default").Result()
	location := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Provider("myCloud").Bucket("bucket").Result()

	require.NoError(t, r.Client.Create(t.Context(), restore))
	require.NoError(t, r.Client.Create(t.Context(), backup))
	require.NoError(t, r.Client.Create(t.Context(), location))

	backupStore.On("GetBackupVolumeInfos", backup.Name).Return(nil, nil)
	backupStore.On("GetRestoreVolumeInfos", restore.Name).Return([]*volume.RestoreVolumeInfo{}, nil)
	backupStore.On("GetRestoredResourceList", restore.Name).Return(map[string][]string{}, nil)
	backupStore.On("GetRestoreItemOperations", restore.Name).Return([]*itemoperation.RestoreOperation{}, nil)
	// The volume info write fails, so finalization has one error and the
	// results upload is attempted.
	backupStore.On("PutRestoreVolumeInfo", restore.Name, mock.Anything).Return(quotaErr)
	backupStore.On("GetRestoreResults", restore.Name).Return(map[string]results.Result{}, nil)
	// First attempt fails, the retry succeeds.
	backupStore.On("PutRestoreResults", mock.Anything, restore.Name, mock.Anything).Return(quotaErr).Once()
	backupStore.On("PutRestoreResults", mock.Anything, restore.Name, mock.Anything).Return(nil).Once()
	pluginManager.On("GetRestoreItemActionsV2").Return(nil, nil)
	pluginManager.On("CleanupClients")

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{
		Namespace: restore.Namespace,
		Name:      restore.Name,
	}})
	require.NoError(t, err)

	restoreAfter := velerov1api.Restore{}
	require.NoError(t, fakeClient.Get(t.Context(), types.NamespacedName{Namespace: restore.Namespace, Name: restore.Name}, &restoreAfter))
	assert.Equal(t, velerov1api.RestorePhasePartiallyFailed, restoreAfter.Status.Phase)
	// Only the volume info failure is counted: the results upload succeeded on
	// retry, so it must not add a second error.
	assert.Equal(t, 1, restoreAfter.Status.Errors)
	require.NotNil(t, restoreAfter.Status.CompletionTimestamp)
	backupStore.AssertNumberOfCalls(t, "PutRestoreResults", 2)
}

func TestUpdateResult(t *testing.T) {
	var (
		fakeClient    = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
		logger        = velerotest.NewLogger()
		pluginManager = &pluginmocks.Manager{}
		backupStore   = &persistencemocks.BackupStore{}
	)

	r := NewRestoreFinalizerReconciler(
		logger,
		velerov1api.DefaultNamespace,
		fakeClient,
		func(logrus.FieldLogger) clientmgmt.Manager { return pluginManager },
		NewFakeSingleObjectBackupStoreGetter(backupStore),
		metrics.NewServerMetrics(),
		fakeClient,
		hook.NewMultiHookTracker(),
		10*time.Minute,
	)
	restore := builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result()
	res := map[string]results.Result{"warnings": {}, "errors": {}}

	backupStore.On("GetRestoreResults", restore.Name).Return(res, nil)
	backupStore.On("PutRestoreResults", mock.Anything, mock.Anything, mock.Anything).Return(nil)

	err := r.updateResults(backupStore, restore, &results.Result{}, &results.Result{})
	require.NoError(t, err)
}

func TestPatchDynamicPVWithVolumeInfo(t *testing.T) {
	tests := []struct {
		name             string
		volumeInfo       []*volume.BackupVolumeInfo
		restoredPVCNames map[string]struct{}
		restore          *velerov1api.Restore
		restoredPVC      []*corev1api.PersistentVolumeClaim
		restoredPV       []*corev1api.PersistentVolume
		expectedPatch    map[string]volume.PVInfo
		expectedErrNum   int
	}{
		{
			name:           "no applicable volumeInfo",
			volumeInfo:     []*volume.BackupVolumeInfo{{BackupMethod: "VeleroNativeSnapshot", PVCName: "pvc1"}},
			restore:        builder.ForRestore(velerov1api.DefaultNamespace, "restore").Result(),
			expectedPatch:  nil,
			expectedErrNum: 0,
		},
		{
			name:           "no restored PVC",
			volumeInfo:     []*volume.BackupVolumeInfo{{BackupMethod: "PodVolumeBackup", PVCName: "pvc1"}},
			restore:        builder.ForRestore(velerov1api.DefaultNamespace, "restore").Result(),
			expectedPatch:  nil,
			expectedErrNum: 0,
		},
		{
			name: "no applicable pv patch",
			volumeInfo: []*volume.BackupVolumeInfo{{
				BackupMethod: "PodVolumeBackup",
				PVCName:      "pvc1",
				PVName:       "pv1",
				PVCNamespace: "ns1",
				PVInfo: &volume.PVInfo{
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
			}},
			restore:          builder.ForRestore(velerov1api.DefaultNamespace, "restore").Result(),
			restoredPVCNames: map[string]struct{}{"ns1/pvc1": {}},
			restoredPV: []*corev1api.PersistentVolume{
				builder.ForPersistentVolume("new-pv1").ObjectMeta(builder.WithLabels("label1", "label1-val")).ClaimRef("ns1", "pvc1").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result()},
			restoredPVC: []*corev1api.PersistentVolumeClaim{
				builder.ForPersistentVolumeClaim("ns1", "pvc1").VolumeName("new-pv1").Phase(corev1api.ClaimBound).Result(),
			},
			expectedPatch:  nil,
			expectedErrNum: 0,
		},
		{
			name: "an applicable pv patch",
			volumeInfo: []*volume.BackupVolumeInfo{{
				BackupMethod: "PodVolumeBackup",
				PVCName:      "pvc1",
				PVName:       "pv1",
				PVCNamespace: "ns1",
				PVInfo: &volume.PVInfo{
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
			}},
			restore:          builder.ForRestore(velerov1api.DefaultNamespace, "restore").Result(),
			restoredPVCNames: map[string]struct{}{"ns1/pvc1": {}},
			restoredPV: []*corev1api.PersistentVolume{
				builder.ForPersistentVolume("new-pv1").ClaimRef("ns1", "pvc1").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result()},
			restoredPVC: []*corev1api.PersistentVolumeClaim{
				builder.ForPersistentVolumeClaim("ns1", "pvc1").VolumeName("new-pv1").Phase(corev1api.ClaimBound).Result(),
			},
			expectedPatch: map[string]volume.PVInfo{"new-pv1": {
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
				Labels:        map[string]string{"label1": "label1-val"},
			}},
			expectedErrNum: 0,
		},
		{
			name: "a mapped namespace restore",
			volumeInfo: []*volume.BackupVolumeInfo{{
				BackupMethod: "PodVolumeBackup",
				PVCName:      "pvc1",
				PVName:       "pv1",
				PVCNamespace: "ns2",
				PVInfo: &volume.PVInfo{
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
			}},
			restore:          builder.ForRestore(velerov1api.DefaultNamespace, "restore").NamespaceMappings("ns2", "ns1").Result(),
			restoredPVCNames: map[string]struct{}{"ns1/pvc1": {}},
			restoredPV: []*corev1api.PersistentVolume{
				builder.ForPersistentVolume("new-pv1").ClaimRef("ns1", "pvc1").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result()},
			restoredPVC: []*corev1api.PersistentVolumeClaim{
				builder.ForPersistentVolumeClaim("ns1", "pvc1").VolumeName("new-pv1").Phase(corev1api.ClaimBound).Result(),
			},
			expectedPatch: map[string]volume.PVInfo{"new-pv1": {
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
				Labels:        map[string]string{"label1": "label1-val"},
			}},
			expectedErrNum: 0,
		},
		{
			name: "two applicable pv patches",
			volumeInfo: []*volume.BackupVolumeInfo{{
				BackupMethod: "PodVolumeBackup",
				PVCName:      "pvc1",
				PVName:       "pv1",
				PVCNamespace: "ns1",
				PVInfo: &volume.PVInfo{
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
			},
				{
					BackupMethod: "CSISnapshot",
					PVCName:      "pvc2",
					PVName:       "pv2",
					PVCNamespace: "ns2",
					PVInfo: &volume.PVInfo{
						ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
						Labels:        map[string]string{"label2": "label2-val"},
					},
				},
			},
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore").Result(),
			restoredPVCNames: map[string]struct{}{
				"ns1/pvc1": {},
				"ns2/pvc2": {},
			},
			restoredPV: []*corev1api.PersistentVolume{
				builder.ForPersistentVolume("new-pv1").ClaimRef("ns1", "pvc1").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
				builder.ForPersistentVolume("new-pv2").ClaimRef("ns2", "pvc2").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
			},
			restoredPVC: []*corev1api.PersistentVolumeClaim{
				builder.ForPersistentVolumeClaim("ns1", "pvc1").VolumeName("new-pv1").Phase(corev1api.ClaimBound).Result(),
				builder.ForPersistentVolumeClaim("ns2", "pvc2").VolumeName("new-pv2").Phase(corev1api.ClaimBound).Result(),
			},
			expectedPatch: map[string]volume.PVInfo{
				"new-pv1": {
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
				"new-pv2": {
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label2": "label2-val"},
				},
			},
			expectedErrNum: 0,
		},
		{
			name: "an applicable pv patch with bound error",
			volumeInfo: []*volume.BackupVolumeInfo{{
				BackupMethod: "PodVolumeBackup",
				PVCName:      "pvc1",
				PVName:       "pv1",
				PVCNamespace: "ns1",
				PVInfo: &volume.PVInfo{
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
			}},
			restore:          builder.ForRestore(velerov1api.DefaultNamespace, "restore").Result(),
			restoredPVCNames: map[string]struct{}{"ns1/pvc1": {}},
			restoredPV: []*corev1api.PersistentVolume{
				builder.ForPersistentVolume("new-pv1").ClaimRef("ns2", "pvc2").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result()},
			restoredPVC: []*corev1api.PersistentVolumeClaim{
				builder.ForPersistentVolumeClaim("ns1", "pvc1").VolumeName("new-pv1").Phase(corev1api.ClaimBound).Result(),
			},
			expectedErrNum: 1,
		},
		{
			name: "two applicable pv patches with an error",
			volumeInfo: []*volume.BackupVolumeInfo{{
				BackupMethod: "PodVolumeBackup",
				PVCName:      "pvc1",
				PVName:       "pv1",
				PVCNamespace: "ns1",
				PVInfo: &volume.PVInfo{
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
			},
				{
					BackupMethod: "CSISnapshot",
					PVCName:      "pvc2",
					PVName:       "pv2",
					PVCNamespace: "ns2",
					PVInfo: &volume.PVInfo{
						ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
						Labels:        map[string]string{"label2": "label2-val"},
					},
				},
			},
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore").Result(),
			restoredPVCNames: map[string]struct{}{
				"ns1/pvc1": {},
				"ns2/pvc2": {},
			},
			restoredPV: []*corev1api.PersistentVolume{
				builder.ForPersistentVolume("new-pv1").ClaimRef("ns1", "pvc1").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
				builder.ForPersistentVolume("new-pv2").ClaimRef("ns3", "pvc3").Phase(corev1api.VolumeBound).ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
			},
			restoredPVC: []*corev1api.PersistentVolumeClaim{
				builder.ForPersistentVolumeClaim("ns1", "pvc1").VolumeName("new-pv1").Phase(corev1api.ClaimBound).Result(),
				builder.ForPersistentVolumeClaim("ns2", "pvc2").VolumeName("new-pv2").Phase(corev1api.ClaimBound).Result(),
			},
			expectedPatch: map[string]volume.PVInfo{
				"new-pv1": {
					ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
					Labels:        map[string]string{"label1": "label1-val"},
				},
			},
			expectedErrNum: 1,
		},
	}

	for _, tc := range tests {
		var (
			fakeClient = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
			logger     = velerotest.NewLogger()
		)
		ctx := &finalizerContext{
			logger:            logger,
			crClient:          fakeClient,
			restore:           tc.restore,
			restoredPVCList:   tc.restoredPVCNames,
			backupVolumeInfos: tc.volumeInfo,
		}

		for _, pv := range tc.restoredPV {
			require.NoError(t, ctx.crClient.Create(t.Context(), pv))
		}
		for _, pvc := range tc.restoredPVC {
			require.NoError(t, ctx.crClient.Create(t.Context(), pvc))
		}

		errs := ctx.patchDynamicPVWithVolumeInfo()
		if tc.expectedErrNum > 0 {
			assert.Len(t, errs.Namespaces, tc.expectedErrNum)
		}

		for pvName, expectedPVInfo := range tc.expectedPatch {
			pv := &corev1api.PersistentVolume{}
			err := ctx.crClient.Get(t.Context(), crclient.ObjectKey{Name: pvName}, pv)
			require.NoError(t, err)

			assert.Equal(t, expectedPVInfo.ReclaimPolicy, string(pv.Spec.PersistentVolumeReclaimPolicy))
			assert.Equal(t, expectedPVInfo.Labels, pv.Labels)
		}
	}
}

func TestWaitRestoreExecHook(t *testing.T) {
	hookTracker1 := hook.NewMultiHookTracker()
	restoreName1 := "restore1"

	hookTracker2 := hook.NewMultiHookTracker()
	restoreName2 := "restore2"
	hookTracker2.Add(restoreName2, "ns", "pod", "con1", "s1", "h1", "", 0)
	hookTracker2.Record(restoreName2, "ns", "pod", "con1", "s1", "h1", "", 0, false, nil)

	hookTracker3 := hook.NewMultiHookTracker()
	restoreName3 := "restore3"
	podNs, podName, container, source, hookName := "ns", "pod", "con1", "s1", "h1"
	hookFailed, hookErr := true, fmt.Errorf("hook failed")
	hookTracker3.Add(restoreName3, podNs, podName, container, source, hookName, hook.PhasePre, 0)

	hookTracker4 := hook.NewMultiHookTracker()
	restoreName4 := "restore4"
	hookTracker4.Add(restoreName4, "ns", "pod", "con1", "s1", "h1", hook.PhasePre, 0)

	tests := []struct {
		name                   string
		hookTracker            *hook.MultiHookTracker
		restore                *velerov1api.Restore
		expectedHooksAttempted int
		expectedHooksFailed    int
		expectedHookErrs       int
		waitSec                int
		podName                string
		podNs                  string
		Container              string
		Source                 string
		hookName               string
		hookFailed             bool
		hookErr                error
		resourceTimeout        time.Duration
		expectTimeoutErr       bool
	}{
		{
			name:                   "no restore exec hooks",
			hookTracker:            hookTracker1,
			restore:                builder.ForRestore(velerov1api.DefaultNamespace, restoreName1).Result(),
			expectedHooksAttempted: 0,
			expectedHooksFailed:    0,
			expectedHookErrs:       0,
		},
		{
			name:                   "1 restore exec hook having been executed",
			hookTracker:            hookTracker2,
			restore:                builder.ForRestore(velerov1api.DefaultNamespace, restoreName2).Result(),
			expectedHooksAttempted: 1,
			expectedHooksFailed:    0,
			expectedHookErrs:       0,
		},
		{
			name:                   "1 restore exec hook to be executed",
			hookTracker:            hookTracker3,
			restore:                builder.ForRestore(velerov1api.DefaultNamespace, restoreName3).Result(),
			waitSec:                2,
			expectedHooksAttempted: 1,
			expectedHooksFailed:    1,
			expectedHookErrs:       1,
			podName:                podName,
			podNs:                  podNs,
			Container:              container,
			Source:                 source,
			hookName:               hookName,
			hookFailed:             hookFailed,
			hookErr:                hookErr,
		},
		{
			name:                   "hook never recorded should timeout instead of hanging",
			hookTracker:            hookTracker4,
			restore:                builder.ForRestore(velerov1api.DefaultNamespace, restoreName4).Result(),
			expectedHooksAttempted: 0,
			expectedHooksFailed:    0,
			expectedHookErrs:       1,
			resourceTimeout:        3 * time.Second,
			expectTimeoutErr:       true,
		},
	}

	for _, tc := range tests {
		var (
			fakeClient = velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
			logger     = velerotest.NewLogger()
		)
		ctx := &finalizerContext{
			logger:           logger,
			crClient:         fakeClient,
			restore:          tc.restore,
			multiHookTracker: tc.hookTracker,
			resourceTimeout:  tc.resourceTimeout,
		}
		require.NoError(t, ctx.crClient.Create(t.Context(), tc.restore))

		if tc.waitSec > 0 {
			go func() {
				time.Sleep(time.Second * time.Duration(tc.waitSec))
				tc.hookTracker.Record(tc.restore.Name, tc.podNs, tc.podName, tc.Container, tc.Source, tc.hookName, hook.PhasePre, 0, tc.hookFailed, tc.hookErr)
			}()
		}

		errs := ctx.WaitRestoreExecHook()
		if tc.expectTimeoutErr {
			assert.NotEmpty(t, errs.Namespaces, "expected timeout error but got none")
			continue
		}
		assert.Len(t, errs.Namespaces, tc.expectedHookErrs)

		updated := &velerov1api.Restore{}
		err := ctx.crClient.Get(t.Context(), crclient.ObjectKey{Namespace: velerov1api.DefaultNamespace, Name: tc.restore.Name}, updated)
		require.NoError(t, err)
		assert.Equal(t, tc.expectedHooksAttempted, updated.Status.HookStatus.HooksAttempted)
		assert.Equal(t, tc.expectedHooksFailed, updated.Status.HookStatus.HooksFailed)
	}
}

// test finishprocessing with mocks of kube client to simulate connection refused
func Test_restoreFinalizerReconciler_finishProcessing(t *testing.T) {
	type args struct {
		// mockClientActions simulate different client errors
		mockClientActions func(*pkgUtilKubeMocks.Client)
		// return bool indicating if the client method was called as expected
		mockClientAsserts func(*pkgUtilKubeMocks.Client) bool
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "restore failed to patch status, should retry on connection refused",
			args: args{
				mockClientActions: func(client *pkgUtilKubeMocks.Client) {
					client.On("Patch", mock.Anything, mock.Anything, mock.Anything).Return(syscall.ECONNREFUSED).Once()
					client.On("Patch", mock.Anything, mock.Anything, mock.Anything).Return(nil)
				},
				mockClientAsserts: func(client *pkgUtilKubeMocks.Client) bool {
					return client.AssertNumberOfCalls(t, "Patch", 2)
				},
			},
		},
		{
			name: "restore failed to patch status, retry on connection refused until max retries",
			args: args{
				mockClientActions: func(client *pkgUtilKubeMocks.Client) {
					client.On("Patch", mock.Anything, mock.Anything, mock.Anything).Return(syscall.ECONNREFUSED)
				},
				mockClientAsserts: func(client *pkgUtilKubeMocks.Client) bool {
					return len(client.Calls) > 2
				},
			},
			wantErr: true,
		},
		{
			name: "restore patch status ok, should not retry",
			args: args{
				mockClientActions: func(client *pkgUtilKubeMocks.Client) {
					client.On("Patch", mock.Anything, mock.Anything, mock.Anything).Return(nil)
				},
				mockClientAsserts: func(client *pkgUtilKubeMocks.Client) bool {
					return client.AssertNumberOfCalls(t, "Patch", 1)
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := pkgUtilKubeMocks.NewClient(t)
			// mock client actions
			tt.args.mockClientActions(client)
			r := &restoreFinalizerReconciler{
				Client:          client,
				metrics:         metrics.NewServerMetrics(),
				clock:           testclocks.NewFakeClock(time.Now()),
				resourceTimeout: 1 * time.Second,
			}
			restore := builder.ForRestore(velerov1api.DefaultNamespace, "restoreName").Result()
			if err := r.finishProcessing(velerov1api.RestorePhaseInProgress, restore, restore); (err != nil) != tt.wantErr {
				t.Errorf("restoreFinalizerReconciler.finishProcessing() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.args.mockClientAsserts(client) {
				t.Errorf("mockClientAsserts() failed")
			}
		})
	}
}

func TestNeedPatch(t *testing.T) {
	tests := []struct {
		name     string
		newPV    *corev1api.PersistentVolume
		pvInfo   *volume.PVInfo
		expected bool
	}{
		{
			name: "reclaim policy differs",
			newPV: builder.ForPersistentVolume("pv1").
				ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result(),
			pvInfo: &volume.PVInfo{
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimRetain),
				Labels:        map[string]string{},
			},
			expected: true,
		},
		{
			name: "backup has label new PV does not",
			newPV: builder.ForPersistentVolume("pv1").
				ObjectMeta(builder.WithLabels("existing", "val")).
				ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result(),
			pvInfo: &volume.PVInfo{
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
				Labels:        map[string]string{"existing": "val", "missing": "val"},
			},
			expected: true,
		},
		{
			name: "same labels same values",
			newPV: builder.ForPersistentVolume("pv1").
				ObjectMeta(builder.WithLabels("key", "val")).
				ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result(),
			pvInfo: &volume.PVInfo{
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
				Labels:        map[string]string{"key": "val"},
			},
			expected: false,
		},
		{
			name: "same label key different values",
			newPV: builder.ForPersistentVolume("pv1").
				ObjectMeta(builder.WithLabels(corev1api.LabelTopologyZone, "us-west-2a")).
				ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result(),
			pvInfo: &volume.PVInfo{
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
				Labels:        map[string]string{corev1api.LabelTopologyZone: "us-east-1a"},
			},
			expected: false,
		},
		{
			name: "new PV has labels backup does not",
			newPV: builder.ForPersistentVolume("pv1").
				ObjectMeta(builder.WithLabels("provisioner-label", "val")).
				ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result(),
			pvInfo: &volume.PVInfo{
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
				Labels:        map[string]string{},
			},
			expected: false,
		},
		{
			name: "both labels nil",
			newPV: builder.ForPersistentVolume("pv1").
				ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result(),
			pvInfo: &volume.PVInfo{
				ReclaimPolicy: string(corev1api.PersistentVolumeReclaimDelete),
				Labels:        nil,
			},
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := needPatch(tc.newPV, tc.pvInfo)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestRestoreOperationList(t *testing.T) {
	var empty []*itemoperation.RestoreOperation
	tests := []struct {
		name         string
		items        []*itemoperation.RestoreOperation
		inputPVCNS   string
		inputPVCName string
		expected     []*itemoperation.RestoreOperation
	}{
		{
			name:         "no restore operations",
			items:        []*itemoperation.RestoreOperation{},
			inputPVCNS:   "ns-1",
			inputPVCName: "pvc-1",
			expected:     empty,
		},
		{
			name: "one operation with matched info and a nil element",
			items: []*itemoperation.RestoreOperation{
				nil,
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-1",
						RestoreUID:        "uid-1",
						RestoreItemAction: "velero.io/csi-pvc-restorer",
						OperationID:       "dd-abbb048d-7036-4855-bf50-ebba978b59a6.2426dd0e-b863-4222b5b2b",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: schema.GroupResource{
								Group:    "",
								Resource: "persistentvolumeclaims",
							},
							Namespace: "ns-1",
							Name:      "pvc-1",
						},
					},
					Status: itemoperation.OperationStatus{
						Phase:          itemoperation.OperationPhaseCompleted,
						OperationUnits: "Byte",
						Description:    "Completed",
					},
				},
			},
			inputPVCNS:   "ns-1",
			inputPVCName: "pvc-1",
			expected: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-1",
						RestoreUID:        "uid-1",
						RestoreItemAction: "velero.io/csi-pvc-restorer",
						OperationID:       "dd-abbb048d-7036-4855-bf50-ebba978b59a6.2426dd0e-b863-4222b5b2b",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: schema.GroupResource{
								Group:    "",
								Resource: "persistentvolumeclaims",
							},
							Namespace: "ns-1",
							Name:      "pvc-1",
						},
					},
					Status: itemoperation.OperationStatus{
						Phase:          itemoperation.OperationPhaseCompleted,
						OperationUnits: "Byte",
						Description:    "Completed",
					},
				},
			},
		},
		{
			name: "one operation with incorrect resource type",
			items: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-1",
						RestoreUID:        "uid-1",
						RestoreItemAction: "velero.io/csi-pvc-restorer",
						OperationID:       "dd-abbb048d-7036-4855-bf50-ebba978b59a6.2426dd0e-b863-4222b5b2b",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: schema.GroupResource{
								Group:    "",
								Resource: "configmaps",
							},
							Namespace: "ns-1",
							Name:      "pvc-1",
						},
					},
					Status: itemoperation.OperationStatus{
						Phase:          itemoperation.OperationPhaseCompleted,
						OperationUnits: "Byte",
						Description:    "Completed",
					},
				},
			},
			inputPVCNS:   "ns-1",
			inputPVCName: "pvc-1",
			expected:     empty,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := restoreItemOperationList{
				items: tt.items,
			}
			assert.Equal(t, tt.expected, l.SelectByPVC(tt.inputPVCNS, tt.inputPVCName))
		})
	}
}

func TestHasVolumeGroupSnapshotHandles(t *testing.T) {
	tests := []struct {
		name       string
		volumeInfo []*volume.BackupVolumeInfo
		expected   bool
	}{
		{
			name:       "nil volumeInfo",
			volumeInfo: nil,
			expected:   false,
		},
		{
			name:       "empty volumeInfo",
			volumeInfo: []*volume.BackupVolumeInfo{},
			expected:   false,
		},
		{
			name: "no CSISnapshotInfo",
			volumeInfo: []*volume.BackupVolumeInfo{
				{PVCName: "pvc-1", BackupMethod: volume.NativeSnapshot},
			},
			expected: false,
		},
		{
			name: "CSISnapshotInfo with empty VolumeGroupSnapshotHandle",
			volumeInfo: []*volume.BackupVolumeInfo{
				{
					PVCName:      "pvc-1",
					BackupMethod: volume.CSISnapshot,
					CSISnapshotInfo: &volume.CSISnapshotInfo{
						SnapshotHandle: "snap-1",
					},
				},
			},
			expected: false,
		},
		{
			name: "one volume with VolumeGroupSnapshotHandle",
			volumeInfo: []*volume.BackupVolumeInfo{
				{
					PVCName:      "pvc-1",
					BackupMethod: volume.CSISnapshot,
					CSISnapshotInfo: &volume.CSISnapshotInfo{
						SnapshotHandle:            "snap-1",
						VolumeGroupSnapshotHandle: "vgs-handle-1",
					},
				},
			},
			expected: true,
		},
		{
			name: "mixed volumes only one with VolumeGroupSnapshotHandle",
			volumeInfo: []*volume.BackupVolumeInfo{
				{PVCName: "pvc-1", BackupMethod: volume.NativeSnapshot},
				{
					PVCName:      "pvc-2",
					BackupMethod: volume.CSISnapshot,
					CSISnapshotInfo: &volume.CSISnapshotInfo{
						SnapshotHandle:            "snap-2",
						VolumeGroupSnapshotHandle: "vgs-handle-2",
					},
				},
			},
			expected: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &finalizerContext{
				backupVolumeInfos: tc.volumeInfo,
			}
			assert.Equal(t, tc.expected, ctx.hasVolumeGroupSnapshotHandles())
		})
	}
}

func TestCleanupStubVGSC(t *testing.T) {
	snapshotHandle1 := "snap-handle-1"
	snapshotHandle2 := "snap-handle-2"
	longRestoreName := "restore-" + strings.Repeat("b", 58) // 66 characters

	stubVGSC := func(groupHandle string, snapshotHandles ...string) *volumegroupsnapshotv1.VolumeGroupSnapshotContent {
		return &volumegroupsnapshotv1.VolumeGroupSnapshotContent{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "vgsc-stub-" + groupHandle,
				Labels: map[string]string{velerov1api.RestoreNameLabel: "restore-1"},
			},
			Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
				Driver: "hostpath.csi.k8s.io",
				Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
					GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
						VolumeGroupSnapshotHandle: groupHandle,
						VolumeSnapshotHandles:     snapshotHandles,
					},
				},
			},
		}
	}
	readyVSC := func(name string, snapshotHandle *string) *snapshotv1api.VolumeSnapshotContent {
		return &snapshotv1api.VolumeSnapshotContent{
			ObjectMeta: metav1.ObjectMeta{
				Name:   name,
				Labels: map[string]string{velerov1api.RestoreNameLabel: "restore-1"},
			},
			Spec: snapshotv1api.VolumeSnapshotContentSpec{
				Driver:         "hostpath.csi.k8s.io",
				DeletionPolicy: snapshotv1api.VolumeSnapshotContentRetain,
				Source:         snapshotv1api.VolumeSnapshotContentSource{SnapshotHandle: snapshotHandle},
			},
			Status: &snapshotv1api.VolumeSnapshotContentStatus{ReadyToUse: boolptr.True()},
		}
	}
	restoredVS := func(name, groupHandle string, readyToUse bool) *snapshotv1api.VolumeSnapshot {
		return &snapshotv1api.VolumeSnapshot{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Namespace:   "ns-1",
				Labels:      map[string]string{velerov1api.RestoreNameLabel: "restore-1"},
				Annotations: map[string]string{velerov1api.VolumeGroupSnapshotHandleAnnotation: groupHandle},
			},
			Status: &snapshotv1api.VolumeSnapshotStatus{ReadyToUse: &readyToUse},
		}
	}

	memberVS := func(name, groupHandle, snapshotHandle string) *snapshotv1api.VolumeSnapshot {
		vs := restoredVS(name, groupHandle, false)
		vs.Annotations[velerov1api.VolumeSnapshotHandleAnnotation] = snapshotHandle
		return vs
	}
	withRestoreLabel := func(obj metav1.Object, restoreName string) {
		obj.SetLabels(map[string]string{velerov1api.RestoreNameLabel: label.GetValidName(restoreName)})
	}
	longNameStub := stubVGSC("vgs-handle-1", snapshotHandle1)
	withRestoreLabel(longNameStub, longRestoreName)
	longNameVS := restoredVS("vs-1", "vgs-handle-1", true)
	withRestoreLabel(longNameVS, longRestoreName)

	tests := []struct {
		name                     string
		restore                  *velerov1api.Restore
		existingVGSCs            []*volumegroupsnapshotv1.VolumeGroupSnapshotContent
		existingVSCs             []*snapshotv1api.VolumeSnapshotContent
		existingVSs              []*snapshotv1api.VolumeSnapshot
		resourceTimeout          time.Duration
		expectedRemaining        int
		expectedWarnings         bool
		expectedWarningSubstring string
		failFirstVSList          bool
		blockVSList              bool
	}{
		{
			// A backup taken before Velero recorded the group members gives a stub
			// with one snapshot handle. The CSI driver rejects it, so the other
			// VolumeSnapshots of the group can never become ready.
			name:          "stub VGSC missing a group member - not waited for, warning names the member",
			restore:       builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{stubVGSC("vgs-handle-1", snapshotHandle1)},
			existingVSs: []*snapshotv1api.VolumeSnapshot{
				memberVS("vs-1", "vgs-handle-1", snapshotHandle1),
				memberVS("vs-2", "vgs-handle-1", snapshotHandle2),
			},
			resourceTimeout:          time.Second,
			expectedRemaining:        0,
			expectedWarnings:         true,
			expectedWarningSubstring: snapshotHandle2,
		},
		{
			// Label values are limited to 63 characters.
			name:              "stub VGSC of a restore with a long name is found and deleted",
			restore:           builder.ForRestore(velerov1api.DefaultNamespace, longRestoreName).Result(),
			existingVGSCs:     []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{longNameStub},
			existingVSs:       []*snapshotv1api.VolumeSnapshot{longNameVS},
			expectedRemaining: 0,
			expectedWarnings:  false,
		},
		{
			// The VolumeSnapshotContent is ReadyToUse before the CSI snapshot controller
			// has updated the VolumeSnapshot, which still needs the stub.
			name:              "stub VGSC kept while a restored VolumeSnapshot of its group is not ready",
			restore:           builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs:     []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{stubVGSC("vgs-handle-1", snapshotHandle1)},
			existingVSCs:      []*snapshotv1api.VolumeSnapshotContent{readyVSC("vsc-1", &snapshotHandle1)},
			existingVSs:       []*snapshotv1api.VolumeSnapshot{restoredVS("vs-1", "vgs-handle-1", false)},
			resourceTimeout:   time.Second,
			expectedRemaining: 0,
			expectedWarnings:  true,
		},
		{
			// The stub lists only the first snapshot handle of the group, because the
			// handles cannot be changed after creation.
			name:          "stub VGSC kept while a group member missing from its snapshot handles is not ready",
			restore:       builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{stubVGSC("vgs-handle-1", snapshotHandle1)},
			existingVSCs: []*snapshotv1api.VolumeSnapshotContent{
				readyVSC("vsc-1", &snapshotHandle1),
				readyVSC("vsc-2", &snapshotHandle2),
			},
			existingVSs: []*snapshotv1api.VolumeSnapshot{
				restoredVS("vs-1", "vgs-handle-1", true),
				restoredVS("vs-2", "vgs-handle-1", false),
			},
			resourceTimeout:   time.Second,
			expectedRemaining: 0,
			expectedWarnings:  true,
		},
		{
			name:          "stub VGSC deleted once the restored VolumeSnapshots of its group are ready",
			restore:       builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{stubVGSC("vgs-handle-1", snapshotHandle1)},
			existingVSCs:  []*snapshotv1api.VolumeSnapshotContent{readyVSC("vsc-1", &snapshotHandle1)},
			existingVSs: []*snapshotv1api.VolumeSnapshot{
				restoredVS("vs-1", "vgs-handle-1", true),
				restoredVS("vs-2", "vgs-handle-1", true),
				// A VolumeSnapshot of another group does not hold this stub.
				restoredVS("vs-other", "vgs-handle-2", false),
			},
			expectedRemaining: 0,
			expectedWarnings:  false,
		},
		{
			name:              "transient VolumeSnapshot list failure retries before deleting the stub",
			restore:           builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs:     []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{stubVGSC("vgs-handle-1", snapshotHandle1)},
			existingVSs:       []*snapshotv1api.VolumeSnapshot{restoredVS("vs-1", "vgs-handle-1", true)},
			resourceTimeout:   21 * time.Second,
			expectedRemaining: 0,
			expectedWarnings:  false,
			failFirstVSList:   true,
		},
		{
			name:                     "VolumeSnapshot list is canceled when the readiness timeout expires",
			restore:                  builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs:            []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{stubVGSC("vgs-handle-1", snapshotHandle1)},
			resourceTimeout:          time.Second,
			expectedRemaining:        0,
			expectedWarnings:         true,
			expectedWarningSubstring: "timed out waiting for VolumeSnapshots related to VGSC",
			blockVSList:              true,
		},
		{
			name:              "no stub VGSCs to clean up",
			restore:           builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs:     nil,
			expectedRemaining: 0,
			expectedWarnings:  false,
		},
		{
			name:    "single stub VGSC deleted after VSCs are ready",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-1",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
							GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
								VolumeGroupSnapshotHandle: "vgs-handle-1",
								VolumeSnapshotHandles:     []string{snapshotHandle1},
							},
						},
					},
				},
			},
			existingVSCs: []*snapshotv1api.VolumeSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vsc-1",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: snapshotv1api.VolumeSnapshotContentSpec{
						Driver:         "rbd.csi.ceph.com",
						DeletionPolicy: snapshotv1api.VolumeSnapshotContentRetain,
						Source: snapshotv1api.VolumeSnapshotContentSource{
							SnapshotHandle: &snapshotHandle1,
						},
						VolumeSnapshotRef: corev1api.ObjectReference{
							Name:      "vs-1",
							Namespace: "ns-1",
						},
					},
					Status: &snapshotv1api.VolumeSnapshotContentStatus{
						ReadyToUse: boolptr.True(),
					},
				},
			},
			expectedRemaining: 0,
			expectedWarnings:  false,
		},
		{
			name:    "multiple stub VGSCs deleted",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-1",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
							GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
								VolumeGroupSnapshotHandle: "vgs-handle-1",
								VolumeSnapshotHandles:     []string{snapshotHandle1},
							},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-2",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
							GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
								VolumeGroupSnapshotHandle: "vgs-handle-2",
								VolumeSnapshotHandles:     []string{snapshotHandle2},
							},
						},
					},
				},
			},
			existingVSCs: []*snapshotv1api.VolumeSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vsc-1",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: snapshotv1api.VolumeSnapshotContentSpec{
						Driver:         "rbd.csi.ceph.com",
						DeletionPolicy: snapshotv1api.VolumeSnapshotContentRetain,
						Source: snapshotv1api.VolumeSnapshotContentSource{
							SnapshotHandle: &snapshotHandle1,
						},
						VolumeSnapshotRef: corev1api.ObjectReference{
							Name:      "vs-1",
							Namespace: "ns-1",
						},
					},
					Status: &snapshotv1api.VolumeSnapshotContentStatus{
						ReadyToUse: boolptr.True(),
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vsc-2",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: snapshotv1api.VolumeSnapshotContentSpec{
						Driver:         "rbd.csi.ceph.com",
						DeletionPolicy: snapshotv1api.VolumeSnapshotContentRetain,
						Source: snapshotv1api.VolumeSnapshotContentSource{
							SnapshotHandle: &snapshotHandle2,
						},
						VolumeSnapshotRef: corev1api.ObjectReference{
							Name:      "vs-2",
							Namespace: "ns-1",
						},
					},
					Status: &snapshotv1api.VolumeSnapshotContentStatus{
						ReadyToUse: boolptr.True(),
					},
				},
			},
			expectedRemaining: 0,
			expectedWarnings:  false,
		},
		{
			name:    "VGSCs from different restore are not deleted",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-mine",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-other",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-2",
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{},
					},
				},
			},
			expectedRemaining: 1,
			expectedWarnings:  false,
		},
		{
			name:    "VGSC deleted even when no snapshot handles in spec",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-empty",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: "restore-1",
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{},
					},
				},
			},
			expectedRemaining: 0,
			expectedWarnings:  false,
		},
		{
			name:    "long restore name matches sanitized VGSC and VSC labels",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, longRestoreName).Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-long-name",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: label.GetValidName(longRestoreName),
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
							GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
								VolumeGroupSnapshotHandle: "vgs-handle-long-name",
								VolumeSnapshotHandles:     []string{snapshotHandle1},
							},
						},
					},
				},
			},
			existingVSCs: []*snapshotv1api.VolumeSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vsc-long-name",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: label.GetValidName(longRestoreName),
						},
					},
					Spec: snapshotv1api.VolumeSnapshotContentSpec{
						Driver:         "rbd.csi.ceph.com",
						DeletionPolicy: snapshotv1api.VolumeSnapshotContentRetain,
						Source: snapshotv1api.VolumeSnapshotContentSource{
							SnapshotHandle: &snapshotHandle1,
						},
						VolumeSnapshotRef: corev1api.ObjectReference{
							Name:      "vs-long-name",
							Namespace: "ns-1",
						},
					},
					Status: &snapshotv1api.VolumeSnapshotContentStatus{
						ReadyToUse: boolptr.True(),
					},
				},
			},
			expectedRemaining: 0,
			expectedWarnings:  false,
		},
		{
			name:    "long restore name with not-ready VolumeSnapshot times out and warns",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, longRestoreName).Result(),
			existingVGSCs: []*volumegroupsnapshotv1.VolumeGroupSnapshotContent{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "vgsc-stub-long-name-not-ready",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: label.GetValidName(longRestoreName),
						},
					},
					Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
						Driver: "rbd.csi.ceph.com",
						Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
							GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
								VolumeGroupSnapshotHandle: "vgs-handle-long-name-not-ready",
								VolumeSnapshotHandles:     []string{snapshotHandle1},
							},
						},
					},
				},
			},
			existingVSs: []*snapshotv1api.VolumeSnapshot{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "vs-long-name-not-ready",
						Namespace: "ns-1",
						Labels: map[string]string{
							velerov1api.RestoreNameLabel: label.GetValidName(longRestoreName),
						},
						Annotations: map[string]string{
							velerov1api.VolumeGroupSnapshotHandleAnnotation: "vgs-handle-long-name-not-ready",
						},
					},
					Status: &snapshotv1api.VolumeSnapshotStatus{
						ReadyToUse: ptr.To(false),
					},
				},
			},
			resourceTimeout:          1 * time.Second,
			expectedRemaining:        0,
			expectedWarnings:         true,
			expectedWarningSubstring: "timed out waiting for VolumeSnapshots related to VGSC",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := velerotest.NewLogger()

			// One VGS-capable client holds both the stub VGSCs (deleted via the csi
			// helpers, which route through the RESTMapper) and the VSCs (read directly
			// by cleanupStubVGSC's readiness wait).
			var seed []runtime.Object
			for _, vgsc := range tc.existingVGSCs {
				seed = append(seed, vgsc)
			}
			for _, vsc := range tc.existingVSCs {
				seed = append(seed, vsc)
			}
			for _, vs := range tc.existingVSs {
				seed = append(seed, vs)
			}
			clientBuilder := velerotest.NewFakeControllerRuntimeClientBuilder(t).
				WithRESTMapper(velerotest.VGSTestRESTMapper("v1")).
				WithRuntimeObjects(seed...)
			vsListCalls := 0
			if tc.failFirstVSList || tc.blockVSList {
				clientBuilder = clientBuilder.WithInterceptorFuncs(interceptor.Funcs{
					List: func(ctx context.Context, client crclient.WithWatch, list crclient.ObjectList, opts ...crclient.ListOption) error {
						if _, ok := list.(*snapshotv1api.VolumeSnapshotList); ok {
							if tc.blockVSList {
								<-ctx.Done()
								return ctx.Err()
							}
							if tc.failFirstVSList {
								vsListCalls++
								if vsListCalls == 1 {
									return fmt.Errorf("temporary VolumeSnapshot list failure")
								}
							}
						}
						return client.List(ctx, list, opts...)
					},
				})
			}
			crClient := clientBuilder.Build()

			// Verify the seeded VSC fixtures exist independently of the selector
			// under test. This makes a broken fixture fail with a clear message
			// instead of looking like a selector regression.
			for _, vsc := range tc.existingVSCs {
				require.NoError(t, crClient.Get(t.Context(), crclient.ObjectKey{Name: vsc.Name}, &snapshotv1api.VolumeSnapshotContent{}))
			}

			resourceTimeout := tc.resourceTimeout
			if resourceTimeout == 0 {
				resourceTimeout = 10 * time.Second
			}
			ctx := &finalizerContext{
				logger:          logger,
				crClient:        crClient,
				restore:         tc.restore,
				resourceTimeout: resourceTimeout,
			}

			warnings := ctx.cleanupStubVGSC()
			if tc.failFirstVSList {
				assert.GreaterOrEqual(t, vsListCalls, 2, "the readiness check should retry the failed list")
			}

			if tc.expectedWarnings {
				assert.False(t, warnings.IsEmpty())
				if tc.expectedWarningSubstring != "" {
					require.NotEmpty(t, warnings.Namespaces["cluster"])
					assert.Contains(t, warnings.Namespaces["cluster"][0], tc.expectedWarningSubstring)
				}
			} else {
				assert.True(t, warnings.IsEmpty(), "expected no warnings")
			}

			remainingList, err := csiutil.ListVGSC(t.Context(), crClient, nil)
			require.NoError(t, err)
			assert.Len(t, remainingList.Items, tc.expectedRemaining)

			// Verify remaining VGSCs don't belong to this restore
			for _, remaining := range remainingList.Items {
				assert.NotEqual(t, label.GetValidName(tc.restore.Name), remaining.Labels[velerov1api.RestoreNameLabel],
					"VGSC %s should have been deleted", remaining.Name)
			}
		})
	}
}

func TestUpdateVolumeInfos(t *testing.T) {
	tests := []struct {
		name                 string
		restore              *velerov1api.Restore
		restoreVolumeInfos   []*volume.RestoreVolumeInfo
		dataDownloads        []*velerov2alpha1.DataDownload
		listErr              error
		putErr               error
		expectedSize         int64
		expectedIncrSize     *int64
		expectedPhase        velerov2alpha1.DataDownloadPhase
		expectedFallbackFull bool
		expectErrs           bool
		expectErrMsg         string
	}{
		{
			name:    "successful update of restore volume infos from data downloads",
			restore: builder.ForRestore("velero", "restore-1").Result(),
			restoreVolumeInfos: []*volume.RestoreVolumeInfo{
				{
					PVCName:      "pvc-1",
					PVCNamespace: "ns-1",
					SnapshotDataMovementInfo: &volume.RestoreSnapshotDataMovementInfo{
						DataMover: "velero",
						Size:      0,
						Phase:     "",
					},
				},
				{
					PVCName:                  "pvc-2",
					PVCNamespace:             "ns-2",
					SnapshotDataMovementInfo: nil,
				},
				{
					PVCName:      "pvc-3",
					PVCNamespace: "ns-3",
					SnapshotDataMovementInfo: &volume.RestoreSnapshotDataMovementInfo{
						DataMover: "velero",
						Size:      100,
						Phase:     velerov2alpha1.DataDownloadPhaseCompleted,
					},
				},
				{
					PVCName:      "pvc-4",
					PVCNamespace: "ns-4",
					FallbackFull: true,
					SnapshotDataMovementInfo: &volume.RestoreSnapshotDataMovementInfo{
						DataMover: "velero",
						Size:      0,
						Phase:     "",
					},
				},
			},
			dataDownloads: []*velerov2alpha1.DataDownload{
				builder.ForDataDownload("velero", "dd-1").
					ObjectMeta(builder.WithLabelsMap(map[string]string{velerov1api.RestoreNameLabel: "restore-1"})).
					TargetVolume(velerov2alpha1.TargetVolumeSpec{PVC: "pvc-1", Namespace: "ns-1"}).
					TotalBytes(4096).
					IncrementalBytes(1024).
					Phase(velerov2alpha1.DataDownloadPhaseCompleted).
					FallbackFull(true).
					Result(),
				builder.ForDataDownload("velero", "dd-2").
					ObjectMeta(builder.WithLabelsMap(map[string]string{velerov1api.RestoreNameLabel: "restore-1"})).
					TargetVolume(velerov2alpha1.TargetVolumeSpec{PVC: "pvc-2", Namespace: "ns-2"}).
					TotalBytes(2048).
					IncrementalBytes(512).
					Phase(velerov2alpha1.DataDownloadPhaseCompleted).
					FallbackFull(true).
					Result(),
				builder.ForDataDownload("velero", "dd-other-restore").
					ObjectMeta(builder.WithLabelsMap(map[string]string{velerov1api.RestoreNameLabel: "restore-other"})).
					TargetVolume(velerov2alpha1.TargetVolumeSpec{PVC: "pvc-3", Namespace: "ns-3"}).
					TotalBytes(9999).
					IncrementalBytes(8888).
					Phase(velerov2alpha1.DataDownloadPhaseFailed).
					FallbackFull(true).
					Result(),
				builder.ForDataDownload("velero", "dd-4").
					ObjectMeta(builder.WithLabelsMap(map[string]string{velerov1api.RestoreNameLabel: "restore-1"})).
					TargetVolume(velerov2alpha1.TargetVolumeSpec{PVC: "pvc-4", Namespace: "ns-4"}).
					TotalBytes(1024).
					IncrementalBytes(256).
					Phase(velerov2alpha1.DataDownloadPhaseCompleted).
					FallbackFull(false).
					Result(),
			},
			expectedSize:         4096,
			expectedIncrSize:     ptr.To(int64(1024)),
			expectedPhase:        velerov2alpha1.DataDownloadPhaseCompleted,
			expectedFallbackFull: true,
			expectErrs:           false,
		},
		{
			name:    "failed to list data downloads",
			restore: builder.ForRestore("velero", "restore-1").Result(),
			restoreVolumeInfos: []*volume.RestoreVolumeInfo{
				{
					PVCName:      "pvc-1",
					PVCNamespace: "ns-1",
					SnapshotDataMovementInfo: &volume.RestoreSnapshotDataMovementInfo{
						DataMover: "velero",
					},
				},
			},
			listErr:      errors.New("list error"),
			expectErrs:   true,
			expectErrMsg: "failed to list data downloads of restore restore-1",
		},
		{
			name:    "failed to put restore volume info to backup store",
			restore: builder.ForRestore("velero", "restore-1").Result(),
			restoreVolumeInfos: []*volume.RestoreVolumeInfo{
				{
					PVCName:      "pvc-1",
					PVCNamespace: "ns-1",
					SnapshotDataMovementInfo: &volume.RestoreSnapshotDataMovementInfo{
						DataMover: "velero",
					},
				},
			},
			putErr:       errors.New("put error"),
			expectErrs:   true,
			expectErrMsg: "failed to put restore volume info for restore restore-1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientBuilder := velerotest.NewFakeControllerRuntimeClientBuilder(t)
			if tc.listErr != nil {
				clientBuilder = clientBuilder.WithInterceptorFuncs(interceptor.Funcs{
					List: func(ctx context.Context, client crclient.WithWatch, list crclient.ObjectList, opts ...crclient.ListOption) error {
						return tc.listErr
					},
				})
			}
			fakeClient := clientBuilder.Build()

			for _, dd := range tc.dataDownloads {
				require.NoError(t, fakeClient.Create(t.Context(), dd))
			}

			backupStore := &persistencemocks.BackupStore{}
			var uploadedData []byte
			if tc.listErr == nil {
				if tc.putErr != nil {
					backupStore.On("PutRestoreVolumeInfo", tc.restore.Name, mock.Anything).Return(tc.putErr)
				} else {
					backupStore.On("PutRestoreVolumeInfo", tc.restore.Name, mock.Anything).Run(func(args mock.Arguments) {
						reader, ok := args.Get(1).(io.Reader)
						require.True(t, ok)
						data, err := io.ReadAll(reader)
						require.NoError(t, err)
						uploadedData = data
					}).Return(nil)
				}
			}

			ctx := &finalizerContext{
				logger:             velerotest.NewLogger(),
				restore:            tc.restore,
				crClient:           fakeClient,
				backupStore:        backupStore,
				restoreVolumeInfos: tc.restoreVolumeInfos,
			}

			errs := ctx.updateVolumeInfos()
			if tc.expectErrs {
				assert.False(t, errs.IsEmpty())
				assert.Contains(t, errs.Namespaces["cluster"][0], tc.expectErrMsg)
			} else {
				assert.True(t, errs.IsEmpty())
				assert.Equal(t, tc.expectedSize, ctx.restoreVolumeInfos[0].SnapshotDataMovementInfo.Size)
				assert.Equal(t, tc.expectedIncrSize, ctx.restoreVolumeInfos[0].SnapshotDataMovementInfo.IncrementalSize)
				assert.Equal(t, tc.expectedPhase, ctx.restoreVolumeInfos[0].SnapshotDataMovementInfo.Phase)
				assert.Equal(t, tc.expectedFallbackFull, ctx.restoreVolumeInfos[0].FallbackFull)
				// pvc-2 had nil SnapshotDataMovementInfo and should remain nil, FallbackFull should remain false
				assert.Nil(t, ctx.restoreVolumeInfos[1].SnapshotDataMovementInfo)
				assert.False(t, ctx.restoreVolumeInfos[1].FallbackFull)
				// pvc-3 belonged to another restore and should be untouched
				assert.Equal(t, int64(100), ctx.restoreVolumeInfos[2].SnapshotDataMovementInfo.Size)
				assert.False(t, ctx.restoreVolumeInfos[2].FallbackFull)
				// pvc-4 had FallbackFull updated to false from data download
				assert.Equal(t, int64(1024), ctx.restoreVolumeInfos[3].SnapshotDataMovementInfo.Size)
				assert.Equal(t, ptr.To(int64(256)), ctx.restoreVolumeInfos[3].SnapshotDataMovementInfo.IncrementalSize)
				assert.Equal(t, velerov2alpha1.DataDownloadPhaseCompleted, ctx.restoreVolumeInfos[3].SnapshotDataMovementInfo.Phase)
				assert.False(t, ctx.restoreVolumeInfos[3].FallbackFull)

				// Verify the content uploaded to backup store can be decoded and matches
				require.NotEmpty(t, uploadedData)
				gzr, err := gzip.NewReader(bytes.NewReader(uploadedData))
				require.NoError(t, err)
				defer gzr.Close()

				var decoded []*volume.RestoreVolumeInfo
				require.NoError(t, json.NewDecoder(gzr).Decode(&decoded))
				assert.Equal(t, ctx.restoreVolumeInfos, decoded)
			}
		})
	}
}

func TestUpdateVolumeInfosLongRestoreName(t *testing.T) {
	// A Restore name can be up to 253 characters, but a label value is capped
	// at 63 bytes. DataDownloads are labeled with
	// label.GetValidName(restore.Name), so the finalizer's list selector must
	// use the same sanitized value or it will not find them (and a real API
	// server will reject the selector outright).
	longRestoreName := "restore-" + strings.Repeat("a", 58) // 66 characters
	require.Greater(t, len(longRestoreName), 63)

	restore := builder.ForRestore("velero", longRestoreName).Result()
	dataDownload := builder.ForDataDownload("velero", "dd-long-name").
		ObjectMeta(builder.WithLabelsMap(map[string]string{
			velerov1api.RestoreNameLabel: label.GetValidName(longRestoreName),
		})).
		TargetVolume(velerov2alpha1.TargetVolumeSpec{PVC: "pvc-1", Namespace: "ns-1"}).
		TotalBytes(4096).
		IncrementalBytes(1024).
		Phase(velerov2alpha1.DataDownloadPhaseCompleted).
		FallbackFull(true).
		Result()

	fakeClient := velerotest.NewFakeControllerRuntimeClient(t, dataDownload)

	backupStore := &persistencemocks.BackupStore{}
	backupStore.On("PutRestoreVolumeInfo", longRestoreName, mock.Anything).Return(nil)

	ctx := &finalizerContext{
		logger:      velerotest.NewLogger(),
		restore:     restore,
		crClient:    fakeClient,
		backupStore: backupStore,
		restoreVolumeInfos: []*volume.RestoreVolumeInfo{
			{
				PVCName:      "pvc-1",
				PVCNamespace: "ns-1",
				SnapshotDataMovementInfo: &volume.RestoreSnapshotDataMovementInfo{
					DataMover: "velero",
				},
			},
		},
	}

	errs := ctx.updateVolumeInfos()
	assert.True(t, errs.IsEmpty(), "expected no errors, got: %v", errs)
	assert.Equal(t, int64(4096), ctx.restoreVolumeInfos[0].SnapshotDataMovementInfo.Size)
	assert.Equal(t, ptr.To(int64(1024)), ctx.restoreVolumeInfos[0].SnapshotDataMovementInfo.IncrementalSize)
	assert.Equal(t, velerov2alpha1.DataDownloadPhaseCompleted, ctx.restoreVolumeInfos[0].SnapshotDataMovementInfo.Phase)
	assert.True(t, ctx.restoreVolumeInfos[0].FallbackFull)
	backupStore.AssertExpectations(t)
}

func TestUpdateVolumeInfosRetriesTransientUploadError(t *testing.T) {
	origBackoff := objectStorageBackoff
	objectStorageBackoff = wait.Backoff{Duration: time.Millisecond, Factor: 1.0, Steps: 3}
	t.Cleanup(func() { objectStorageBackoff = origBackoff })

	fakeClient := velerotest.NewFakeControllerRuntimeClientBuilder(t).Build()
	restore := builder.ForRestore("velero", "restore-1").Result()
	volumeInfos := []*volume.RestoreVolumeInfo{
		{
			PVCName:      "pvc-1",
			PVCNamespace: "ns-1",
			SnapshotDataMovementInfo: &volume.RestoreSnapshotDataMovementInfo{
				DataMover: "velero",
			},
		},
	}

	backupStore := &persistencemocks.BackupStore{}
	var uploadedData []byte
	attempts := 0
	// First attempt drains the reader and returns a transient error; second
	// attempt must still receive the complete gzip payload.
	backupStore.On("PutRestoreVolumeInfo", restore.Name, mock.Anything).Run(func(args mock.Arguments) {
		attempts++
		reader, ok := args.Get(1).(io.Reader)
		require.True(t, ok)
		data, err := io.ReadAll(reader)
		require.NoError(t, err)
		uploadedData = data
	}).Return(errors.New("transient upload error")).Once()
	backupStore.On("PutRestoreVolumeInfo", restore.Name, mock.Anything).Run(func(args mock.Arguments) {
		attempts++
		reader, ok := args.Get(1).(io.Reader)
		require.True(t, ok)
		data, err := io.ReadAll(reader)
		require.NoError(t, err)
		uploadedData = data
	}).Return(nil).Once()

	ctx := &finalizerContext{
		logger:             velerotest.NewLogger(),
		restore:            restore,
		crClient:           fakeClient,
		backupStore:        backupStore,
		restoreVolumeInfos: volumeInfos,
	}

	errs := ctx.updateVolumeInfos()
	assert.True(t, errs.IsEmpty())
	assert.Equal(t, 2, attempts)

	require.NotEmpty(t, uploadedData)
	gzr, err := gzip.NewReader(bytes.NewReader(uploadedData))
	require.NoError(t, err)
	defer gzr.Close()

	var decoded []*volume.RestoreVolumeInfo
	require.NoError(t, json.NewDecoder(gzr).Decode(&decoded))
	assert.Equal(t, volumeInfos, decoded)
}
