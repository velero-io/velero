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
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	testclocks "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	kbclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	"github.com/velero-io/velero/pkg/itemoperation"
	"github.com/velero-io/velero/pkg/itemoperationmap"
	"github.com/velero-io/velero/pkg/kuberesource"
	"github.com/velero-io/velero/pkg/metrics"
	persistencemocks "github.com/velero-io/velero/pkg/persistence/mocks"
	"github.com/velero-io/velero/pkg/plugin/clientmgmt"
	pluginmocks "github.com/velero-io/velero/pkg/plugin/mocks"
	"github.com/velero-io/velero/pkg/plugin/velero"
	riav2mocks "github.com/velero-io/velero/pkg/plugin/velero/mocks/restoreitemaction/v2"
	velerotest "github.com/velero-io/velero/pkg/test"
)

var (
	restorePluginManager = &pluginmocks.Manager{}
	restoreBackupStore   = &persistencemocks.BackupStore{}
	ria                  = &riav2mocks.RestoreItemAction{}
)

func mockRestoreOperationsReconciler(fakeClient kbclient.Client, fakeClock *testclocks.FakeClock, freq time.Duration) *restoreOperationsReconciler {
	abor := NewRestoreOperationsReconciler(
		logrus.StandardLogger(),
		velerov1api.DefaultNamespace,
		fakeClient,
		freq,
		func(logrus.FieldLogger) clientmgmt.Manager { return restorePluginManager },
		NewFakeSingleObjectBackupStoreGetter(restoreBackupStore),
		metrics.NewServerMetrics(),
		itemoperationmap.NewRestoreItemOperationsMap(),
	)
	abor.clock = fakeClock
	return abor
}

func TestRestoreOperationsReconcile(t *testing.T) {
	fakeClock := testclocks.NewFakeClock(time.Now())
	metav1Now := metav1.NewTime(fakeClock.Now())

	defaultBackupLocation := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Result()

	tests := []struct {
		name              string
		restore           *velerov1api.Restore
		restoreOperations []*itemoperation.RestoreOperation
		backup            *velerov1api.Backup
		backupLocation    *velerov1api.BackupStorageLocation
		operationComplete bool
		operationErr      string
		expectError       bool
		expectPhase       velerov1api.RestorePhase
	}{
		{
			name: "WaitingForPluginOperations restore with completed operations is Completed",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-11").
				Backup("backup-1").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-11")).
				Phase(velerov1api.RestorePhaseWaitingForPluginOperations).Result(),
			backup:            defaultBackup().StorageLocation("default").Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			expectPhase:       velerov1api.RestorePhaseFinalizing,
			restoreOperations: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-11",
						RestoreUID:        "foo-11",
						RestoreItemAction: "foo-11",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-11",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseInProgress,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperations restore with incomplete operations is still incomplete",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-12").
				Backup("backup-1").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-12")).
				Phase(velerov1api.RestorePhaseWaitingForPluginOperations).Result(),
			backup:            defaultBackup().StorageLocation("default").Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: false,
			expectPhase:       velerov1api.RestorePhaseWaitingForPluginOperations,
			restoreOperations: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-12",
						RestoreUID:        "foo-12",
						RestoreItemAction: "foo-12",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-12",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseInProgress,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperations restore with completed failed operations is PartiallyFailed",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-13").
				Backup("backup-1").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-13")).
				Phase(velerov1api.RestorePhaseWaitingForPluginOperations).Result(),
			backup:            defaultBackup().StorageLocation("default").Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			operationErr:      "failed",
			expectPhase:       velerov1api.RestorePhaseFinalizingPartiallyFailed,
			restoreOperations: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-13",
						RestoreUID:        "foo-13",
						RestoreItemAction: "foo-13",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-13",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseInProgress,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperationsPartiallyFailed restore with completed operations is PartiallyFailed",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-14").
				Backup("backup-1").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-14")).
				Phase(velerov1api.RestorePhaseWaitingForPluginOperationsPartiallyFailed).Result(),
			backup:            defaultBackup().StorageLocation("default").Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			expectPhase:       velerov1api.RestorePhaseFinalizingPartiallyFailed,
			restoreOperations: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-14",
						RestoreUID:        "foo-14",
						RestoreItemAction: "foo-14",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-14",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseInProgress,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperationsPartiallyFailed restore with incomplete operations is still incomplete",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-15").
				Backup("backup-1").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-15")).
				Phase(velerov1api.RestorePhaseWaitingForPluginOperationsPartiallyFailed).Result(),
			backup:            defaultBackup().StorageLocation("default").Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: false,
			expectPhase:       velerov1api.RestorePhaseWaitingForPluginOperationsPartiallyFailed,
			restoreOperations: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-15",
						RestoreUID:        "foo-15",
						RestoreItemAction: "foo-15",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-15",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseInProgress,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperationsPartiallyFailed restore with completed failed operations is PartiallyFailed",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "restore-16").
				Backup("backup-1").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-16")).
				Phase(velerov1api.RestorePhaseWaitingForPluginOperationsPartiallyFailed).Result(),
			backup:            defaultBackup().StorageLocation("default").Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			operationErr:      "failed",
			expectPhase:       velerov1api.RestorePhaseFinalizingPartiallyFailed,
			restoreOperations: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName:       "restore-16",
						RestoreUID:        "foo-16",
						RestoreItemAction: "foo-16",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-16",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseInProgress,
						Created: &metav1Now,
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.restore == nil {
				return
			}

			initObjs := []runtime.Object{}
			initObjs = append(initObjs, test.restore)
			initObjs = append(initObjs, test.backup)

			if test.backupLocation != nil {
				initObjs = append(initObjs, test.backupLocation)
			}

			fakeClient := velerotest.NewFakeControllerRuntimeClient(t, initObjs...)
			reconciler := mockRestoreOperationsReconciler(fakeClient, fakeClock, defaultRestoreOperationsFrequency)
			restorePluginManager.On("CleanupClients").Return(nil)
			restoreBackupStore.On("GetRestoreItemOperations", test.restore.Name).Return(test.restoreOperations, nil)
			restoreBackupStore.On("PutRestoreItemOperations", mock.Anything, mock.Anything).Return(nil)
			restoreBackupStore.On("PutRestoreMetadata", mock.Anything, mock.Anything).Return(nil)
			for _, operation := range test.restoreOperations {
				ria.On("Progress", operation.Spec.OperationID, mock.Anything).
					Return(velero.OperationProgress{
						Completed: test.operationComplete,
						Err:       test.operationErr,
					}, nil)
				restorePluginManager.On("GetRestoreItemActionV2", operation.Spec.RestoreItemAction).Return(ria, nil)
			}

			_, err := reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: test.restore.Namespace, Name: test.restore.Name}})
			gotErr := err != nil
			assert.Equal(t, test.expectError, gotErr)

			restoreAfter := velerov1api.Restore{}
			err = fakeClient.Get(t.Context(), types.NamespacedName{
				Namespace: test.restore.Namespace,
				Name:      test.restore.Name,
			}, &restoreAfter)

			require.NoError(t, err)
			assert.Equal(t, test.expectPhase, restoreAfter.Status.Phase)
		})
	}
}

// Issue 10932: a failed operation must not be lost when the Restore patch that
// records it fails, or when Velero restarts between the operations upload and
// that patch.
func TestRestoreOperationsReconcileCountsFailedOperationsOnce(t *testing.T) {
	fakeClock := testclocks.NewFakeClock(time.Now())
	metav1Now := metav1.NewTime(fakeClock.Now())

	newOperation := func(opID string, phase itemoperation.OperationPhase) *itemoperation.RestoreOperation {
		return &itemoperation.RestoreOperation{
			Spec: itemoperation.RestoreOperationSpec{
				RestoreName:       "restore-1",
				RestoreUID:        "foo-1",
				RestoreItemAction: "foo-1",
				ResourceIdentifier: velero.ResourceIdentifier{
					GroupResource: kuberesource.Pods,
					Namespace:     "ns-1",
					Name:          opID,
				},
				OperationID: opID,
			},
			Status: itemoperation.OperationStatus{
				Phase:   phase,
				Created: &metav1Now,
			},
		}
	}

	tests := []struct {
		name              string
		phase             velerov1api.RestorePhase
		errors            int
		opsFailed         int
		restoreOperations []*itemoperation.RestoreOperation
		progress          map[string]velero.OperationProgress
		nextProgress      map[string]velero.OperationProgress // from the second reconcile on
		failFirstPatch    bool
		reconciles        int
		expectPhase       velerov1api.RestorePhase
		expectErrors      int
		expectOpsFailed   int
	}{
		{
			name:              "operation fails and the first Restore patch fails",
			phase:             velerov1api.RestorePhaseWaitingForPluginOperations,
			restoreOperations: []*itemoperation.RestoreOperation{newOperation("operation-1", itemoperation.OperationPhaseInProgress)},
			progress:          map[string]velero.OperationProgress{"operation-1": {Completed: true, Err: "data mover failed"}},
			failFirstPatch:    true,
			reconciles:        2,
			expectPhase:       velerov1api.RestorePhaseFinalizingPartiallyFailed,
			expectErrors:      1,
			expectOpsFailed:   1,
		},
		{
			name:              "operation fails and the first patch of a partially failed Restore fails",
			phase:             velerov1api.RestorePhaseWaitingForPluginOperationsPartiallyFailed,
			errors:            2,
			restoreOperations: []*itemoperation.RestoreOperation{newOperation("operation-1", itemoperation.OperationPhaseInProgress)},
			progress:          map[string]velero.OperationProgress{"operation-1": {Completed: true, Err: "data mover failed"}},
			failFirstPatch:    true,
			reconciles:        2,
			expectPhase:       velerov1api.RestorePhaseFinalizingPartiallyFailed,
			expectErrors:      3,
			expectOpsFailed:   1,
		},
		{
			// After a restart the operations map is empty, so the list with the failed operation is read from the object store.
			name:              "restart after the operations upload, before the Restore patch",
			phase:             velerov1api.RestorePhaseWaitingForPluginOperations,
			restoreOperations: []*itemoperation.RestoreOperation{newOperation("operation-1", itemoperation.OperationPhaseFailed)},
			reconciles:        1,
			expectPhase:       velerov1api.RestorePhaseFinalizingPartiallyFailed,
			expectErrors:      1,
			expectOpsFailed:   1,
		},
		{
			name:  "first patch fails while another operation is still running",
			phase: velerov1api.RestorePhaseWaitingForPluginOperations,
			restoreOperations: []*itemoperation.RestoreOperation{
				newOperation("operation-1", itemoperation.OperationPhaseInProgress),
				newOperation("operation-2", itemoperation.OperationPhaseInProgress),
			},
			progress: map[string]velero.OperationProgress{
				"operation-1": {Completed: true, Err: "data mover failed"},
				"operation-2": {},
			},
			failFirstPatch:  true,
			reconciles:      3,
			expectPhase:     velerov1api.RestorePhaseWaitingForPluginOperationsPartiallyFailed,
			expectErrors:    1,
			expectOpsFailed: 1,
		},
		{
			name:  "first patch fails, then another operation fails",
			phase: velerov1api.RestorePhaseWaitingForPluginOperations,
			restoreOperations: []*itemoperation.RestoreOperation{
				newOperation("operation-1", itemoperation.OperationPhaseInProgress),
				newOperation("operation-2", itemoperation.OperationPhaseInProgress),
			},
			progress: map[string]velero.OperationProgress{
				"operation-1": {Completed: true, Err: "data mover failed"},
				"operation-2": {},
			},
			nextProgress:    map[string]velero.OperationProgress{"operation-2": {Completed: true, Err: "data mover failed"}},
			failFirstPatch:  true,
			reconciles:      2,
			expectPhase:     velerov1api.RestorePhaseFinalizingPartiallyFailed,
			expectErrors:    2,
			expectOpsFailed: 2,
		},
		{
			name:      "failure already recorded on the Restore is not counted again",
			phase:     velerov1api.RestorePhaseWaitingForPluginOperationsPartiallyFailed,
			errors:    1,
			opsFailed: 1,
			restoreOperations: []*itemoperation.RestoreOperation{
				newOperation("operation-1", itemoperation.OperationPhaseFailed),
				newOperation("operation-2", itemoperation.OperationPhaseInProgress),
			},
			progress:        map[string]velero.OperationProgress{"operation-2": {Completed: true}},
			reconciles:      1,
			expectPhase:     velerov1api.RestorePhaseFinalizingPartiallyFailed,
			expectErrors:    1,
			expectOpsFailed: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			restore := builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").
				Backup("backup-1").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-1")).
				Phase(test.phase).Result()
			restore.Status.Errors = test.errors
			restore.Status.RestoreItemOperationsFailed = test.opsFailed
			backup := defaultBackup().StorageLocation("default").Result()
			location := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Result()

			fakeClient := velerotest.NewFakeControllerRuntimeClient(t, restore, backup, location)
			failPatch := test.failFirstPatch
			client := interceptor.NewClient(fakeClient.(kbclient.WithWatch), interceptor.Funcs{
				Patch: func(ctx context.Context, c kbclient.WithWatch, obj kbclient.Object, patch kbclient.Patch, opts ...kbclient.PatchOption) error {
					if failPatch {
						failPatch = false
						return errors.New("apiserver unavailable")
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
			})

			manager := &pluginmocks.Manager{}
			store := &persistencemocks.BackupStore{}
			action := &riav2mocks.RestoreItemAction{}
			manager.On("CleanupClients").Return(nil)
			manager.On("GetRestoreItemActionV2", "foo-1").Return(action, nil)
			for opID, progress := range test.progress {
				if next, ok := test.nextProgress[opID]; ok {
					action.On("Progress", opID, mock.Anything).Return(progress, nil).Once()
					progress = next
				}
				action.On("Progress", opID, mock.Anything).Return(progress, nil)
			}
			store.On("GetRestoreItemOperations", restore.Name).Return(test.restoreOperations, nil)
			store.On("PutRestoreItemOperations", mock.Anything, mock.Anything).Return(nil)

			reconciler := NewRestoreOperationsReconciler(
				logrus.StandardLogger(),
				velerov1api.DefaultNamespace,
				client,
				defaultRestoreOperationsFrequency,
				func(logrus.FieldLogger) clientmgmt.Manager { return manager },
				NewFakeSingleObjectBackupStoreGetter(store),
				metrics.NewServerMetrics(),
				itemoperationmap.NewRestoreItemOperationsMap(),
			)
			reconciler.clock = fakeClock

			req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: restore.Namespace, Name: restore.Name}}
			for i := range test.reconciles {
				_, err := reconciler.Reconcile(t.Context(), req)
				if test.failFirstPatch && i == 0 {
					require.ErrorContains(t, err, "apiserver unavailable")
				} else {
					require.NoError(t, err)
				}
			}

			restoreAfter := velerov1api.Restore{}
			require.NoError(t, fakeClient.Get(t.Context(), req.NamespacedName, &restoreAfter))
			assert.Equal(t, test.expectPhase, restoreAfter.Status.Phase)
			assert.Equal(t, test.expectErrors, restoreAfter.Status.Errors)
			assert.Equal(t, test.expectOpsFailed, restoreAfter.Status.RestoreItemOperationsFailed)
		})
	}
}
