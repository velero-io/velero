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

	v2 "github.com/velero-io/velero/pkg/plugin/velero/backupitemaction/v2"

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
	biav2mocks "github.com/velero-io/velero/pkg/plugin/velero/mocks/backupitemaction/v2"
	velerotest "github.com/velero-io/velero/pkg/test"
)

var (
	pluginManager = &pluginmocks.Manager{}
	backupStore   = &persistencemocks.BackupStore{}
	bia           = &biav2mocks.BackupItemAction{}
)

func mockBackupOperationsReconciler(fakeClient kbclient.Client, fakeClock *testclocks.FakeClock, freq time.Duration) *backupOperationsReconciler {
	abor := NewBackupOperationsReconciler(
		logrus.StandardLogger(),
		fakeClient,
		freq,
		func(logrus.FieldLogger) clientmgmt.Manager { return pluginManager },
		NewFakeSingleObjectBackupStoreGetter(backupStore),
		metrics.NewServerMetrics(),
		itemoperationmap.NewBackupItemOperationsMap(),
	)
	abor.clock = fakeClock
	return abor
}

func TestBackupOperationsReconcile(t *testing.T) {
	fakeClock := testclocks.NewFakeClock(time.Now())
	metav1Now := metav1.NewTime(fakeClock.Now())

	defaultBackupLocation := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Result()

	tests := []struct {
		name              string
		backup            *velerov1api.Backup
		backupOperations  []*itemoperation.BackupOperation
		backupLocation    *velerov1api.BackupStorageLocation
		operationComplete bool
		operationErr      string
		expectError       bool
		expectPhase       velerov1api.BackupPhase
	}{
		{
			name: "WaitingForPluginOperations backup with completed operations is Finalizing",
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").
				StorageLocation("default").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-11")).
				Phase(velerov1api.BackupPhaseWaitingForPluginOperations).Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			expectPhase:       velerov1api.BackupPhaseFinalizing,
			backupOperations: []*itemoperation.BackupOperation{
				{
					Spec: itemoperation.BackupOperationSpec{
						BackupName:       "backup-11",
						BackupUID:        "foo-11",
						BackupItemAction: "foo-11",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-11",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseNew,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperations backup with incomplete operations is still incomplete",
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "backup-12").
				StorageLocation("default").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-12")).
				Phase(velerov1api.BackupPhaseWaitingForPluginOperations).Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: false,
			expectPhase:       velerov1api.BackupPhaseWaitingForPluginOperations,
			backupOperations: []*itemoperation.BackupOperation{
				{
					Spec: itemoperation.BackupOperationSpec{
						BackupName:       "backup-12",
						BackupUID:        "foo-12",
						BackupItemAction: "foo-12",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-12",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseNew,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperations backup with completed failed operations is FinalizingPartiallyFailed",
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "backup-13").
				StorageLocation("default").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-13")).
				Phase(velerov1api.BackupPhaseWaitingForPluginOperations).Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			operationErr:      "failed",
			expectPhase:       velerov1api.BackupPhaseFinalizingPartiallyFailed,
			backupOperations: []*itemoperation.BackupOperation{
				{
					Spec: itemoperation.BackupOperationSpec{
						BackupName:       "backup-13",
						BackupUID:        "foo-13",
						BackupItemAction: "foo-13",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-13",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseNew,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperationsPartiallyFailed backup with completed operations is FinalizingPartiallyFailed",
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "backup-14").
				StorageLocation("default").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-14")).
				Phase(velerov1api.BackupPhaseWaitingForPluginOperationsPartiallyFailed).Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			expectPhase:       velerov1api.BackupPhaseFinalizingPartiallyFailed,
			backupOperations: []*itemoperation.BackupOperation{
				{
					Spec: itemoperation.BackupOperationSpec{
						BackupName:       "backup-14",
						BackupUID:        "foo-14",
						BackupItemAction: "foo-14",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-14",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseNew,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperationsPartiallyFailed backup with incomplete operations is still incomplete",
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "backup-15").
				StorageLocation("default").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-15")).
				Phase(velerov1api.BackupPhaseWaitingForPluginOperationsPartiallyFailed).Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: false,
			expectPhase:       velerov1api.BackupPhaseWaitingForPluginOperationsPartiallyFailed,
			backupOperations: []*itemoperation.BackupOperation{
				{
					Spec: itemoperation.BackupOperationSpec{
						BackupName:       "backup-15",
						BackupUID:        "foo-15",
						BackupItemAction: "foo-15",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-15",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseNew,
						Created: &metav1Now,
					},
				},
			},
		},
		{
			name: "WaitingForPluginOperationsPartiallyFailed backup with completed failed operations is FinalizingPartiallyFailed",
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "backup-16").
				StorageLocation("default").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-16")).
				Phase(velerov1api.BackupPhaseWaitingForPluginOperationsPartiallyFailed).Result(),
			backupLocation:    defaultBackupLocation,
			operationComplete: true,
			operationErr:      "failed",
			expectPhase:       velerov1api.BackupPhaseFinalizingPartiallyFailed,
			backupOperations: []*itemoperation.BackupOperation{
				{
					Spec: itemoperation.BackupOperationSpec{
						BackupName:       "backup-16",
						BackupUID:        "foo-16",
						BackupItemAction: "foo-16",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1",
						},
						OperationID: "operation-16",
					},
					Status: itemoperation.OperationStatus{
						Phase:   itemoperation.OperationPhaseNew,
						Created: &metav1Now,
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.backup == nil {
				return
			}

			initObjs := []runtime.Object{}
			initObjs = append(initObjs, test.backup)

			if test.backupLocation != nil {
				initObjs = append(initObjs, test.backupLocation)
			}

			fakeClient := velerotest.NewFakeControllerRuntimeClient(t, initObjs...)
			reconciler := mockBackupOperationsReconciler(fakeClient, fakeClock, defaultBackupOperationsFrequency)
			pluginManager.On("CleanupClients").Return(nil)
			backupStore.On("GetBackupItemOperations", test.backup.Name).Return(test.backupOperations, nil)
			backupStore.On("PutBackupItemOperations", mock.Anything, mock.Anything).Return(nil)
			backupStore.On("PutBackupMetadata", mock.Anything, mock.Anything).Return(nil)
			for _, operation := range test.backupOperations {
				bia.On("Name").Return("test")
				bia.On("Progress", operation.Spec.OperationID, mock.Anything).
					Return(velero.OperationProgress{
						Completed: test.operationComplete,
						Err:       test.operationErr,
					}, nil)
				pluginManager.On("GetBackupItemActionV2", operation.Spec.BackupItemAction).Return(bia, nil)
			}
			_, err := reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: test.backup.Namespace, Name: test.backup.Name}})
			gotErr := err != nil
			assert.Equal(t, test.expectError, gotErr)

			backupAfter := velerov1api.Backup{}
			err = fakeClient.Get(t.Context(), types.NamespacedName{
				Namespace: test.backup.Namespace,
				Name:      test.backup.Name,
			}, &backupAfter)

			require.NoError(t, err)
			assert.Equal(t, test.expectPhase, backupAfter.Status.Phase)
		})
	}
}

func TestWrapErrMsg(t *testing.T) {
	bia2 := &biav2mocks.BackupItemAction{}
	bia2.On("Name").Return("test-bia")
	cases := []struct {
		name     string
		inputErr string
		plugin   v2.BackupItemAction
		expect   string
	}{
		{
			name:     "empty error message",
			inputErr: "",
			plugin:   bia2,
			expect:   "plugin: test-bia",
		},
		{
			name:     "nil bia",
			inputErr: "some error happened",
			plugin:   nil,
			expect:   "some error happened, plugin: unknown",
		},
		{
			name:     "regular error and bia",
			inputErr: "some error happened",
			plugin:   bia2,
			expect:   "some error happened, plugin: test-bia",
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got := wrapErrMsg(test.inputErr, test.plugin)
			assert.Equal(t, test.expect, got)
		})
	}
}

// Issue 10932: a failed operation must not be lost when the Backup patch that
// records it fails, or when Velero restarts between the operations upload and
// that patch.
func TestBackupOperationsReconcileCountsFailedOperationsOnce(t *testing.T) {
	fakeClock := testclocks.NewFakeClock(time.Now())
	metav1Now := metav1.NewTime(fakeClock.Now())

	newOperation := func(opID string, phase itemoperation.OperationPhase) *itemoperation.BackupOperation {
		return &itemoperation.BackupOperation{
			Spec: itemoperation.BackupOperationSpec{
				BackupName:       "backup-1",
				BackupUID:        "foo-1",
				BackupItemAction: "foo-1",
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
		name             string
		phase            velerov1api.BackupPhase
		errors           int
		opsFailed        int
		backupOperations []*itemoperation.BackupOperation
		progress         map[string]velero.OperationProgress
		nextProgress     map[string]velero.OperationProgress // from the second reconcile on
		failFirstPatch   bool
		reconciles       int
		expectPhase      velerov1api.BackupPhase
		expectErrors     int
		expectOpsFailed  int
	}{
		{
			name:             "operation fails and the first Backup patch fails",
			phase:            velerov1api.BackupPhaseWaitingForPluginOperations,
			backupOperations: []*itemoperation.BackupOperation{newOperation("operation-1", itemoperation.OperationPhaseInProgress)},
			progress:         map[string]velero.OperationProgress{"operation-1": {Completed: true, Err: "data mover failed"}},
			failFirstPatch:   true,
			reconciles:       2,
			expectPhase:      velerov1api.BackupPhaseFinalizingPartiallyFailed,
			expectErrors:     1,
			expectOpsFailed:  1,
		},
		{
			name:             "operation fails and the first patch of a partially failed Backup fails",
			phase:            velerov1api.BackupPhaseWaitingForPluginOperationsPartiallyFailed,
			errors:           2,
			backupOperations: []*itemoperation.BackupOperation{newOperation("operation-1", itemoperation.OperationPhaseInProgress)},
			progress:         map[string]velero.OperationProgress{"operation-1": {Completed: true, Err: "data mover failed"}},
			failFirstPatch:   true,
			reconciles:       2,
			expectPhase:      velerov1api.BackupPhaseFinalizingPartiallyFailed,
			expectErrors:     3,
			expectOpsFailed:  1,
		},
		{
			// After a restart the operations map is empty, so the list with the failed operation is read from the object store.
			name:             "restart after the operations upload, before the Backup patch",
			phase:            velerov1api.BackupPhaseWaitingForPluginOperations,
			backupOperations: []*itemoperation.BackupOperation{newOperation("operation-1", itemoperation.OperationPhaseFailed)},
			reconciles:       1,
			expectPhase:      velerov1api.BackupPhaseFinalizingPartiallyFailed,
			expectErrors:     1,
			expectOpsFailed:  1,
		},
		{
			name:  "first patch fails while another operation is still running",
			phase: velerov1api.BackupPhaseWaitingForPluginOperations,
			backupOperations: []*itemoperation.BackupOperation{
				newOperation("operation-1", itemoperation.OperationPhaseInProgress),
				newOperation("operation-2", itemoperation.OperationPhaseInProgress),
			},
			progress: map[string]velero.OperationProgress{
				"operation-1": {Completed: true, Err: "data mover failed"},
				"operation-2": {},
			},
			failFirstPatch:  true,
			reconciles:      3,
			expectPhase:     velerov1api.BackupPhaseWaitingForPluginOperationsPartiallyFailed,
			expectErrors:    1,
			expectOpsFailed: 1,
		},
		{
			name:  "first patch fails, then another operation fails",
			phase: velerov1api.BackupPhaseWaitingForPluginOperations,
			backupOperations: []*itemoperation.BackupOperation{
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
			expectPhase:     velerov1api.BackupPhaseFinalizingPartiallyFailed,
			expectErrors:    2,
			expectOpsFailed: 2,
		},
		{
			name:      "failure already recorded on the Backup is not counted again",
			phase:     velerov1api.BackupPhaseWaitingForPluginOperationsPartiallyFailed,
			errors:    1,
			opsFailed: 1,
			backupOperations: []*itemoperation.BackupOperation{
				newOperation("operation-1", itemoperation.OperationPhaseFailed),
				newOperation("operation-2", itemoperation.OperationPhaseInProgress),
			},
			progress:        map[string]velero.OperationProgress{"operation-2": {Completed: true}},
			reconciles:      1,
			expectPhase:     velerov1api.BackupPhaseFinalizingPartiallyFailed,
			expectErrors:    1,
			expectOpsFailed: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backup := builder.ForBackup(velerov1api.DefaultNamespace, "backup-1").
				StorageLocation("default").
				ItemOperationTimeout(60 * time.Minute).
				ObjectMeta(builder.WithUID("foo-1")).
				Phase(test.phase).Result()
			backup.Status.Errors = test.errors
			backup.Status.BackupItemOperationsFailed = test.opsFailed
			location := builder.ForBackupStorageLocation(velerov1api.DefaultNamespace, "default").Result()

			fakeClient := velerotest.NewFakeControllerRuntimeClient(t, backup, location)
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
			action := &biav2mocks.BackupItemAction{}
			manager.On("CleanupClients").Return(nil)
			manager.On("GetBackupItemActionV2", "foo-1").Return(action, nil)
			action.On("Name").Return("test")
			for opID, progress := range test.progress {
				if next, ok := test.nextProgress[opID]; ok {
					action.On("Progress", opID, mock.Anything).Return(progress, nil).Once()
					progress = next
				}
				action.On("Progress", opID, mock.Anything).Return(progress, nil)
			}
			store.On("GetBackupItemOperations", backup.Name).Return(test.backupOperations, nil)
			store.On("PutBackupItemOperations", mock.Anything, mock.Anything).Return(nil)
			store.On("PutBackupMetadata", mock.Anything, mock.Anything).Return(nil)

			reconciler := NewBackupOperationsReconciler(
				logrus.StandardLogger(),
				client,
				defaultBackupOperationsFrequency,
				func(logrus.FieldLogger) clientmgmt.Manager { return manager },
				NewFakeSingleObjectBackupStoreGetter(store),
				metrics.NewServerMetrics(),
				itemoperationmap.NewBackupItemOperationsMap(),
			)
			reconciler.clock = fakeClock

			req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: backup.Namespace, Name: backup.Name}}
			for i := range test.reconciles {
				_, err := reconciler.Reconcile(t.Context(), req)
				if test.failFirstPatch && i == 0 {
					require.ErrorContains(t, err, "apiserver unavailable")
				} else {
					require.NoError(t, err)
				}
			}

			backupAfter := velerov1api.Backup{}
			require.NoError(t, fakeClient.Get(t.Context(), req.NamespacedName, &backupAfter))
			assert.Equal(t, test.expectPhase, backupAfter.Status.Phase)
			assert.Equal(t, test.expectErrors, backupAfter.Status.Errors)
			assert.Equal(t, test.expectOpsFailed, backupAfter.Status.BackupItemOperationsFailed)
		})
	}
}

func TestAddFailedOperations(t *testing.T) {
	tests := []struct {
		name           string
		errCount       int
		recordedFailed int
		opsFailed      int
		expected       int
	}{
		{name: "no failed operation", errCount: 2, expected: 2},
		{name: "new failed operations are added to earlier errors", errCount: 2, recordedFailed: 1, opsFailed: 3, expected: 4},
		{name: "recorded failed operations are not added again", errCount: 2, recordedFailed: 1, opsFailed: 1, expected: 2},
		{name: "fewer failed operations than recorded does not remove errors", errCount: 2, recordedFailed: 2, opsFailed: 1, expected: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, addFailedOperations(test.errCount, test.recordedFailed, test.opsFailed))
		})
	}
}
