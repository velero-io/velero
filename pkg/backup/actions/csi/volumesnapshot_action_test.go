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

package csi

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	volumegroupsnapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumegroupsnapshot/v1"
	snapshotv1api "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	factorymocks "github.com/velero-io/velero/pkg/client/mocks"
	"github.com/velero-io/velero/pkg/kuberesource"
	"github.com/velero-io/velero/pkg/plugin/velero"
	velerotest "github.com/velero-io/velero/pkg/test"
)

func TestVSExecutePreservesGroupMembersDuringFinalization(t *testing.T) {
	for _, phase := range []velerov1api.BackupPhase{velerov1api.BackupPhaseFinalizing, velerov1api.BackupPhaseFinalizingPartiallyFailed} {
		t.Run(string(phase), func(t *testing.T) {
			backup := builder.ForBackup("velero", "backup").ObjectMeta(builder.WithUID("backup-uid")).Phase(phase).Result()
			vs := builder.ForVolumeSnapshot("app", "vs").ObjectMeta(builder.WithLabels(velerov1api.BackupUIDLabel, "backup-uid")).Status().BoundVolumeSnapshotContentName("vsc").Result()
			vs.Status.VolumeGroupSnapshotName = ptr.To("group")
			vsc := builder.ForVolumeSnapshotContent("vsc").Result()
			client := velerotest.NewFakeControllerRuntimeClient(t, vs, vsc)
			action := &volumeSnapshotBackupItemAction{log: velerotest.NewLogger(), crClient: client}
			obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(vs)
			require.NoError(t, err)
			result, additionalItems, operation, updates, err := action.Execute(&unstructured.Unstructured{Object: obj}, backup)
			require.NoError(t, err)
			require.NotNil(t, result)
			require.Empty(t, additionalItems)
			require.Empty(t, operation)
			require.Empty(t, updates)
			require.NoError(t, client.Get(t.Context(), crclient.ObjectKeyFromObject(vs), &snapshotv1api.VolumeSnapshot{}))
		})
	}
}

func TestVSExecute(t *testing.T) {
	snapshotHandle := "handle"

	tests := []struct {
		name                    string
		backup                  *velerov1api.Backup
		vs                      *snapshotv1api.VolumeSnapshot
		vsc                     *snapshotv1api.VolumeSnapshotContent
		expectedErr             string
		expectedAdditionalItems []velero.ResourceIdentifier
		expectedItemToUpdate    []velero.ResourceIdentifier
	}{
		{
			name: "Normal case",
			backup: builder.ForBackup("velero", "backup").
				ObjectMeta(builder.WithUID("backup-uid")).
				Phase(velerov1api.BackupPhaseInProgress).Result(),
			vs: builder.ForVolumeSnapshot("velero", "vs").
				ObjectMeta(builder.WithLabels(
					velerov1api.BackupNameLabel, "backup")).
				VolumeSnapshotClass("class").Status().
				BoundVolumeSnapshotContentName("vsc").Result(),
			vsc: builder.ForVolumeSnapshotContent("vsc").Status(
				&snapshotv1api.VolumeSnapshotContentStatus{
					SnapshotHandle: &snapshotHandle,
				},
			).Result(),
			expectedErr: "",
			expectedAdditionalItems: []velero.ResourceIdentifier{
				{
					GroupResource: kuberesource.VolumeSnapshotClasses,
					Name:          "class",
				},
				{
					GroupResource: kuberesource.VolumeSnapshotContents,
					Name:          "vsc",
				},
			},
			expectedItemToUpdate: []velero.ResourceIdentifier{
				{
					GroupResource: kuberesource.VolumeSnapshots,
					Namespace:     "velero",
					Name:          "vs",
				},
				{
					GroupResource: kuberesource.VolumeSnapshotContents,
					Name:          "vsc",
				},
			},
		},
		{
			name: "VS not have VSClass",
			backup: builder.ForBackup("velero", "backup").
				Phase(velerov1api.BackupPhaseInProgress).Result(),
			vs: builder.ForVolumeSnapshot("velero", "vs").
				ObjectMeta(builder.WithLabels(
					velerov1api.BackupNameLabel, "backup")).
				Status().
				BoundVolumeSnapshotContentName("vsc").Result(),
			vsc: builder.ForVolumeSnapshotContent("vsc").Status(
				&snapshotv1api.VolumeSnapshotContentStatus{
					SnapshotHandle: &snapshotHandle,
				},
			).Result(),
			expectedErr: "",
			expectedAdditionalItems: []velero.ResourceIdentifier{
				{
					GroupResource: kuberesource.VolumeSnapshotContents,
					Name:          "vsc",
				},
			},
			expectedItemToUpdate: []velero.ResourceIdentifier{
				{
					GroupResource: kuberesource.VolumeSnapshots,
					Namespace:     "velero",
					Name:          "vs",
				},
				{
					GroupResource: kuberesource.VolumeSnapshotContents,
					Name:          "vsc",
				},
			},
		},
		{
			name: "Backup in finalizing phase - skip VSC lookup",
			backup: builder.ForBackup("velero", "backup").
				Phase(velerov1api.BackupPhaseFinalizing).Result(),
			vs: builder.ForVolumeSnapshot("velero", "vs").
				ObjectMeta(builder.WithLabels(
					velerov1api.BackupNameLabel, "backup")).
				Status().
				BoundVolumeSnapshotContentName("vsc").Result(),
			vsc:                     nil, // VSC won't be created/fetched
			expectedErr:             "",
			expectedAdditionalItems: nil,
			expectedItemToUpdate:    nil,
		},
		{
			name: "Backup in finalizing partially failed phase - skip VSC lookup",
			backup: builder.ForBackup("velero", "backup").
				Phase(velerov1api.BackupPhaseFinalizingPartiallyFailed).Result(),
			vs: builder.ForVolumeSnapshot("velero", "vs").
				ObjectMeta(builder.WithLabels(
					velerov1api.BackupNameLabel, "backup")).
				Status().
				BoundVolumeSnapshotContentName("vsc").Result(),
			vsc:                     nil, // VSC won't be created/fetched
			expectedErr:             "",
			expectedAdditionalItems: nil,
			expectedItemToUpdate:    nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vsBIA := volumeSnapshotBackupItemAction{
				log:      logrus.New(),
				crClient: velerotest.NewFakeControllerRuntimeClient(t, tc.vs),
			}

			item, err := runtime.DefaultUnstructuredConverter.ToUnstructured(tc.vs)
			require.NoError(t, err)

			if tc.vsc != nil {
				require.NoError(t, vsBIA.crClient.Create(t.Context(), tc.vsc))
			}

			_, additionalItems, _, itemToUpdate, err := vsBIA.Execute(&unstructured.UnstructuredList{Object: item}, tc.backup)
			if tc.expectedErr == "" {
				require.NoError(t, err)
			} else {
				require.Equal(t, tc.expectedErr, err.Error())
			}

			require.ElementsMatch(t, tc.expectedAdditionalItems, additionalItems)
			require.ElementsMatch(t, tc.expectedItemToUpdate, itemToUpdate)
			if tc.name == "Normal case" {
				updatedVSC := &snapshotv1api.VolumeSnapshotContent{}
				require.NoError(t, vsBIA.crClient.Get(t.Context(), crclient.ObjectKey{Name: "vsc"}, updatedVSC))
				require.Equal(t, "backup-uid", updatedVSC.Labels[velerov1api.BackupUIDLabel])
			}
		})
	}
}

func TestVSExecuteRecordsGroupMemberHandles(t *testing.T) {
	groupVGS := func(boundContent string) *volumegroupsnapshotv1.VolumeGroupSnapshot {
		vgs := &volumegroupsnapshotv1.VolumeGroupSnapshot{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "group"},
			Status:     &volumegroupsnapshotv1.VolumeGroupSnapshotStatus{},
		}
		if boundContent != "" {
			vgs.Status.BoundVolumeGroupSnapshotContentName = ptr.To(boundContent)
		}
		return vgs
	}
	groupVGSC := func(name, groupHandle string, snapshotHandles ...string) *volumegroupsnapshotv1.VolumeGroupSnapshotContent {
		vgsc := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status:     &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{VolumeGroupSnapshotHandle: ptr.To(groupHandle)},
		}
		for _, h := range snapshotHandles {
			vgsc.Status.VolumeSnapshotInfoList = append(vgsc.Status.VolumeSnapshotInfoList, volumegroupsnapshotv1.VolumeSnapshotInfo{SnapshotHandle: h})
		}
		return vgsc
	}

	tests := []struct {
		name            string
		objects         []runtime.Object
		noGroupName     bool
		expectedHandles string
	}{
		{
			name:            "group snapshot content found - every member handle is recorded",
			objects:         []runtime.Object{groupVGS("ours"), groupVGSC("ours", "group-1", "snap-1", "snap-2")},
			expectedHandles: `["snap-1","snap-2"]`,
		},
		{
			name:            "empty member handles are skipped",
			objects:         []runtime.Object{groupVGS("ours"), groupVGSC("ours", "group-1", "snap-1", "", "snap-2")},
			expectedHandles: `["snap-1","snap-2"]`,
		},
		{
			name:            "group snapshot content lists no handles - nothing is recorded",
			objects:         []runtime.Object{groupVGS("ours"), groupVGSC("ours", "group-1")},
			expectedHandles: "",
		},
		{
			name:            "group snapshot content of another group - nothing is recorded",
			objects:         []runtime.Object{groupVGS("ours"), groupVGSC("ours", "group-2", "snap-3")},
			expectedHandles: "",
		},
		{
			name:            "group snapshot not found - nothing is recorded",
			objects:         []runtime.Object{groupVGSC("ours", "group-1", "snap-1", "snap-2")},
			expectedHandles: "",
		},
		{
			name:            "VolumeSnapshot without a group snapshot name - nothing is recorded",
			objects:         []runtime.Object{groupVGS("ours"), groupVGSC("ours", "group-1", "snap-1", "snap-2")},
			noGroupName:     true,
			expectedHandles: "",
		},
		{
			name:            "group snapshot not bound to a content - nothing is recorded",
			objects:         []runtime.Object{groupVGS(""), groupVGSC("ours", "group-1", "snap-1", "snap-2")},
			expectedHandles: "",
		},
		{
			name:            "group snapshot content not found - nothing is recorded",
			objects:         []runtime.Object{groupVGS("ours")},
			expectedHandles: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			backup := builder.ForBackup("velero", "backup").Phase(velerov1api.BackupPhaseInProgress).Result()
			vs := builder.ForVolumeSnapshot("app", "vs").Status().BoundVolumeSnapshotContentName("vsc").Result()
			if !tc.noGroupName {
				vs.Status.VolumeGroupSnapshotName = ptr.To("group")
			}
			vsc := builder.ForVolumeSnapshotContent("vsc").Status(&snapshotv1api.VolumeSnapshotContentStatus{
				SnapshotHandle:            ptr.To("snap-1"),
				VolumeGroupSnapshotHandle: ptr.To("group-1"),
			}).Result()
			logger, logHook := logtest.NewNullLogger()
			action := &volumeSnapshotBackupItemAction{
				log:      logger,
				crClient: velerotest.NewFakeControllerRuntimeClientWithVGS(t, append(tc.objects, vs, vsc)...),
			}

			obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(vs)
			require.NoError(t, err)
			result, _, _, _, err := action.Execute(&unstructured.Unstructured{Object: obj}, backup)
			require.NoError(t, err)

			// Plugin warnings count as backup warnings, and the restore can
			// still rebuild missing member handles from the backup volume info.
			for _, entry := range logHook.AllEntries() {
				require.Greater(t, entry.Level, logrus.WarnLevel, "unexpected log at level %s: %s", entry.Level, entry.Message)
			}

			handles, found := result.UnstructuredContent()["metadata"].(map[string]any)["annotations"].(map[string]any)[velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation]
			if tc.expectedHandles == "" {
				require.False(t, found, "unexpected member handles %v", handles)
				return
			}
			require.Equal(t, tc.expectedHandles, handles)
		})
	}
}

type v1beta1VGSBackupClient struct {
	crclient.Client
}

func (c *v1beta1VGSBackupClient) Get(ctx context.Context, key crclient.ObjectKey, obj crclient.Object, opts ...crclient.GetOption) error {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		switch u.GetKind() {
		case "VolumeGroupSnapshot":
			u.Object = map[string]any{
				"apiVersion": "groupsnapshot.storage.k8s.io/v1beta1",
				"kind":       "VolumeGroupSnapshot",
				"metadata":   map[string]any{"namespace": key.Namespace, "name": key.Name},
				"status":     map[string]any{"boundVolumeGroupSnapshotContentName": "group-content"},
			}
			return nil
		case "VolumeGroupSnapshotContent":
			u.Object = map[string]any{
				"apiVersion": "groupsnapshot.storage.k8s.io/v1beta1",
				"kind":       "VolumeGroupSnapshotContent",
				"metadata":   map[string]any{"name": key.Name},
				"status": map[string]any{
					"volumeGroupSnapshotHandle": "group-handle",
					"volumeSnapshotHandlePairList": []any{
						map[string]any{"volumeHandle": "volume-1", "snapshotHandle": "snapshot-1"},
						map[string]any{"volumeHandle": "volume-2", "snapshotHandle": "snapshot-2"},
					},
				},
			}
			return nil
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func TestVSExecuteRecordsSkippedGroupMemberOnV1beta1OnlyAPI(t *testing.T) {
	backup := builder.ForBackup("velero", "backup").ObjectMeta(builder.WithUID("backup-uid")).Phase(velerov1api.BackupPhaseInProgress).Result()
	vs := builder.ForVolumeSnapshot("app", "vs").Status().BoundVolumeSnapshotContentName("vsc").Result()
	vs.Status.VolumeGroupSnapshotName = ptr.To("group")
	vsc := builder.ForVolumeSnapshotContent("vsc").Status(&snapshotv1api.VolumeSnapshotContentStatus{
		SnapshotHandle:            ptr.To("snapshot-1"),
		VolumeGroupSnapshotHandle: ptr.To("group-handle"),
	}).Result()
	base := velerotest.NewFakeControllerRuntimeClientBuilder(t).
		WithRESTMapper(velerotest.VGSTestRESTMapper("v1beta1")).
		WithRuntimeObjects(vs, vsc).Build()
	action := &volumeSnapshotBackupItemAction{log: velerotest.NewLogger(), crClient: &v1beta1VGSBackupClient{Client: base}}

	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(vs)
	require.NoError(t, err)
	result, additionalItems, operationID, itemsToUpdate, err := action.Execute(&unstructured.Unstructured{Object: obj}, backup)
	require.NoError(t, err)
	require.Len(t, additionalItems, 1)
	require.NotEmpty(t, operationID)
	require.Len(t, itemsToUpdate, 2)
	annotations := result.UnstructuredContent()["metadata"].(map[string]any)["annotations"].(map[string]any)
	require.Equal(t, `["snapshot-1","snapshot-2"]`, annotations[velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation])
}

func TestVSProgress(t *testing.T) {
	errorStr := "error"
	readyToUse := true
	tests := []struct {
		name             string
		backup           *velerov1api.Backup
		vs               *snapshotv1api.VolumeSnapshot
		vsc              *snapshotv1api.VolumeSnapshotContent
		operationID      string
		expectedErr      bool
		expectedProgress *velero.OperationProgress
	}{
		{
			name:        "Empty OperationID",
			operationID: "",
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: true,
		},
		{
			name:        "OperationID doesn't have slash",
			operationID: "invalid",
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: true,
		},
		{
			name:        "OperationID doesn't have valid timestamp",
			operationID: "ns/name/invalid",
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: true,
		},
		{
			name:        "OperationID represents VS does not exist",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: true,
		},
		{
			name:        "VS status is nil",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			vs:          builder.ForVolumeSnapshot("ns", "name").Result(),
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: false,
		},
		{
			name:        "VS status has error, no prior annotation, no CSISnapshotErrorTimeout configured",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				StatusError(snapshotv1api.VolumeSnapshotError{
					Message: &errorStr,
				}).Result(),
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: false,
		},
		{
			name:        "VS status has error, within CSISnapshotErrorTimeout (recent start time)",
			operationID: "ns/name/" + time.Now().Format(time.RFC3339),
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				StatusError(snapshotv1api.VolumeSnapshotError{
					Message: &errorStr,
				}).Result(),
			backup:      builder.ForBackup("velero", "backup").CSISnapshotErrorTimeout(10 * time.Minute).Result(),
			expectedErr: false,
		},
		{
			name:        "VS status has persistent error beyond CSISnapshotErrorTimeout",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				StatusError(snapshotv1api.VolumeSnapshotError{
					Message: &errorStr,
				}).Result(),
			backup:      builder.ForBackup("velero", "backup").CSISnapshotErrorTimeout(10 * time.Minute).Result(),
			expectedErr: false,
			expectedProgress: &velero.OperationProgress{
				Completed: true,
				Err:       fmt.Sprintf("VolumeSnapshot ns/name has a persistent error: %s", errorStr),
			},
		},
		{
			name:        "Fail to get VSC",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				ReadyToUse(true).BoundVolumeSnapshotContentName("vsc").Result(),
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: true,
		},
		{
			name:        "VSC status is nil",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				ReadyToUse(true).BoundVolumeSnapshotContentName("vsc").Result(),
			vsc:         builder.ForVolumeSnapshotContent("vsc").Result(),
			backup:      builder.ForBackup("velero", "backup").Result(),
			expectedErr: false,
		},
		{
			name:        "VSC is ReadyToUse",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				ReadyToUse(true).BoundVolumeSnapshotContentName("vsc").Result(),
			vsc: builder.ForVolumeSnapshotContent("vsc").
				Status(&snapshotv1api.VolumeSnapshotContentStatus{
					ReadyToUse: &readyToUse,
				}).Result(),
			backup:           builder.ForBackup("velero", "backup").Result(),
			expectedErr:      false,
			expectedProgress: &velero.OperationProgress{Completed: true},
		},
		{
			name:        "VSC status has error within CSISnapshotErrorTimeout",
			operationID: "ns/name/" + time.Now().Format(time.RFC3339),
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				ReadyToUse(true).BoundVolumeSnapshotContentName("vsc").Result(),
			vsc: builder.ForVolumeSnapshotContent("vsc").
				Status(&snapshotv1api.VolumeSnapshotContentStatus{
					Error: &snapshotv1api.VolumeSnapshotError{
						Message: &errorStr,
					},
				}).Result(),
			backup:      builder.ForBackup("velero", "backup").CSISnapshotErrorTimeout(10 * time.Minute).Result(),
			expectedErr: false,
		},
		{
			name:        "VSC status has persistent error beyond CSISnapshotErrorTimeout",
			operationID: "ns/name/2024-04-11T18:49:00+08:00",
			vs: builder.ForVolumeSnapshot("ns", "name").Status().
				ReadyToUse(true).BoundVolumeSnapshotContentName("vsc").Result(),
			vsc: builder.ForVolumeSnapshotContent("vsc").
				Status(&snapshotv1api.VolumeSnapshotContentStatus{
					Error: &snapshotv1api.VolumeSnapshotError{
						Message: &errorStr,
					},
				}).Result(),
			backup:      builder.ForBackup("velero", "backup").CSISnapshotErrorTimeout(10 * time.Minute).Result(),
			expectedErr: false,
			expectedProgress: &velero.OperationProgress{
				Completed: true,
				Err:       fmt.Sprintf("VolumeSnapshotContent vsc has a persistent error: %s", errorStr),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(*testing.T) {
			crClient := velerotest.NewFakeControllerRuntimeClient(t)
			logger := logrus.New()

			vsBIA := volumeSnapshotBackupItemAction{
				log:      logger,
				crClient: crClient,
			}

			if tc.vs != nil {
				err := crClient.Create(t.Context(), tc.vs)
				require.NoError(t, err)
			}

			if tc.vsc != nil {
				require.NoError(t, crClient.Create(t.Context(), tc.vsc))
			}

			progress, err := vsBIA.Progress(tc.operationID, tc.backup)
			if tc.expectedErr == false {
				require.NoError(t, err)
			}

			if tc.expectedProgress != nil {
				require.True(
					t,
					cmp.Equal(
						*tc.expectedProgress,
						progress,
						cmpopts.IgnoreFields(
							velero.OperationProgress{},
							"Started",
							"Updated",
						),
					),
				)
			}
		})
	}
}

func TestVSAppliesTo(t *testing.T) {
	p := volumeSnapshotBackupItemAction{
		log: logrus.StandardLogger(),
	}
	selector, err := p.AppliesTo()

	require.NoError(t, err)

	require.Equal(
		t,
		velero.ResourceSelector{
			IncludedResources: []string{"volumesnapshots.snapshot.storage.k8s.io"},
		},
		selector,
	)
}

func TestNewVolumeSnapshotBackupItemAction(t *testing.T) {
	logger := logrus.StandardLogger()
	crClient := velerotest.NewFakeControllerRuntimeClient(t)

	f := &factorymocks.Factory{}
	f.On("KubebuilderClient").Return(nil, fmt.Errorf(""))
	plugin := NewVolumeSnapshotBackupItemAction(f)
	_, err := plugin(logger)
	require.Error(t, err)

	f1 := &factorymocks.Factory{}
	f1.On("KubebuilderClient").Return(crClient, nil)
	plugin1 := NewVolumeSnapshotBackupItemAction(f1)
	_, err1 := plugin1(logger)
	require.NoError(t, err1)
}
