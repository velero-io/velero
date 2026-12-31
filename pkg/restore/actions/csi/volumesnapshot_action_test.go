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
	"strings"
	"testing"

	volumegroupsnapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumegroupsnapshot/v1"
	snapshotv1api "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	factorymocks "github.com/velero-io/velero/pkg/client/mocks"
	"github.com/velero-io/velero/pkg/label"
	"github.com/velero-io/velero/pkg/plugin/velero"
	velerotest "github.com/velero-io/velero/pkg/test"
	"github.com/velero-io/velero/pkg/util"
	csiutil "github.com/velero-io/velero/pkg/util/csi"
)

var (
	testPVC       = "test-pvc"
	testSnapClass = "snap-class"
	randText      = "DEADFEED"
)

func TestResetVolumeSnapshotSpecForRestore(t *testing.T) {
	testCases := []struct {
		name    string
		vs      snapshotv1api.VolumeSnapshot
		vscName string
	}{
		{
			name: "should reset spec as expected",
			vs: snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
				},
				Spec: snapshotv1api.VolumeSnapshotSpec{
					Source: snapshotv1api.VolumeSnapshotSource{
						PersistentVolumeClaimName: &testPVC,
					},
					VolumeSnapshotClassName: &testSnapClass,
				},
			},
			vscName: "test-vsc",
		},
		{
			name: "should reset spec and overwriting value for Source.VolumeSnapshotContentName",
			vs: snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
				},
				Spec: snapshotv1api.VolumeSnapshotSpec{
					Source: snapshotv1api.VolumeSnapshotSource{
						VolumeSnapshotContentName: &randText,
					},
					VolumeSnapshotClassName: &testSnapClass,
				},
			},
			vscName: "test-vsc",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.vs.DeepCopy()
			resetVolumeSnapshotSpecForRestore(&tc.vs, &tc.vscName)

			assert.Equalf(t, tc.vs.Name, before.Name, "unexpected change to Object.Name, Want: %s; Got %s", before.Name, tc.vs.Name)
			assert.Equalf(t, tc.vs.Namespace, before.Namespace, "unexpected change to Object.Namespace, Want: %s; Got %s", before.Namespace, tc.vs.Namespace)
			assert.NotNil(t, tc.vs.Spec.Source)
			assert.Nil(t, tc.vs.Spec.Source.PersistentVolumeClaimName)
			assert.NotNil(t, tc.vs.Spec.Source.VolumeSnapshotContentName)
			assert.Equal(t, *tc.vs.Spec.Source.VolumeSnapshotContentName, tc.vscName)
			assert.Equalf(t, *tc.vs.Spec.VolumeSnapshotClassName, *before.Spec.VolumeSnapshotClassName, "unexpected value for Spec.VolumeSnapshotClassName, Want: %s, Got: %s",
				*tc.vs.Spec.VolumeSnapshotClassName, *before.Spec.VolumeSnapshotClassName)
			assert.Nil(t, tc.vs.Status)
		})
	}
}

func TestResetVolumeSnapshotAnnotation(t *testing.T) {
	t.Run("should set deletion policy annotation when annotations is nil", func(t *testing.T) {
		vs := snapshotv1api.VolumeSnapshot{}
		resetVolumeSnapshotAnnotation(&vs)
		assert.NotNil(t, vs.ObjectMeta.Annotations)
		assert.Equal(t, string(snapshotv1api.VolumeSnapshotContentRetain), vs.ObjectMeta.Annotations[velerov1api.VSCDeletionPolicyAnnotation])
	})

	t.Run("should preserve existing annotations and set deletion policy annotation", func(t *testing.T) {
		vs := snapshotv1api.VolumeSnapshot{
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{"foo": "bar"},
			},
		}
		resetVolumeSnapshotAnnotation(&vs)
		assert.Equal(t, "bar", vs.ObjectMeta.Annotations["foo"])
		assert.Equal(t, string(snapshotv1api.VolumeSnapshotContentRetain), vs.ObjectMeta.Annotations[velerov1api.VSCDeletionPolicyAnnotation])
	})
}

func TestVSExecute(t *testing.T) {
	newVscName := util.GenerateSha256FromRestoreUIDAndVsName("restoreUID", "vsName")
	tests := []struct {
		name       string
		item       runtime.Unstructured
		vs         *snapshotv1api.VolumeSnapshot
		restore    *velerov1api.Restore
		expectErr  bool
		createVS   bool
		expectedVS *snapshotv1api.VolumeSnapshot
	}{
		{
			name:      "Restore's RestorePVs is false",
			restore:   builder.ForRestore("velero", "restore").RestorePVs(false).Result(),
			expectErr: false,
		},
		{
			name:      "VS doesn't have VSC in status",
			vs:        builder.ForVolumeSnapshot("ns", "name").ObjectMeta(builder.WithAnnotations("1", "1")).Status().Result(),
			restore:   builder.ForRestore("velero", "restore").NamespaceMappings("ns", "newNS").Result(),
			expectErr: true,
		},
		{
			name: "Normal case, VSC should be created",
			vs: builder.ForVolumeSnapshot("ns", "vsName").
				ObjectMeta(
					builder.WithFinalizers(
						csiutil.VolumeSnapshotInGroupFinalizer,
						csiutil.VolumeSnapshotAsSourceFinalizer,
					),
					builder.WithAnnotationsMap(
						map[string]string{
							velerov1api.VolumeSnapshotHandleAnnotation: "vsc",
							velerov1api.DriverNameAnnotation:           "pd.csi.storage.gke.io",
						},
					),
				).
				SourceVolumeSnapshotContentName(newVscName).
				VolumeSnapshotClass("vscClass").
				Status().
				BoundVolumeSnapshotContentName("vscName").
				Result(),
			restore:    builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restoreUID")).Result(),
			expectErr:  false,
			expectedVS: builder.ForVolumeSnapshot("ns", "test").SourceVolumeSnapshotContentName(newVscName).Result(),
		},
		{
			name: "Normal case with nil VS annotations, VSC should be created",
			vs: builder.ForVolumeSnapshot("ns", "vsName").
				SourceVolumeSnapshotContentName(newVscName).
				VolumeSnapshotClass("vscClass").
				Status().
				BoundVolumeSnapshotContentName("vscName").
				Result(),
			restore:    builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restoreUID")).Result(),
			expectErr:  false,
			expectedVS: builder.ForVolumeSnapshot("ns", "test").SourceVolumeSnapshotContentName(newVscName).Result(),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p := volumeSnapshotRestoreItemAction{
				log:      logrus.StandardLogger(),
				crClient: velerotest.NewFakeControllerRuntimeClient(t),
			}

			if test.vs != nil {
				vsMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(test.vs)
				require.NoError(t, err)
				test.item = &unstructured.Unstructured{Object: vsMap}

				if test.createVS == true {
					if newNS, ok := test.restore.Spec.NamespaceMapping[test.vs.Namespace]; ok {
						test.vs.SetNamespace(newNS)
					}
					require.NoError(t, p.crClient.Create(t.Context(), test.vs))
				}
			}

			result, err := p.Execute(
				&velero.RestoreItemActionExecuteInput{
					Item:           test.item,
					ItemFromBackup: test.item,
					Restore:        test.restore,
				},
			)

			if test.expectErr == false {
				require.NoError(t, err)
			}

			if test.expectedVS != nil {
				var vs snapshotv1api.VolumeSnapshot
				require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(
					result.UpdatedItem.UnstructuredContent(), &vs))
				require.Equal(t, test.expectedVS.Spec, vs.Spec)
				require.NotContains(t, vs.Finalizers, csiutil.VolumeSnapshotInGroupFinalizer)
				require.NotContains(t, vs.Finalizers, csiutil.VolumeSnapshotAsSourceFinalizer)
				require.Equal(t, "true", vs.GetAnnotations()[velerov1api.MustIncludeAdditionalItemRestoreAnnotation])
				require.Len(t, result.AdditionalItems, 1)
				require.Equal(t, "volumesnapshotcontents.snapshot.storage.k8s.io", result.AdditionalItems[0].GroupResource.String())
				require.Equal(t, "vscName", result.AdditionalItems[0].Name)
			}
		})
	}
}

// TestVSExecuteReadsGroupMemberHandlesFromItem covers an older backup, for which
// the restorer fills in the group member handles on the item only, so that the
// item from the backup reaches every restore action unchanged.
func TestVSExecuteReadsGroupMemberHandlesFromItem(t *testing.T) {
	fromBackup := builder.ForVolumeSnapshot("ns", "vs-1").
		ObjectMeta(builder.WithAnnotationsMap(map[string]string{
			velerov1api.VolumeGroupSnapshotHandleAnnotation: "group-1",
			velerov1api.VolumeSnapshotHandleAnnotation:      "snap-a",
			velerov1api.DriverNameAnnotation:                "hostpath.csi.k8s.io",
		})).
		Status().
		BoundVolumeSnapshotContentName("vsc-1").
		Result()
	item := fromBackup.DeepCopy()
	item.Annotations[velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation] = `["snap-a","snap-b"]`

	toUnstructured := func(vs *snapshotv1api.VolumeSnapshot) *unstructured.Unstructured {
		obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(vs)
		require.NoError(t, err)
		return &unstructured.Unstructured{Object: obj}
	}

	crClient := velerotest.NewFakeControllerRuntimeClientWithVGS(t)
	p := volumeSnapshotRestoreItemAction{log: logrus.StandardLogger(), crClient: crClient}

	_, err := p.Execute(&velero.RestoreItemActionExecuteInput{
		Item:           toUnstructured(item),
		ItemFromBackup: toUnstructured(fromBackup),
		Restore:        builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
	})
	require.NoError(t, err)

	vgsc, err := csiutil.GetVGSC(t.Context(), crClient, util.GenerateSha256FromRestoreUIDAndVsName("restore-uid", "group-1"))
	require.NoError(t, err)
	require.Equal(t, []string{"snap-a", "snap-b"}, vgsc.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles)
}

func TestVSAppliesTo(t *testing.T) {
	p := volumeSnapshotRestoreItemAction{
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

func TestNewVolumeSnapshotRestoreItemAction(t *testing.T) {
	logger := logrus.StandardLogger()
	crClient := velerotest.NewFakeControllerRuntimeClient(t)

	f := &factorymocks.Factory{}
	f.On("KubebuilderClient").Return(nil, fmt.Errorf(""))
	plugin := NewVolumeSnapshotRestoreItemAction(f)
	_, err := plugin(logger)
	require.Error(t, err)

	f1 := &factorymocks.Factory{}
	f1.On("KubebuilderClient").Return(crClient, nil)
	plugin1 := NewVolumeSnapshotRestoreItemAction(f1)
	_, err1 := plugin1(logger)
	require.NoError(t, err1)
}

func TestEnsureStubVGSCExists(t *testing.T) {
	testDriver := "rbd.csi.ceph.com"
	testVGSHandle := "vgs-handle-123"
	testSnapshotHandle := "snap-handle-456"

	longRestoreName := "restore-" + strings.Repeat("c", 58) // 66 characters

	tests := []struct {
		name                 string
		vs                   *snapshotv1api.VolumeSnapshot
		restore              *velerov1api.Restore
		existingVGSC         *volumegroupsnapshotv1.VolumeGroupSnapshotContent
		expectVGSC           bool
		expectErr            bool
		expectedHandles      []string
		expectedWarning      string
		expectedRestoreLabel string
	}{
		{
			name: "VS without VolumeGroupSnapshotHandle annotation - no VGSC created",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeSnapshotHandleAnnotation: testSnapshotHandle,
						velerov1api.DriverNameAnnotation:           testDriver,
					},
				},
			},
			restore:    builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC: false,
			expectErr:  false,
		},
		{
			name: "VS with VolumeGroupSnapshotHandle but no SnapshotHandle - no VGSC created",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation: testVGSHandle,
						velerov1api.DriverNameAnnotation:                testDriver,
					},
				},
			},
			restore:    builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC: false,
			expectErr:  false,
		},
		{
			name: "VS with VolumeGroupSnapshotHandle but no Driver annotation - no VGSC created",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation: testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:      testSnapshotHandle,
					},
				},
			},
			restore:    builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC: false,
			expectErr:  false,
		},
		{
			name: "VS with all required annotations - VGSC should be created",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation: testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:      testSnapshotHandle,
						velerov1api.DriverNameAnnotation:                testDriver,
					},
				},
			},
			restore:         builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC:      true,
			expectErr:       false,
			expectedHandles: []string{testSnapshotHandle},
			// A backup taken before the group members were recorded.
			expectedWarning: "no group member snapshot handles",
		},
		{
			// Label values are limited to 63 characters.
			name: "restore with a long name - VGSC created with a valid restore name label",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation:        testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:             testSnapshotHandle,
						velerov1api.DriverNameAnnotation:                       testDriver,
						velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation: `["snap-handle-456"]`,
					},
				},
			},
			restore:         builder.ForRestore("velero", "restore-"+strings.Repeat("a", 70)).ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC:      true,
			expectErr:       false,
			expectedHandles: []string{testSnapshotHandle},
		},
		{
			// The driver checks the stub against every snapshot of the group.
			name: "VS with group member handles - VGSC lists every member",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation:        testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:             testSnapshotHandle,
						velerov1api.DriverNameAnnotation:                       testDriver,
						velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation: `["snap-handle-456","snap-handle-789"]`,
					},
				},
			},
			restore:         builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC:      true,
			expectErr:       false,
			expectedHandles: []string{testSnapshotHandle, "snap-handle-789"},
		},
		{
			name: "VS whose own handle is missing from the group member handles - VGSC lists it too",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation:        testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:             testSnapshotHandle,
						velerov1api.DriverNameAnnotation:                       testDriver,
						velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation: `["snap-handle-789"]`,
					},
				},
			},
			restore:         builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC:      true,
			expectErr:       false,
			expectedHandles: []string{"snap-handle-789", testSnapshotHandle},
		},
		{
			name: "VS with unreadable group member handles - VGSC lists only this snapshot",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation:        testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:             testSnapshotHandle,
						velerov1api.DriverNameAnnotation:                       testDriver,
						velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation: "not-json",
					},
				},
			},
			restore:         builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			expectVGSC:      true,
			expectErr:       false,
			expectedHandles: []string{testSnapshotHandle},
		},
		{
			name: "VS with all required annotations and long restore name - VGSC label is sanitized",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs-long-name",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation: testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:      testSnapshotHandle,
						velerov1api.DriverNameAnnotation:                testDriver,
					},
				},
			},
			restore:              builder.ForRestore("velero", longRestoreName).ObjectMeta(builder.WithUID("restore-uid-long")).Result(),
			expectVGSC:           true,
			expectErr:            false,
			expectedHandles:      []string{testSnapshotHandle},
			expectedRestoreLabel: label.GetValidName(longRestoreName),
		},
		{
			// The snapshot handles of a VGSC are immutable, so the stub is used as is.
			name: "VGSC already exists - left unchanged",
			vs: &snapshotv1api.VolumeSnapshot{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-vs-2",
					Namespace: "test-ns",
					Annotations: map[string]string{
						velerov1api.VolumeGroupSnapshotHandleAnnotation: testVGSHandle,
						velerov1api.VolumeSnapshotHandleAnnotation:      "snap-handle-789",
						velerov1api.DriverNameAnnotation:                testDriver,
					},
				},
			},
			restore: builder.ForRestore("velero", "restore").ObjectMeta(builder.WithUID("restore-uid")).Result(),
			existingVGSC: &volumegroupsnapshotv1.VolumeGroupSnapshotContent{
				ObjectMeta: metav1.ObjectMeta{
					Name: util.GenerateSha256FromRestoreUIDAndVsName("restore-uid", testVGSHandle),
				},
				Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
					Driver:         testDriver,
					DeletionPolicy: snapshotv1api.VolumeSnapshotContentRetain,
					Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
						GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
							VolumeGroupSnapshotHandle: testVGSHandle,
							VolumeSnapshotHandles:     []string{testSnapshotHandle},
						},
					},
				},
			},
			expectVGSC:      true,
			expectErr:       false,
			expectedHandles: []string{testSnapshotHandle},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var seed []runtime.Object
			if tc.existingVGSC != nil {
				seed = append(seed, tc.existingVGSC)
			}
			crClient := velerotest.NewFakeControllerRuntimeClientWithVGS(t, seed...)

			logger, logHook := logtest.NewNullLogger()
			p := &volumeSnapshotRestoreItemAction{
				log:      logger,
				crClient: crClient,
			}

			err := p.ensureStubVGSCExists(context.Background(), tc.vs, tc.vs, tc.restore)
			if tc.expectedWarning != "" {
				var warnings []string
				for _, entry := range logHook.AllEntries() {
					if entry.Level == logrus.WarnLevel {
						warnings = append(warnings, entry.Message)
					}
				}
				require.Contains(t, strings.Join(warnings, "\n"), tc.expectedWarning)
			}

			if tc.expectErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			// Check if VGSC was created/updated
			vgscName := util.GenerateSha256FromRestoreUIDAndVsName(string(tc.restore.UID), tc.vs.Annotations[velerov1api.VolumeGroupSnapshotHandleAnnotation])
			vgsc, getErr := csiutil.GetVGSC(context.Background(), crClient, vgscName)

			if tc.expectVGSC {
				require.NoError(t, getErr)
				require.NotNil(t, vgsc.Spec.Source.GroupSnapshotHandles)
				require.Equal(t, tc.expectedHandles, vgsc.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles)
				if tc.existingVGSC == nil {
					require.Equal(t, label.GetValidName(tc.restore.Name), vgsc.Labels[velerov1api.RestoreNameLabel])
				}
				if tc.expectedRestoreLabel != "" {
					assert.Equal(t, tc.expectedRestoreLabel, vgsc.Labels[velerov1api.RestoreNameLabel])
					assert.LessOrEqual(t, len(vgsc.Labels[velerov1api.RestoreNameLabel]), 63)
				}
			} else {
				// If no VGSC expected, it's okay if Get returns not found or if vgscName is empty
				if tc.vs.Annotations[velerov1api.VolumeGroupSnapshotHandleAnnotation] != "" {
					require.Error(t, getErr)
				}
			}
		})
	}
}
