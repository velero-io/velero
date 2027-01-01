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

package restore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"
	storagev1api "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	"github.com/velero-io/velero/pkg/test"
)

func TestRestorePVCVolumeAttributesClassWarning(t *testing.T) {
	vac := func(name, driver string) metav1.Object {
		return &storagev1api.VolumeAttributesClass{
			TypeMeta:   metav1.TypeMeta{APIVersion: "storage.k8s.io/v1", Kind: "VolumeAttributesClass"},
			ObjectMeta: metav1.ObjectMeta{Name: name},
			DriverName: driver,
		}
	}
	defaultSC := builder.ForStorageClass("default-sc").Provisioner("driver-b").
		ObjectMeta(builder.WithAnnotations("storageclass.kubernetes.io/is-default-class", "true")).Result()
	pvc := func(vacName, volumeName string, storageClass *string) *corev1api.PersistentVolumeClaim {
		p := builder.ForPersistentVolumeClaim("ns-1", "pvc-1").VolumeName(volumeName).Result()
		p.Spec.StorageClassName = storageClass
		if vacName != "" {
			p.Spec.VolumeAttributesClassName = &vacName
		}
		return p
	}
	sc := func(name string) *string { return &name }

	tests := []struct {
		name        string
		restore     *velerov1api.Restore
		apiServer   []*test.APIResource
		backupPVC   *corev1api.PersistentVolumeClaim
		wantWarning string
		wantCount   int
	}{
		{
			name:        "VAC does not exist",
			apiServer:   []*test.APIResource{test.VolumeAttributesClasses()},
			backupPVC:   pvc("gold", "", sc("sc-a")),
			wantWarning: "references VolumeAttributesClass gold, which does not exist in the cluster",
		},
		{
			name: "VAC driver matches the StorageClass provisioner",
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.StorageClasses(builder.ForStorageClass("sc-a").Provisioner("driver-a").Result()),
			},
			backupPVC: pvc("gold", "", sc("sc-a")),
		},
		{
			name: "VAC driver differs from the StorageClass provisioner",
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.StorageClasses(builder.ForStorageClass("sc-b").Provisioner("driver-b").Result()),
			},
			backupPVC:   pvc("gold", "", sc("sc-b")),
			wantWarning: "references VolumeAttributesClass gold for driver driver-a, but its volume uses driver driver-b",
		},
		{
			name: "VAC driver differs from the default StorageClass provisioner",
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.StorageClasses(builder.ForStorageClass("sc-a").Provisioner("driver-a").Result(), defaultSC),
			},
			backupPVC:   pvc("gold", "", nil),
			wantWarning: "for driver driver-a, but its volume uses driver driver-b",
		},
		{
			name: "StorageClass does not exist",
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.StorageClasses(),
			},
			backupPVC: pvc("gold", "", sc("missing")),
		},
		{
			name: "pre-bound PV uses a different CSI driver",
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.PVs(builder.ForPersistentVolume("pv-1").CSI("driver-b", "handle-1").Result()),
			},
			backupPVC:   pvc("gold", "pv-1", sc("sc-a")),
			wantWarning: "for driver driver-a, but its volume uses driver driver-b",
		},
		{
			name: "pre-bound PV is not CSI",
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.PVs(builder.ForPersistentVolume("pv-1").Result()),
			},
			backupPVC: pvc("gold", "pv-1", sc("sc-a")),
		},
		{
			name:      "VAC v1 API is not served",
			backupPVC: pvc("gold", "", sc("sc-a")),
		},
		{
			name:      "PVC has no VAC",
			apiServer: []*test.APIResource{test.VolumeAttributesClasses()},
			backupPVC: pvc("", "", sc("sc-a")),
		},
		{
			name:    "existing PVC is skipped with policy none",
			restore: defaultRestore().ExistingResourcePolicy(string(velerov1api.ResourcePolicyTypeNone)).Result(),
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(),
				test.PVCs(pvc("silver", "pv-1", sc("sc-a"))),
			},
			backupPVC: pvc("gold", "pv-1", sc("sc-a")),
			wantCount: 1,
		},
		{
			name:    "existing PVC is updated to a VAC that does not exist",
			restore: defaultRestore().ExistingResourcePolicy(string(velerov1api.ResourcePolicyTypeUpdate)).Result(),
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(),
				test.PVCs(pvc("silver", "pv-1", sc("sc-a"))),
			},
			backupPVC:   pvc("gold", "pv-1", sc("sc-a")),
			wantWarning: "references VolumeAttributesClass gold, which does not exist in the cluster",
		},
		{
			name:    "existing PVC is updated to a VAC for a different driver",
			restore: defaultRestore().ExistingResourcePolicy(string(velerov1api.ResourcePolicyTypeUpdate)).Result(),
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.PVs(builder.ForPersistentVolume("pv-1").CSI("driver-b", "handle-1").Result()),
				test.PVCs(pvc("silver", "pv-1", sc("sc-a"))),
			},
			backupPVC:   pvc("gold", "pv-1", sc("sc-a")),
			wantWarning: "for driver driver-a, but its volume uses driver driver-b",
		},
		{
			name:    "existing unbound PVC is bound by the update to a PV of a different driver",
			restore: defaultRestore().ExistingResourcePolicy(string(velerov1api.ResourcePolicyTypeUpdate)).Result(),
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(vac("gold", "driver-a")),
				test.StorageClasses(builder.ForStorageClass("sc-a").Provisioner("driver-a").Result()),
				test.PVs(builder.ForPersistentVolume("pv-1").CSI("driver-b", "handle-1").Result()),
				test.PVCs(pvc("silver", "", sc("sc-a"))),
			},
			backupPVC:   pvc("gold", "pv-1", sc("sc-a")),
			wantWarning: "for driver driver-a, but its volume uses driver driver-b",
		},
		{
			name:    "existing PVC is updated without changing the VAC",
			restore: defaultRestore().ExistingResourcePolicy(string(velerov1api.ResourcePolicyTypeUpdate)).Result(),
			apiServer: []*test.APIResource{
				test.VolumeAttributesClasses(),
				test.PVCs(builder.ForPersistentVolumeClaim("ns-1", "pvc-1").VolumeName("pv-1").
					ObjectMeta(builder.WithLabels("foo", "bar")).Result()),
			},
			backupPVC: func() *corev1api.PersistentVolumeClaim {
				p := pvc("", "pv-1", nil)
				p.Spec.VolumeAttributesClassName = nil
				return p
			}(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			for _, r := range tc.apiServer {
				h.AddItems(t, r)
			}

			restore := tc.restore
			if restore == nil {
				restore = defaultRestore().Result()
			}

			warnings, errs := h.restorer.Restore(
				&Request{
					Log:          h.log,
					Restore:      restore,
					Backup:       defaultBackup().Result(),
					BackupReader: test.NewTarWriter(t).AddItems("persistentvolumeclaims", tc.backupPVC).Done(),
				},
				nil,
				nil,
			)

			assert.Empty(t, errs.Namespaces)
			if tc.wantWarning == "" {
				require.Len(t, warnings.Namespaces["ns-1"], tc.wantCount)
				for _, w := range warnings.Namespaces["ns-1"] {
					assert.NotContains(t, w, "VolumeAttributesClass")
				}
				return
			}
			require.Len(t, warnings.Namespaces["ns-1"], 1)
			assert.Contains(t, warnings.Namespaces["ns-1"][0], "PVC ns-1/pvc-1 references VolumeAttributesClass gold")
			assert.Contains(t, warnings.Namespaces["ns-1"][0], tc.wantWarning)
			assert.Contains(t, warnings.Namespaces["ns-1"][0], changeVACActionName)
		})
	}
}
