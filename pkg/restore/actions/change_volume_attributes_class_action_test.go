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

package actions

import (
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1api "k8s.io/api/apps/v1"
	corev1api "k8s.io/api/core/v1"
	storagev1api "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/velero-io/velero/pkg/builder"
	"github.com/velero-io/velero/pkg/plugin/velero"
)

func TestChangeVolumeAttributesClassActionExecute(t *testing.T) {
	configMap := func(data ...string) *corev1api.ConfigMap {
		return builder.ForConfigMap("velero", "change-volume-attributes-class-config").
			ObjectMeta(builder.WithLabels("velero.io/plugin-config", "", "velero.io/change-volume-attributes-class", "RestoreItemAction")).
			Data(data...).
			Result()
	}
	pvc := func() *builder.PersistentVolumeClaimBuilder {
		return builder.ForPersistentVolumeClaim("velero", "pvc-1")
	}
	sts := func(vacs ...*string) *appsv1api.StatefulSet {
		obj := builder.ForStatefulSet("velero", "sts-1").Result()
		for _, vac := range vacs {
			obj.Spec.VolumeClaimTemplates = append(obj.Spec.VolumeClaimTemplates,
				corev1api.PersistentVolumeClaim{Spec: corev1api.PersistentVolumeClaimSpec{VolumeAttributesClassName: vac}})
		}
		return obj
	}
	vac := func(name string) *storagev1api.VolumeAttributesClass {
		return &storagev1api.VolumeAttributesClass{ObjectMeta: metav1.ObjectMeta{Name: name}, DriverName: "fake-driver"}
	}
	ptr := func(s string) *string { return &s }

	tests := []struct {
		name      string
		item      any
		configMap *corev1api.ConfigMap
		vacs      []*storagev1api.VolumeAttributesClass
		want      any
		wantErr   string
	}{
		{
			name:      "PVC mapping is applied",
			item:      pvc().VolumeAttributesClass("gold").Result(),
			configMap: configMap("gold", "platinum"),
			vacs:      []*storagev1api.VolumeAttributesClass{vac("platinum")},
			want:      pvc().VolumeAttributesClass("platinum").Result(),
		},
		{
			name:      "PVC mapping to an empty value removes the VAC",
			item:      pvc().VolumeAttributesClass("gold").Result(),
			configMap: configMap("gold", ""),
			want:      pvc().Result(),
		},
		{
			name: "no plugin config map returns the item as is",
			item: pvc().VolumeAttributesClass("gold").Result(),
			configMap: builder.ForConfigMap("velero", "other").
				ObjectMeta(builder.WithLabels("velero.io/plugin-config", "", "velero.io/change-storage-class", "RestoreItemAction")).
				Data("gold", "platinum").
				Result(),
			want: pvc().VolumeAttributesClass("gold").Result(),
		},
		{
			name:      "empty plugin config map returns the item as is",
			item:      pvc().VolumeAttributesClass("gold").Result(),
			configMap: configMap(),
			want:      pvc().VolumeAttributesClass("gold").Result(),
		},
		{
			name:      "PVC without a VAC is returned as is",
			item:      pvc().StorageClass("fake-sc").Result(),
			configMap: configMap("gold", "platinum"),
			want:      pvc().StorageClass("fake-sc").Result(),
		},
		{
			name:      "PVC VAC without a mapping is returned as is",
			item:      pvc().VolumeAttributesClass("silver").Result(),
			configMap: configMap("gold", "platinum"),
			want:      pvc().VolumeAttributesClass("silver").Result(),
		},
		{
			name:      "PVC mapped to a missing VAC returns an error",
			item:      pvc().VolumeAttributesClass("gold").Result(),
			configMap: configMap("gold", "missing"),
			wantErr:   `error getting VolumeAttributesClass missing from API: volumeattributesclasses.storage.k8s.io "missing" not found`,
		},
		{
			name:      "StatefulSet templates are remapped, cleared, or kept",
			item:      sts(ptr("gold"), ptr("legacy"), ptr("silver"), nil),
			configMap: configMap("gold", "platinum", "legacy", ""),
			vacs:      []*storagev1api.VolumeAttributesClass{vac("platinum")},
			want:      sts(ptr("platinum"), nil, ptr("silver"), nil),
		},
		{
			name:      "StatefulSet without a mapped VAC is returned as is",
			item:      sts(ptr("silver"), nil),
			configMap: configMap("gold", "platinum"),
			want:      sts(ptr("silver"), nil),
		},
		{
			name:      "StatefulSet mapped to a missing VAC returns an error",
			item:      sts(ptr("gold")),
			configMap: configMap("gold", "missing"),
			wantErr:   `error getting VolumeAttributesClass missing from API: volumeattributesclasses.storage.k8s.io "missing" not found`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clientset := fake.NewSimpleClientset()
			a := NewChangeVolumeAttributesClassAction(
				logrus.StandardLogger(),
				clientset.CoreV1().ConfigMaps("velero"),
				clientset.StorageV1().VolumeAttributesClasses(),
			)

			if tc.configMap != nil {
				_, err := clientset.CoreV1().ConfigMaps(tc.configMap.Namespace).Create(t.Context(), tc.configMap, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			for _, v := range tc.vacs {
				_, err := clientset.StorageV1().VolumeAttributesClasses().Create(t.Context(), v, metav1.CreateOptions{})
				require.NoError(t, err)
			}

			unstructuredMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(tc.item)
			require.NoError(t, err)

			res, err := a.Execute(&velero.RestoreItemActionExecuteInput{
				Item: &unstructured.Unstructured{Object: unstructuredMap},
			})

			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)

			wantUnstructured, err := runtime.DefaultUnstructuredConverter.ToUnstructured(tc.want)
			require.NoError(t, err)
			assert.Equal(t, &unstructured.Unstructured{Object: wantUnstructured}, res.UpdatedItem)
		})
	}
}
