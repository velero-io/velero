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

package restore

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/velero-io/velero/internal/resourcepolicies"
	"github.com/velero-io/velero/pkg/util/boolptr"
	"github.com/velero-io/velero/pkg/util/collections"
	"github.com/velero-io/velero/pkg/util/filesystem"

	"github.com/cockroachdb/errors"
	snapshotv1api "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	kubetesting "k8s.io/client-go/testing"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/velero-io/velero/internal/volume"
	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/archive"
	"github.com/velero-io/velero/pkg/builder"
	"github.com/velero-io/velero/pkg/client"
	"github.com/velero-io/velero/pkg/discovery"
	"github.com/velero-io/velero/pkg/features"
	"github.com/velero-io/velero/pkg/itemoperation"
	"github.com/velero-io/velero/pkg/kuberesource"
	"github.com/velero-io/velero/pkg/plugin/velero"
	riav2 "github.com/velero-io/velero/pkg/plugin/velero/restoreitemaction/v2"
	vsv1 "github.com/velero-io/velero/pkg/plugin/velero/volumesnapshotter/v1"
	"github.com/velero-io/velero/pkg/podvolume"
	uploadermocks "github.com/velero-io/velero/pkg/podvolume/mocks"
	riav1 "github.com/velero-io/velero/pkg/restore/actions"
	"github.com/velero-io/velero/pkg/test"
	"github.com/velero-io/velero/pkg/types"
	"github.com/velero-io/velero/pkg/util/kube"
	kubeutil "github.com/velero-io/velero/pkg/util/kube"
	. "github.com/velero-io/velero/pkg/util/results"
)

func TestRestorePVWithVolumeInfo(t *testing.T) {
	tests := []struct {
		name          string
		restore       *velerov1api.Restore
		backup        *velerov1api.Backup
		apiResources  []*test.APIResource
		tarball       io.Reader
		want          map[*test.APIResource][]string
		volumeInfoMap map[string]volume.BackupVolumeInfo
	}{
		{
			name:    "Restore PV with native snapshot",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
				).Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
			},
			volumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {
					BackupMethod: volume.NativeSnapshot,
					PVName:       "pv-1",
					NativeSnapshotInfo: &volume.NativeSnapshotInfo{
						SnapshotHandle: "testSnapshotHandle",
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.PVs(): {"/pv-1"},
			},
		},
		{
			name:    "Restore PV with PVB",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
				).Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
			},
			volumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {
					BackupMethod: volume.PodVolumeBackup,
					PVName:       "pv-1",
					PVBInfo: &volume.PodVolumeBackupInfo{
						SnapshotHandle: "testSnapshotHandle",
						Size:           100,
						NodeName:       "testNode",
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.PVs(): {},
			},
		},
		{
			name:    "Restore PV with CSI VolumeSnapshot",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
				).Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
			},
			volumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {
					BackupMethod:      volume.CSISnapshot,
					SnapshotDataMoved: false,
					PVName:            "pv-1",
					CSISnapshotInfo: &volume.CSISnapshotInfo{
						Driver: "pd.csi.storage.gke.io",
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.PVs(): {},
			},
		},
		{
			name:    "Restore PV with DataUpload",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
				).Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
			},
			volumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {
					BackupMethod:      volume.CSISnapshot,
					SnapshotDataMoved: true,
					PVName:            "pv-1",
					CSISnapshotInfo: &volume.CSISnapshotInfo{
						Driver: "pd.csi.storage.gke.io",
					},
					SnapshotDataMovementInfo: &volume.BackupSnapshotDataMovementInfo{
						DataMover: "velero",
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.PVs(): {},
			},
		},
		{
			name:    "Restore PV with ClaimPolicy as Delete",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).Result(),
				).Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
			},
			volumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {
					PVName:  "pv-1",
					Skipped: true,
				},
			},
			want: map[*test.APIResource][]string{
				test.PVs(): {},
			},
		},
		{
			name:    "Restore PV with ClaimPolicy as Retain",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result(),
				).Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
			},
			volumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {
					PVName:  "pv-1",
					Skipped: true,
				},
			},
			want: map[*test.APIResource][]string{
				test.PVs(): {"/pv-1"},
			},
		},
	}

	features.Enable("EnableCSI")

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.DiscoveryClient.WithAPIResource(r)
			}
			require.NoError(t, h.discoveryHelper.Refresh())

			data := &Request{
				Log:                 h.log,
				Restore:             tc.restore,
				Backup:              tc.backup,
				PodVolumeBackups:    nil,
				VolumeSnapshots:     nil,
				BackupReader:        tc.tarball,
				BackupVolumeInfoMap: tc.volumeInfoMap,
			}
			warnings, errs := h.restorer.Restore(
				data,
				nil, // restoreItemActions
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)
			assertAPIContents(t, h, tc.want)
		})
	}
}

// TestRestoreResourceFiltering runs restores with different combinations
// of resource filters (included/excluded resources, included/excluded
// namespaces, label selectors, "include cluster resources" flag), and
// verifies that the set of items created in the API are correct.
// Validation is done by looking at the namespaces/names of the items in
// the API; contents are not checked.
func TestRestoreResourceFiltering(t *testing.T) {
	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		backup       *velerov1api.Backup
		apiResources []*test.APIResource
		tarball      io.Reader
		want         map[*test.APIResource][]string
	}{
		{
			name:    "no filters restores everything",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1", "ns-2/pod-2"},
				test.PVs():  {"/pv-1", "/pv-2"},
			},
		},
		{
			name:    "included resources filter only restores resources of those types",
			restore: defaultRestore().IncludedResources("pods").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1", "ns-2/pod-2"},
			},
		},
		{
			name:    "excluded resources filter only restores resources not of those types",
			restore: defaultRestore().ExcludedResources("pvs").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1", "ns-2/pod-2"},
			},
		},
		{
			name:    "included namespaces filter only restores resources in those namespaces",
			restore: defaultRestore().IncludedNamespaces("ns-1").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-1/deploy-1"},
			},
		},
		{
			name:    "excluded namespaces filter only restores resources not in those namespaces",
			restore: defaultRestore().ExcludedNamespaces("ns-2").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-1/deploy-1"},
			},
		},
		{
			name:    "IncludeClusterResources=false only restores namespaced resources",
			restore: defaultRestore().IncludeClusterResources(false).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1", "ns-2/pod-2"},
				test.Deployments(): {"ns-1/deploy-1", "ns-2/deploy-2"},
			},
		},
		{
			name:    "label selector only restores matching resources",
			restore: defaultRestore().LabelSelector(&metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}}).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("a", "b")).Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").ObjectMeta(builder.WithLabels("a", "b")).Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ObjectMeta(builder.WithLabels("a", "b")).Result(),
					builder.ForPersistentVolume("pv-2").ObjectMeta(builder.WithLabels("a", "c")).Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-2/deploy-2"},
				test.PVs():         {"/pv-1"},
			},
		},
		{
			name: "notin label selector excludes matching resources",
			restore: defaultRestore().LabelSelector(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "pr-label", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"1"}},
			}}).Result(),
			backup: defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("pr-label", "1")).Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").ObjectMeta(builder.WithLabels("pr-label", "1")).Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ObjectMeta(builder.WithLabels("pr-label", "1")).Result(),
					builder.ForPersistentVolume("pv-2").ObjectMeta(builder.WithLabels("pr-label", "2")).Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-2/pod-2"},
				test.Deployments(): {"ns-1/deploy-1"},
				test.PVs():         {"/pv-2"},
			},
		},
		{
			name: "in label selector only restores matching resources",
			restore: defaultRestore().LabelSelector(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "pr-label", Operator: metav1.LabelSelectorOpIn, Values: []string{"1", "2"}},
			}}).Result(),
			backup: defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("pr-label", "1")).Result(),
					builder.ForPod("ns-2", "pod-2").ObjectMeta(builder.WithLabels("pr-label", "3")).Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").ObjectMeta(builder.WithLabels("pr-label", "2")).Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ObjectMeta(builder.WithLabels("pr-label", "2")).Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-2/deploy-2"},
				test.PVs():         {"/pv-1"},
			},
		},
		{
			name: "doesnotexist label selector only restores resources without the label key",
			restore: defaultRestore().LabelSelector(&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "pr-label", Operator: metav1.LabelSelectorOpDoesNotExist},
			}}).Result(),
			backup: defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("pr-label", "1")).Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").ObjectMeta(builder.WithLabels("pr-label", "2")).Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ObjectMeta(builder.WithLabels("other-label", "x")).Result(),
					builder.ForPersistentVolume("pv-2").ObjectMeta(builder.WithLabels("pr-label", "1")).Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-2/pod-2"},
				test.Deployments(): {"ns-1/deploy-1"},
				test.PVs():         {"/pv-1"},
			},
		},
		{
			name: "OrLabelSelectors only restores matching resources",
			restore: defaultRestore().OrLabelSelector([]*metav1.LabelSelector{{MatchLabels: map[string]string{"a1": "b1"}}, {MatchLabels: map[string]string{"a2": "b2"}},
				{MatchLabels: map[string]string{"a3": "b3"}}, {MatchLabels: map[string]string{"a4": "b4"}}}).Result(),
			backup: defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("a1", "b1")).Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").ObjectMeta(builder.WithLabels("a3", "b3")).Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ObjectMeta(builder.WithLabels("a5", "b5")).Result(),
					builder.ForPersistentVolume("pv-2").ObjectMeta(builder.WithLabels("a4", "b4")).Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-2/deploy-2"},
				test.PVs():         {"/pv-2"},
			},
		},
		{
			name:    "should include cluster-scoped resources if restoring subset of namespaces and IncludeClusterResources=true",
			restore: defaultRestore().IncludedNamespaces("ns-1").IncludeClusterResources(true).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-1/deploy-1"},
				test.PVs():         {"/pv-1", "/pv-2"},
			},
		},
		{
			name:    "should not include cluster-scoped resources if restoring subset of namespaces and IncludeClusterResources=false",
			restore: defaultRestore().IncludedNamespaces("ns-1").IncludeClusterResources(false).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-1/deploy-1"},
				test.PVs():         {},
			},
		},
		{
			name:    "should not include cluster-scoped resources if restoring subset of namespaces and IncludeClusterResources=nil",
			restore: defaultRestore().IncludedNamespaces("ns-1").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1"},
				test.Deployments(): {"ns-1/deploy-1"},
				test.PVs():         {},
			},
		},
		{
			name:    "should include cluster-scoped resources if restoring all namespaces and IncludeClusterResources=true",
			restore: defaultRestore().IncludeClusterResources(true).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1", "ns-2/pod-2"},
				test.Deployments(): {"ns-1/deploy-1", "ns-2/deploy-2"},
				test.PVs():         {"/pv-1", "/pv-2"},
			},
		},
		{
			name:    "should not include cluster-scoped resources if restoring all namespaces and IncludeClusterResources=false",
			restore: defaultRestore().IncludeClusterResources(false).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1", "ns-2/pod-2"},
				test.Deployments(): {"ns-1/deploy-1", "ns-2/deploy-2"},
			},
		},
		{
			name:    "when a wildcard and a specific resource are included, the wildcard takes precedence",
			restore: defaultRestore().IncludedResources("*", "pods").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1", "ns-2/pod-2"},
				test.Deployments(): {"ns-1/deploy-1", "ns-2/deploy-2"},
				test.PVs():         {"/pv-1", "/pv-2"},
			},
		},
		{
			name:    "wildcard excludes are ignored",
			restore: defaultRestore().ExcludedResources("*").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods():        {"ns-1/pod-1", "ns-2/pod-2"},
				test.Deployments(): {"ns-1/deploy-1", "ns-2/deploy-2"},
				test.PVs():         {"/pv-1", "/pv-2"},
			},
		},
		{
			name:    "unresolvable included resources are ignored",
			restore: defaultRestore().IncludedResources("pods", "unresolvable").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1", "ns-2/pod-2"},
			},
		},
		{
			name:    "unresolvable excluded resources are ignored",
			restore: defaultRestore().ExcludedResources("deployments", "unresolvable").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.Deployments(),
				test.PVs(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1", "ns-2/pod-2"},
				test.PVs():  {"/pv-1", "/pv-2"},
			},
		},
		{
			name:         "mirror pods are not restored",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithAnnotations(corev1api.MirrorPodAnnotationKey, "foo")).Result()).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			want:         map[*test.APIResource][]string{test.Pods(): {}},
		},
		{
			name:         "service accounts are restored",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("serviceaccounts", builder.ForServiceAccount("ns-1", "sa-1").Result()).Done(),
			apiResources: []*test.APIResource{test.ServiceAccounts()},
			want:         map[*test.APIResource][]string{test.ServiceAccounts(): {"ns-1/sa-1"}},
		},
		{
			// Regression for #9957: VSC must not be force-included via resourceMustHave
			// when the restore only selects unrelated resource types.
			name:    "volumesnapshotcontents are not force-included for selective resource restores",
			restore: defaultRestore().IncludedResources("storageclasses").IncludeClusterResources(true).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("storageclasses.storage.k8s.io",
					builder.ForStorageClass("sc-1").Result(),
				).
				AddItems("volumesnapshotcontents.snapshot.storage.k8s.io",
					builder.ForVolumeSnapshotContent("vsc-1").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.StorageClasses(),
				test.VolumeSnapshotContents(),
			},
			want: map[*test.APIResource][]string{
				test.StorageClasses():         {"/sc-1"},
				test.VolumeSnapshotContents(): nil,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.DiscoveryClient.WithAPIResource(r)
			}
			require.NoError(t, h.discoveryHelper.Refresh())

			// We need to fetch the policies using the actual function
			resPolicies, err := resourcepolicies.GetResourcePoliciesFromRestore(t.Context(), tc.restore, h.restorer.kbClient, h.log)
			require.NoError(t, err)

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: nil,
				VolumeSnapshots:  nil,
				BackupReader:     tc.tarball,
				ResPolicies:      resPolicies,
			}
			warnings, errs := h.restorer.Restore(
				data,
				nil, // restoreItemActions
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)
			assertAPIContents(t, h, tc.want)
		})
	}
}

func TestRestoreMustHaveResourceNamespaceEnforcement(t *testing.T) {
	tests := []struct {
		name             string
		restore          *velerov1api.Restore
		backup           *velerov1api.Backup
		apiResources     []*test.APIResource
		tarball          io.Reader
		want             map[*test.APIResource][]string
		wantNoNamespaces []string
		expectError      bool
	}{
		{
			name:    "resourceMustHave item in velero namespace is restored",
			restore: defaultRestore().IncludedNamespaces("velero").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("datauploads.velero.io",
					builder.ForDataUpload("velero", "du-1").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.DataUploads(),
			},
			want: map[*test.APIResource][]string{
				test.DataUploads(): {"velero/du-1"},
			},
			expectError: false,
		},
		{
			name:    "resourceMustHave item outside velero namespace is restored into velero namespace",
			restore: defaultRestore().IncludedNamespaces("app-foo").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("datauploads.velero.io",
					builder.ForDataUpload("attacker-ns", "du-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.DataUploads(),
			},
			want: map[*test.APIResource][]string{
				test.DataUploads(): {"velero/du-2"},
			},
			wantNoNamespaces: []string{"attacker-ns"},
			expectError:      false,
		},
		{
			name:    "resourceMustHave item from a backup taken by velero in another namespace is restored into velero namespace",
			restore: builder.ForRestore("velero-b", "restore-1").Backup("backup-1").IncludedNamespaces("app-foo").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("datauploads.velero.io",
					builder.ForDataUpload("velero", "du-1").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.DataUploads(),
			},
			want: map[*test.APIResource][]string{
				test.DataUploads(): {"velero-b/du-1"},
			},
			wantNoNamespaces: []string{"velero"},
			expectError:      false,
		},
		{
			name:    "resourceMustHave item ignores namespace mappings and is restored into velero namespace",
			restore: defaultRestore().NamespaceMappings("velero", "mapped-ns").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("datauploads.velero.io",
					builder.ForDataUpload("velero", "du-1").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.DataUploads(),
			},
			want: map[*test.APIResource][]string{
				test.DataUploads(): {"velero/du-1"},
			},
			wantNoNamespaces: []string{"mapped-ns"},
			expectError:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.DiscoveryClient.WithAPIResource(r)
			}
			require.NoError(t, h.discoveryHelper.Refresh())

			resPolicies, err := resourcepolicies.GetResourcePoliciesFromRestore(t.Context(), tc.restore, h.restorer.kbClient, h.log)
			require.NoError(t, err)

			data := &Request{
				Log:          h.log,
				Restore:      tc.restore,
				Backup:       tc.backup,
				BackupReader: tc.tarball,
				ResPolicies:  resPolicies,
			}
			_, errs := h.restorer.Restore(
				data,
				nil,
				nil,
			)

			if tc.expectError {
				assert.False(t, errs.IsEmpty(), "expected errors but got empty")
			} else {
				assert.True(t, errs.IsEmpty(), "expected no errors but got %v", errs)
			}
			assertAPIContents(t, h, tc.want)

			for _, ns := range tc.wantNoNamespaces {
				_, err := h.KubeClient.CoreV1().Namespaces().Get(t.Context(), ns, metav1.GetOptions{})
				assert.True(t, apierrors.IsNotFound(err), "expected namespace %q not to be created, got err: %v", ns, err)
			}
		})
	}
}

// TestRestoreDataUploadResultInVeleroNamespace verifies that a DataUpload backed up by velero
// installed in another namespace is turned into a DataUploadResult ConfigMap in the namespace
// of the restoring velero, which is where the CSI PVC restore action looks for it.
func TestRestoreDataUploadResultInVeleroNamespace(t *testing.T) {
	h := newHarness(t)
	h.DiscoveryClient.WithAPIResource(test.DataUploads())
	h.DiscoveryClient.WithAPIResource(test.Pods())
	require.NoError(t, h.discoveryHelper.Refresh())

	require.NoError(t, h.restorer.kbClient.Create(t.Context(),
		builder.ForBackup("velero-b", "backup-1").StorageLocation("default").Result()))

	dataUploadAction := riav1.NewDataUploadRetrieveAction(h.log, h.restorer.kbClient)
	selector, err := dataUploadAction.AppliesTo()
	require.NoError(t, err)
	// The restore deletes the DataUploadResult ConfigMaps when it finishes, so list them right after the action runs.
	cmList := new(corev1api.ConfigMapList)
	action := &pluggableAction{
		selector: selector,
		executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
			output, err := dataUploadAction.Execute(input)
			assert.NoError(t, h.restorer.kbClient.List(t.Context(), cmList, crclient.MatchingLabels{
				velerov1api.RestoreUIDLabel:       "restore-uid",
				velerov1api.PVCNamespaceNameLabel: "app.pvc-1",
				velerov1api.ResourceUsageLabel:    string(velerov1api.VeleroResourceUsageDataUploadResult),
			}))
			return output, err
		},
	}

	data := &Request{
		Log: h.log,
		Restore: builder.ForRestore("velero-b", "restore-1").
			ObjectMeta(builder.WithUID("restore-uid")).
			Backup("backup-1").
			IncludedNamespaces("app").
			Result(),
		Backup: defaultBackup().Result(),
		BackupReader: test.NewTarWriter(t).
			AddItems("pods", builder.ForPod("app", "pod-1").Result()).
			AddItems("datauploads.velero.io",
				builder.ForDataUpload("velero", "du-1").SourceNamespace("app").SourcePVC("pvc-1").Result(),
			).
			Done(),
	}
	_, errs := h.restorer.Restore(data, []riav2.RestoreItemAction{action}, nil)
	require.True(t, errs.IsEmpty(), "expected no errors but got %v", errs)

	require.Len(t, cmList.Items, 1)
	assert.Equal(t, "velero-b", cmList.Items[0].Namespace)

	_, err = h.KubeClient.CoreV1().Namespaces().Get(t.Context(), "velero", metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "expected namespace %q not to be created, got err: %v", "velero", err)
}

// TestRestoreMustHaveAdditionalItemInVeleroNamespace verifies that a resourceMustHave item returned as an
// additional item by a restore item action is restored into the namespace of the restoring velero, the same as
// when the item is restored from the backup contents, and that its namespace in the backup is not created.
func TestRestoreMustHaveAdditionalItemInVeleroNamespace(t *testing.T) {
	h := newHarness(t)
	h.DiscoveryClient.WithAPIResource(test.DataUploads())
	h.DiscoveryClient.WithAPIResource(test.Pods())
	require.NoError(t, h.discoveryHelper.Refresh())

	action := &pluggableAction{
		selector: velero.ResourceSelector{IncludedResources: []string{"pods"}},
		executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
			return &velero.RestoreItemActionExecuteOutput{
				UpdatedItem: input.Item,
				AdditionalItems: []velero.ResourceIdentifier{
					{GroupResource: schema.GroupResource{Group: "velero.io", Resource: "datauploads"}, Namespace: "velero", Name: "du-1"},
				},
			}, nil
		},
	}

	data := &Request{
		Log:     h.log,
		Restore: builder.ForRestore("velero-b", "restore-1").Backup("backup-1").IncludedNamespaces("app").Result(),
		Backup:  defaultBackup().Result(),
		BackupReader: test.NewTarWriter(t).
			AddItems("pods", builder.ForPod("app", "pod-1").Result()).
			AddItems("datauploads.velero.io", builder.ForDataUpload("velero", "du-1").Result()).
			Done(),
	}
	_, errs := h.restorer.Restore(data, []riav2.RestoreItemAction{action}, nil)
	require.True(t, errs.IsEmpty(), "expected no errors but got %v", errs)

	assertAPIContents(t, h, map[*test.APIResource][]string{
		test.DataUploads(): {"velero-b/du-1"},
	})
	_, err := h.KubeClient.CoreV1().Namespaces().Get(t.Context(), "velero", metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "expected namespace %q not to be created, got err: %v", "velero", err)
}

// TestRestoreNamespaceMapping runs restores with namespace mappings specified,
// and verifies that the set of items created in the API are in the correct
// namespaces. Validation is done by looking at the namespaces/names of the items
// in the API; contents are not checked.
func TestRestoreNamespaceMapping(t *testing.T) {
	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		backup       *velerov1api.Backup
		apiResources []*test.APIResource
		tarball      io.Reader
		want         map[*test.APIResource][]string
	}{
		{
			name:    "namespace mappings are applied",
			restore: defaultRestore().NamespaceMappings("ns-1", "mapped-ns-1", "ns-2", "mapped-ns-2").Result(),
			backup:  defaultBackup().Result(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
					builder.ForPod("ns-3", "pod-3").Result(),
				).
				Done(),
			want: map[*test.APIResource][]string{
				test.Pods(): {"mapped-ns-1/pod-1", "mapped-ns-2/pod-2", "ns-3/pod-3"},
			},
		},
		{
			name:    "namespace mappings are applied when IncludedNamespaces are specified",
			restore: defaultRestore().IncludedNamespaces("ns-1", "ns-2").NamespaceMappings("ns-1", "mapped-ns-1", "ns-2", "mapped-ns-2").Result(),
			backup:  defaultBackup().Result(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
					builder.ForPod("ns-3", "pod-3").Result(),
				).
				Done(),
			want: map[*test.APIResource][]string{
				test.Pods(): {"mapped-ns-1/pod-1", "mapped-ns-2/pod-2"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.DiscoveryClient.WithAPIResource(r)
			}
			require.NoError(t, h.discoveryHelper.Refresh())

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: nil,
				VolumeSnapshots:  nil,
				BackupReader:     tc.tarball,
			}
			warnings, errs := h.restorer.Restore(
				data,
				nil, // restoreItemActions
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)
			assertAPIContents(t, h, tc.want)
		})
	}
}

func TestRestoreNamespaceManagedFields(t *testing.T) {
	const source = "team"
	const targetOwner = "target-controller"
	const resourceVersion = "42"
	fields := []metav1.ManagedFieldsEntry{{
		Manager: "gitops-controller", Operation: metav1.ManagedFieldsOperationApply,
		APIVersion: "v1", FieldsType: "FieldsV1",
		FieldsV1: metav1.NewFieldsV1(`{"f:metadata":{"f:labels":{"f:team":{}}}}`),
	}}
	nsResource := test.Namespaces().GVR()
	notFound := apierrors.NewNotFound(nsResource.GroupResource(), source)
	conflict := apierrors.NewConflict(nsResource.GroupResource(), source, errors.New("resource version changed"))
	forbidden := apierrors.NewForbidden(nsResource.GroupResource(), source, errors.New("patch denied"))

	for _, tc := range []struct {
		name, mappedTo          string
		pod, additional         bool
		noNamespace, noFields   bool
		omittedOnly, mixed      bool
		existing, alreadyExists bool
		patchError              error
	}{
		{name: "namespace-only backup"},
		{name: "remapped namespace", mappedTo: "mapped-team"},
		{name: "namespace created for selected pod", mappedTo: "mapped-team", pod: true},
		{name: "namespace created for additional pod", mappedTo: "mapped-team", pod: true, additional: true},
		{name: "namespace missing from backup", pod: true, noNamespace: true},
		{name: "archived namespace has no ownership", noFields: true},
		{name: "skip ownership of omitted fields", omittedOnly: true},
		{name: "only restore ownership of copied fields", mixed: true},
		{name: "existing target namespace", existing: true},
		{name: "namespace concurrently created", pod: true, alreadyExists: true},
		{name: "namespace disappeared before patch", patchError: notFound},
		{name: "dependent pod skipped if namespace disappears", pod: true, patchError: notFound},
		{name: "patch conflicts but dependent pod restores", pod: true, patchError: conflict},
		{name: "patch denied", patchError: forbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.restorer.fileSystem = filesystem.NewFileSystem()
			h.AddItems(t, test.Namespaces())
			h.AddItems(t, test.Pods())

			target := source
			restore := defaultRestore()
			if tc.mappedTo != "" {
				target = tc.mappedTo
				restore.NamespaceMappings(source, target)
			}
			targetNS := &corev1api.Namespace{ObjectMeta: metav1.ObjectMeta{
				Name: target, Labels: map[string]string{"team": "target"},
				ManagedFields: []metav1.ManagedFieldsEntry{{
					Manager: targetOwner, Operation: metav1.ManagedFieldsOperationApply,
					APIVersion: "v1", FieldsType: "FieldsV1", FieldsV1: fields[0].FieldsV1.DeepCopy(),
				}},
			}}
			if tc.existing {
				require.NoError(t, h.KubeClient.Tracker().Add(targetNS))
			}
			wantFields := fields
			if tc.mixed {
				wantFields = []metav1.ManagedFieldsEntry{fields[0]}
				wantFields[0].FieldsV1 = metav1.NewFieldsV1(`{"f:metadata":{"f:annotations":{"f:example.org/note":{}},"f:labels":{".":{},"f:team":{}}},"f:spec":{"f:finalizers":{}}}`)
			}

			h.KubeClient.PrependReactor("create", "namespaces", func(action kubetesting.Action) (bool, runtime.Object, error) {
				ns := action.(kubetesting.CreateAction).GetObject().(*corev1api.Namespace)
				require.Empty(t, ns.ManagedFields, "archived ownership should be restored after Create")
				if ns.Name == target && tc.alreadyExists {
					require.NoError(t, h.KubeClient.Tracker().Add(targetNS))
					return true, nil, apierrors.NewAlreadyExists(nsResource.GroupResource(), target)
				}
				ns.ResourceVersion = resourceVersion
				return false, nil, nil
			})
			h.KubeClient.PrependReactor("patch", "namespaces", func(action kubetesting.Action) (bool, runtime.Object, error) {
				patch := action.(kubetesting.PatchAction)
				require.Equal(t, target, patch.GetName())
				require.Equal(t, k8stypes.MergePatchType, patch.GetPatchType())
				want, err := json.Marshal(map[string]any{"metadata": map[string]any{
					"resourceVersion": resourceVersion, "managedFields": wantFields,
				}})
				require.NoError(t, err)
				require.JSONEq(t, string(want), string(patch.GetPatch()))
				if apierrors.IsNotFound(tc.patchError) {
					require.NoError(t, h.KubeClient.Tracker().Delete(nsResource, "", target))
					return false, nil, nil // Let the fake API return NotFound.
				}
				return tc.patchError != nil, nil, tc.patchError
			})

			tar := test.NewTarWriter(t)
			if !tc.noNamespace {
				ns := &corev1api.Namespace{
					TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
					ObjectMeta: metav1.ObjectMeta{Name: source, Labels: map[string]string{"team": "backup"}},
				}
				switch {
				case tc.mixed:
					ns.Finalizers = []string{"example.org/cleanup"}
					ns.Annotations = map[string]string{"example.org/note": "backup"}
					ns.Spec.Finalizers = []corev1api.FinalizerName{"kubernetes"}
					ns.ManagedFields = []metav1.ManagedFieldsEntry{fields[0], fields[0]}
					ns.ManagedFields[0].FieldsV1 = metav1.NewFieldsV1(`{
						"f:metadata": {
							"f:annotations": {"f:example.org/note": {}},
							"f:finalizers": {},
							"f:labels": {".": {}, "f:team": {}, "f:stale": {}}
						},
						"f:spec": {"f:finalizers": {}}
					}`)
					ns.ManagedFields[1].Subresource = "status"
					ns.ManagedFields[1].FieldsV1 = metav1.NewFieldsV1(`{"f:metadata":{"f:labels":{"f:team":{}}},"f:status":{"f:phase":{}}}`)
				case tc.omittedOnly:
					ns.Finalizers = []string{"example.org/cleanup"}
					ns.ManagedFields = []metav1.ManagedFieldsEntry{fields[0]}
					ns.ManagedFields[0].FieldsV1 = metav1.NewFieldsV1(`{"f:metadata":{"f:finalizers":{}}}`)
				case !tc.noFields:
					ns.ManagedFields = fields
				}
				tar.AddItems("namespaces", ns)
			}
			if tc.pod {
				restore.IncludedResources("pods")
				tar.AddItems("pods", builder.ForPod(source, "pod-1").Result())
			} else {
				restore.IncludedResources("namespaces")
			}
			var actions []riav2.RestoreItemAction
			if tc.additional {
				const origin = "origin"
				restore.IncludedNamespaces(origin)
				tar.AddItems("pods", builder.ForPod(origin, "trigger").Result())
				actions = []riav2.RestoreItemAction{&pluggableAction{
					selector: velero.ResourceSelector{IncludedNamespaces: []string{origin}},
					executeFunc: func(in *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := in.Item.(*unstructured.Unstructured)
						item.SetAnnotations(map[string]string{velerov1api.MustIncludeAdditionalItemRestoreAnnotation: "true"})
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{{
								GroupResource: kuberesource.Pods, Namespace: source, Name: "pod-1",
							}},
						}, nil
					},
				}}
			}

			req := &Request{Log: h.log, Restore: restore.Result(), Backup: defaultBackup().Result(), BackupReader: tar.Done()}
			warnings, errs := h.restorer.Restore(req, actions, nil)
			if tc.patchError != nil {
				require.Len(t, errs.Cluster, 1)
				require.Contains(t, errs.Cluster[0], tc.patchError.Error())
				require.Empty(t, errs.Velero)
				require.Empty(t, errs.Namespaces)
				require.True(t, warnings.IsEmpty(), "expected no warnings, got %v", warnings)
			} else {
				assertEmptyResults(t, warnings, errs)
			}
			got, err := h.KubeClient.CoreV1().Namespaces().Get(t.Context(), target, metav1.GetOptions{})
			archived := &corev1api.Namespace{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"}}
			status, recorded := req.RestoredItems[itemKey{resource: resourceKey(archived), name: target}]
			if apierrors.IsNotFound(tc.patchError) {
				require.True(t, apierrors.IsNotFound(err), "expected missing namespace, got %v", err)
				require.False(t, recorded)
				assertAPIContents(t, h, map[*test.APIResource][]string{test.Pods(): nil})
				return
			}
			require.NoError(t, err)
			created := !tc.existing && !tc.alreadyExists
			wantPatch := created && !tc.noNamespace && !tc.noFields && !tc.omittedOnly
			patches := 0
			for _, action := range h.KubeClient.Actions() {
				if action.Matches("patch", "namespaces") {
					patches++
				}
			}
			require.Equal(t, created, recorded)
			if created {
				require.Equal(t, restoredItemStatus{action: ItemRestoreResultCreated, itemExists: true, createdName: target}, status)
			}
			if tc.pod {
				pods := []string{target + "/pod-1"}
				if tc.additional {
					pods = append(pods, "origin/trigger")
				}
				assertAPIContents(t, h, map[*test.APIResource][]string{test.Pods(): pods})
			}
			if wantPatch {
				require.Equal(t, 1, patches)
				if tc.patchError == nil {
					require.Equal(t, wantFields, got.ManagedFields)
				}
			} else {
				require.Zero(t, patches)
			}
			switch {
			case !created:
				require.Equal(t, targetNS.ManagedFields, got.ManagedFields)
				require.Equal(t, "target", got.Labels["team"])
			case !tc.noNamespace:
				require.Equal(t, "backup", got.Labels["team"])
			}
		})
	}
}

// TestRestoreResourcePriorities runs restores with resource priorities specified,
// and verifies that the set of items created in the API are created in the expected
// order. Validation is done by adding a Reactor to the fake dynamic client that records
// resource identifiers as they're created, and comparing that to the expected order.
func TestRestoreResourcePriorities(t *testing.T) {
	tests := []struct {
		name               string
		restore            *velerov1api.Restore
		backup             *velerov1api.Backup
		apiResources       []*test.APIResource
		tarball            io.Reader
		resourcePriorities types.Priorities
	}{
		{
			name:    "resources are restored according to the specified resource priorities",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").Result(),
				).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").Result(),
					builder.ForPersistentVolume("pv-2").Result(),
				).
				AddItems("deployments.apps",
					builder.ForDeployment("ns-1", "deploy-1").Result(),
					builder.ForDeployment("ns-2", "deploy-2").Result(),
				).
				AddItems("serviceaccounts",
					builder.ForServiceAccount("ns-1", "sa-1").Result(),
					builder.ForServiceAccount("ns-2", "sa-2").Result(),
				).
				AddItems("persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result(),
					builder.ForPersistentVolumeClaim("ns-2", "pvc-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
				test.PVs(),
				test.Deployments(),
				test.ServiceAccounts(),
			},
			resourcePriorities: types.Priorities{
				HighPriorities: []string{"persistentvolumes", "persistentvolumeclaims", "serviceaccounts"},
				LowPriorities:  []string{"deployments.apps"},
			},
		},
	}

	for _, tc := range tests {
		h := newHarness(t)
		h.restorer.resourcePriorities = tc.resourcePriorities

		recorder := &createRecorder{t: t}
		h.DynamicClient.PrependReactor("create", "*", recorder.reactor())

		for _, r := range tc.apiResources {
			h.DiscoveryClient.WithAPIResource(r)
		}
		require.NoError(t, h.discoveryHelper.Refresh())

		data := &Request{
			Log:              h.log,
			Restore:          tc.restore,
			Backup:           tc.backup,
			PodVolumeBackups: nil,
			VolumeSnapshots:  nil,
			BackupReader:     tc.tarball,
		}
		warnings, errs := h.restorer.Restore(
			data,
			nil, // restoreItemActions
			nil, // volume snapshotter getter
		)

		assertEmptyResults(t, warnings, errs)
		assertResourceCreationOrder(t, []string{"persistentvolumes", "persistentvolumeclaims", "serviceaccounts", "pods", "deployments.apps"}, recorder.resources)
	}
}

// TestInvalidTarballContents runs restores for tarballs that are invalid in some way, and
// verifies that the set of items created in the API and the errors returned are correct.
// Validation is done by looking at the namespaces/names of the items in the API and the
// Result objects returned from the restorer.
func TestInvalidTarballContents(t *testing.T) {
	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		backup       *velerov1api.Backup
		apiResources []*test.APIResource
		tarball      io.Reader
		want         map[*test.APIResource][]string
		wantErrs     Result
		wantWarnings Result
	}{
		{
			name:    "empty tarball returns a warning",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				Done(),
			wantWarnings: Result{
				Velero: []string{archive.ErrNotExist.Error()},
			},
		},
		{
			name:    "invalid JSON is reported as an error and restore continues",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				Add("resources/pods/namespaces/ns-1/pod-1.json", []byte("invalid JSON")).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-2").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-2"},
			},
			wantErrs: Result{
				Namespaces: map[string][]string{
					"ns-1": {"error decoding"},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.DiscoveryClient.WithAPIResource(r)
			}
			require.NoError(t, h.discoveryHelper.Refresh())

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: nil,
				VolumeSnapshots:  nil,
				BackupReader:     tc.tarball,
			}
			warnings, errs := h.restorer.Restore(
				data,
				nil, // restoreItemActions
				nil, // volume snapshotter getter
			)
			assertWantErrsOrWarnings(t, tc.wantWarnings, warnings)
			assertWantErrsOrWarnings(t, tc.wantErrs, errs)
			assertAPIContents(t, h, tc.want)
		})
	}
}

func assertWantErrsOrWarnings(t *testing.T, wantRes Result, res Result) {
	t.Helper()
	if wantRes.Velero != nil {
		assert.Len(t, res.Velero, len(wantRes.Velero))
		for i := range res.Velero {
			assert.Contains(t, res.Velero[i], wantRes.Velero[i])
		}
	}
	if wantRes.Namespaces != nil {
		assert.Len(t, res.Namespaces, len(wantRes.Namespaces))
		for ns := range res.Namespaces {
			assert.Len(t, res.Namespaces[ns], len(wantRes.Namespaces[ns]))
			for i := range res.Namespaces[ns] {
				assert.Contains(t, res.Namespaces[ns][i], wantRes.Namespaces[ns][i])
			}
		}
	}
	if wantRes.Cluster != nil {
		assert.Equal(t, wantRes.Cluster, res.Cluster)
	}
}

// TestRestoreItems runs restores of specific items and validates that they are created
// with the expected metadata/spec/status in the API.
func TestRestoreItems(t *testing.T) {
	tests := []struct {
		name                 string
		restore              *velerov1api.Restore
		backup               *velerov1api.Backup
		apiResources         []*test.APIResource
		tarball              io.Reader
		want                 []*test.APIResource
		wantWarnings         Result
		expectedRestoreItems map[itemKey]restoredItemStatus
		disableInformer      bool
	}{
		{
			name:    "metadata uid/resourceVersion/etc. gets removed",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").
						ObjectMeta(
							builder.WithLabels("key-1", "val-1"),
							builder.WithAnnotations("key-1", "val-1"),
							builder.WithFinalizers("finalizer-1"),
							builder.WithUID("uid"),
						).
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			want: []*test.APIResource{
				test.Pods(
					builder.ForPod("ns-1", "pod-1").
						ObjectMeta(
							builder.WithLabels("key-1", "val-1", "velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
							builder.WithAnnotations("key-1", "val-1"),
							builder.WithFinalizers("finalizer-1"),
						).
						Result(),
				),
			},
			expectedRestoreItems: map[itemKey]restoredItemStatus{
				{resource: "v1/Namespace", namespace: "", name: "ns-1"}: {action: "created", itemExists: true, createdName: "ns-1"},
				{resource: "v1/Pod", namespace: "ns-1", name: "pod-1"}:  {action: "created", itemExists: true, createdName: "pod-1"},
			},
		},
		{
			name:    "status gets removed",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					&corev1api.Pod{
						TypeMeta: metav1.TypeMeta{
							APIVersion: "v1",
							Kind:       "Pod",
						},
						ObjectMeta: metav1.ObjectMeta{
							Namespace: "ns-1",
							Name:      "pod-1",
						},
						Status: corev1api.PodStatus{
							Message: "a non-empty status",
						},
					},
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			want: []*test.APIResource{
				test.Pods(
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1")).Result(),
				),
			},
		},
		{
			name:    "object gets labeled with full backup and restore names when they're both shorter than 63 characters",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1")).Result()),
			},
		},
		{
			name: "object gets labeled with full backup and restore names when they're both equal to 63 characters",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "the-really-long-kube-service-name-that-is-exactly-63-characters").
				Backup("the-really-long-kube-service-name-that-is-exactly-63-characters").
				Result(),
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "the-really-long-kube-service-name-that-is-exactly-63-characters").Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			want: []*test.APIResource{
				test.Pods(
					builder.ForPod("ns-1", "pod-1").
						ObjectMeta(
							builder.WithLabels(
								"velero.io/backup-name", "the-really-long-kube-service-name-that-is-exactly-63-characters",
								"velero.io/restore-name", "the-really-long-kube-service-name-that-is-exactly-63-characters",
							),
						).Result(),
				),
			},
		},
		{
			name: "object gets labeled with shortened backup and restore names when they're both longer than 63 characters",
			restore: builder.ForRestore(velerov1api.DefaultNamespace, "the-really-long-kube-service-name-that-is-much-greater-than-63-characters").
				Backup("the-really-long-kube-service-name-that-is-much-greater-than-63-characters").
				Result(),
			backup: builder.ForBackup(velerov1api.DefaultNamespace, "the-really-long-kube-service-name-that-is-much-greater-than-63-characters").Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").
					ObjectMeta(
						builder.WithLabels(
							"velero.io/backup-name", "the-really-long-kube-service-name-that-is-much-greater-th8a11b3",
							"velero.io/restore-name", "the-really-long-kube-service-name-that-is-much-greater-th8a11b3",
						),
					).
					Result(),
				),
			},
		},
		{
			name:    "no error when service account already exists in cluster and is identical to the backed up one",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("serviceaccounts", builder.ForServiceAccount("ns-1", "sa-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.ServiceAccounts(builder.ForServiceAccount("ns-1", "sa-1").Result()),
			},
			want: []*test.APIResource{
				test.ServiceAccounts(builder.ForServiceAccount("ns-1", "sa-1").Result()),
			},
			expectedRestoreItems: map[itemKey]restoredItemStatus{
				{resource: "v1/Namespace", namespace: "", name: "ns-1"}:          {action: "created", itemExists: true, createdName: "ns-1"},
				{resource: "v1/ServiceAccount", namespace: "ns-1", name: "sa-1"}: {action: "skipped", itemExists: true},
			},
		},
		{
			name:    "update secret data and labels when secret exists in cluster and is not identical to the backed up one, existing resource policy is update",
			restore: defaultRestore().ExistingResourcePolicy("update").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("secrets", builder.ForSecret("ns-1", "sa-1").Data(map[string][]byte{"key-1": []byte("value-1")}).Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Secrets(builder.ForSecret("ns-1", "sa-1").Data(map[string][]byte{"foo": []byte("bar")}).Result()),
			},
			disableInformer: true,
			want: []*test.APIResource{
				test.Secrets(builder.ForSecret("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1")).Data(map[string][]byte{"key-1": []byte("value-1")}).Result()),
			},
			expectedRestoreItems: map[itemKey]restoredItemStatus{
				{resource: "v1/Namespace", namespace: "", name: "ns-1"}:  {action: "created", itemExists: true, createdName: "ns-1"},
				{resource: "v1/Secret", namespace: "ns-1", name: "sa-1"}: {action: "updated", itemExists: true},
			},
		},
		{
			name:    "update secret data and labels when secret exists in cluster and is not identical to the backed up one, existing resource policy is update, using informer cache",
			restore: defaultRestore().ExistingResourcePolicy("update").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("secrets", builder.ForSecret("ns-1", "sa-1").Data(map[string][]byte{"key-1": []byte("value-1")}).Result()).
				Done(),
			apiResources: []*test.APIResource{
				withVerbs(
					test.Secrets(builder.ForSecret("ns-1", "sa-1").Data(map[string][]byte{"foo": []byte("bar")}).Result()),
					"list", "create", "get", "delete", "watch",
				),
			},
			disableInformer: false,
			want: []*test.APIResource{
				test.Secrets(builder.ForSecret("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1")).Data(map[string][]byte{"key-1": []byte("value-1")}).Result()),
			},
			expectedRestoreItems: map[itemKey]restoredItemStatus{
				{resource: "v1/Namespace", namespace: "", name: "ns-1"}:  {action: "created", itemExists: true, createdName: "ns-1"},
				{resource: "v1/Secret", namespace: "ns-1", name: "sa-1"}: {action: "updated", itemExists: true},
			},
		},
		{
			name:    "update service account labels when service account exists in cluster and is identical to the backed up one, existing resource policy is update",
			restore: defaultRestore().ExistingResourcePolicy("update").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("serviceaccounts", builder.ForServiceAccount("ns-1", "sa-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.ServiceAccounts(builder.ForServiceAccount("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "foo", "velero.io/restore-name", "bar")).Result()),
			},
			want: []*test.APIResource{
				test.ServiceAccounts(builder.ForServiceAccount("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1")).Result()),
			},
		},
		{
			name:    "update pod labels when pod exists in cluster and is identical to the backed up one, existing resource policy is update",
			restore: defaultRestore().ExistingResourcePolicy("update").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "sa-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "foo", "velero.io/restore-name", "bar")).Result()),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1")).Result()),
			},
		},
		{
			name:    "do not update pod labels when pod exists in cluster and is identical to the backed up one, existing resource policy is none",
			restore: defaultRestore().ExistingResourcePolicy("none").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "sa-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "foo", "velero.io/restore-name", "bar")).Result()),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "foo", "velero.io/restore-name", "bar")).Result()),
			},
		},
		{
			name:    "do not update pod labels when pod exists in cluster and is identical to the backed up one, existing resource policy is not specified, velero behavior is preserved",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "sa-1").Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "foo", "velero.io/restore-name", "bar")).Result()),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "sa-1").ObjectMeta(builder.WithLabels("velero.io/backup-name", "foo", "velero.io/restore-name", "bar")).Result()),
			},
		},
		{
			name:    "mark item as skipped when pod exists in cluster and is different from backed up one, existing resource policy is none",
			restore: defaultRestore().ExistingResourcePolicy("none").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("app", "backed-up")).Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("app", "in-cluster")).Result()),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("app", "in-cluster")).Result()),
			},
			wantWarnings: Result{
				Namespaces: map[string][]string{
					"ns-1": {"could not restore, Pod \"pod-1\" already exists. Warning: the in-cluster version is different than the backed-up version"},
				},
			},
			expectedRestoreItems: map[itemKey]restoredItemStatus{
				{resource: "v1/Namespace", namespace: "", name: "ns-1"}: {action: "created", itemExists: true, createdName: "ns-1"},
				{resource: "v1/Pod", namespace: "ns-1", name: "pod-1"}:  {action: "skipped", itemExists: true},
			},
		},
		{
			name:    "mark item as skipped when pod exists in cluster and is different from backed up one, existing resource policy is not specified",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("app", "backed-up")).Result()).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("app", "in-cluster")).Result()),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("app", "in-cluster")).Result()),
			},
			wantWarnings: Result{
				Namespaces: map[string][]string{
					"ns-1": {"could not restore, Pod:pod-1 already exists. Warning: the in-cluster version is different than the backed-up version"},
				},
			},
			expectedRestoreItems: map[itemKey]restoredItemStatus{
				{resource: "v1/Namespace", namespace: "", name: "ns-1"}: {action: "created", itemExists: true, createdName: "ns-1"},
				{resource: "v1/Pod", namespace: "ns-1", name: "pod-1"}:  {action: "skipped", itemExists: true},
			},
		},
		{
			name:    "service account secrets and image pull secrets are restored when service account already exists in cluster",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("serviceaccounts", &corev1api.ServiceAccount{
					TypeMeta: metav1.TypeMeta{
						APIVersion: "v1",
						Kind:       "ServiceAccount",
					},
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ns-1",
						Name:      "sa-1",
					},
					Secrets:          []corev1api.ObjectReference{{Name: "secret-1"}},
					ImagePullSecrets: []corev1api.LocalObjectReference{{Name: "pull-secret-1"}},
				}).
				Done(),
			apiResources: []*test.APIResource{
				test.ServiceAccounts(builder.ForServiceAccount("ns-1", "sa-1").Result()),
			},
			want: []*test.APIResource{
				test.ServiceAccounts(&corev1api.ServiceAccount{
					TypeMeta: metav1.TypeMeta{
						APIVersion: "v1",
						Kind:       "ServiceAccount",
					},
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "ns-1",
						Name:      "sa-1",
					},
					Secrets:          []corev1api.ObjectReference{{Name: "secret-1"}},
					ImagePullSecrets: []corev1api.LocalObjectReference{{Name: "pull-secret-1"}},
				}),
			},
		},
		{
			name:    "metadata managedFields gets restored",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").
						ObjectMeta(
							builder.WithManagedFields([]metav1.ManagedFieldsEntry{
								{
									Manager:    "kubectl",
									Operation:  "Apply",
									APIVersion: "v1",
									FieldsType: "FieldsV1",
									FieldsV1: &metav1.FieldsV1{
										Raw: []byte(`{"f:data": {"f:key":{}}}`),
									},
								},
							}),
						).
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.Pods(),
			},
			want: []*test.APIResource{
				test.Pods(
					builder.ForPod("ns-1", "pod-1").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
							builder.WithManagedFields([]metav1.ManagedFieldsEntry{
								{
									Manager:    "kubectl",
									Operation:  "Apply",
									APIVersion: "v1",
									FieldsType: "FieldsV1",
									FieldsV1: &metav1.FieldsV1{
										Raw: []byte(`{"f:data": {"f:key":{}}}`),
									},
								},
							}),
						).
						Result(),
				),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.AddItems(t, r)
			}

			data := &Request{
				Log:                  h.log,
				Restore:              tc.restore,
				Backup:               tc.backup,
				PodVolumeBackups:     nil,
				VolumeSnapshots:      nil,
				BackupReader:         tc.tarball,
				RestoredItems:        map[itemKey]restoredItemStatus{},
				DisableInformerCache: tc.disableInformer,
			}
			warnings, errs := h.restorer.Restore(
				data,
				nil, // restoreItemActions
				nil, // volume snapshotter getter
			)

			if tc.wantWarnings.IsEmpty() {
				assertEmptyResults(t, warnings)
			} else {
				assertWantErrsOrWarnings(t, tc.wantWarnings, warnings)
			}
			assertEmptyResults(t, errs)
			assertRestoredItems(t, h, tc.want)
			if len(tc.expectedRestoreItems) > 0 {
				assert.Equal(t, tc.expectedRestoreItems, data.RestoredItems)
			}
		})
	}
}

// recordResourcesAction is a restore item action that can be configured
// to run for specific resources/namespaces and simply records the items
// that it is executed for.
type recordResourcesAction struct {
	selector                    velero.ResourceSelector
	ids                         []string
	additionalItems             []velero.ResourceIdentifier
	operationID                 string
	waitForAdditionalItems      bool
	additionalItemsReadyTimeout time.Duration
}

func (a *recordResourcesAction) Name() string {
	return ""
}

func (a *recordResourcesAction) AppliesTo() (velero.ResourceSelector, error) {
	return a.selector, nil
}

func (a *recordResourcesAction) Execute(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
	metadata, err := meta.Accessor(input.Item)
	if err != nil {
		return &velero.RestoreItemActionExecuteOutput{
			UpdatedItem:                 input.Item,
			AdditionalItems:             a.additionalItems,
			OperationID:                 a.operationID,
			WaitForAdditionalItems:      a.waitForAdditionalItems,
			AdditionalItemsReadyTimeout: a.additionalItemsReadyTimeout,
		}, err
	}
	a.ids = append(a.ids, kubeutil.NamespaceAndName(metadata))

	return &velero.RestoreItemActionExecuteOutput{
		UpdatedItem:                 input.Item,
		AdditionalItems:             a.additionalItems,
		OperationID:                 a.operationID,
		WaitForAdditionalItems:      a.waitForAdditionalItems,
		AdditionalItemsReadyTimeout: a.additionalItemsReadyTimeout,
	}, nil
}

func (a *recordResourcesAction) Progress(operationID string, restore *velerov1api.Restore) (velero.OperationProgress, error) {
	return velero.OperationProgress{}, nil
}

func (a *recordResourcesAction) Cancel(operationID string, restore *velerov1api.Restore) error {
	return nil
}

func (a *recordResourcesAction) AreAdditionalItemsReady(additionalItems []velero.ResourceIdentifier, restore *velerov1api.Restore) (bool, error) {
	return true, nil
}

func (a *recordResourcesAction) ForResource(resource string) *recordResourcesAction {
	a.selector.IncludedResources = append(a.selector.IncludedResources, resource)
	return a
}

func (a *recordResourcesAction) ForNamespace(namespace string) *recordResourcesAction {
	a.selector.IncludedNamespaces = append(a.selector.IncludedNamespaces, namespace)
	return a
}

func (a *recordResourcesAction) ForLabelSelector(selector string) *recordResourcesAction {
	a.selector.LabelSelector = selector
	return a
}

func (a *recordResourcesAction) WithAdditionalItems(items []velero.ResourceIdentifier) *recordResourcesAction {
	a.additionalItems = items
	return a
}

// TestRestoreActionsRunForCorrectItems runs restores with restore item actions, and
// verifies that each restore item action is run for the correct set of resources based on its
// AppliesTo() resource selector. Verification is done by using the recordResourcesAction struct,
// which records which resources it's executed for.
func TestRestoreActionsRunForCorrectItems(t *testing.T) {
	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		backup       *velerov1api.Backup
		apiResources []*test.APIResource
		tarball      io.Reader
		actions      map[*recordResourcesAction][]string
	}{
		{
			name:    "single action with no selector runs for all items",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result(), builder.ForPersistentVolume("pv-2").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction): {"ns-1/pod-1", "ns-2/pod-2", "pv-1", "pv-2"},
			},
		},
		{
			name:    "single action with a resource selector for namespaced resources runs only for matching resources",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result(), builder.ForPersistentVolume("pv-2").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForResource("pods"): {"ns-1/pod-1", "ns-2/pod-2"},
			},
		},
		{
			name:    "single action with a resource selector for cluster-scoped resources runs only for matching resources",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result(), builder.ForPersistentVolume("pv-2").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForResource("persistentvolumes"): {"pv-1", "pv-2"},
			},
		},
		{
			name:    "single action with a namespace selector runs only for resources in that namespace",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result(), builder.ForPersistentVolumeClaim("ns-2", "pvc-2").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result(), builder.ForPersistentVolume("pv-2").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVCs(), test.PVs()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForNamespace("ns-1"): {"ns-1/pod-1", "ns-1/pvc-1"},
			},
		},
		{
			name:    "single action with a resource and namespace selector runs only for matching resources in that namespace",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result(), builder.ForPersistentVolumeClaim("ns-2", "pvc-2").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result(), builder.ForPersistentVolume("pv-2").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVCs(), test.PVs()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForNamespace("ns-1").ForResource("pods"): {"ns-1/pod-1"},
			},
		},
		{
			name:    "single action with a resource and label selector runs only for resources matching that label",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods",
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("restore-resource", "true")).Result(),
					builder.ForPod("ns-1", "pod-2").ObjectMeta(builder.WithLabels("do-not-restore-resource", "true")).Result(),
					builder.ForPod("ns-2", "pod-1").Result(),
					builder.ForPod("ns-2", "pod-2").ObjectMeta(builder.WithLabels("restore-resource")).Result(),
				).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForResource("pods").ForLabelSelector("restore-resource"): {"ns-1/pod-1", "ns-2/pod-2"},
			},
		},
		{
			name:    "multiple actions, each with a different resource selector using short name, run for matching resources",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result(), builder.ForPersistentVolumeClaim("ns-2", "pvc-2").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result(), builder.ForPersistentVolume("pv-2").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVCs(), test.PVs()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForResource("po"): {"ns-1/pod-1", "ns-2/pod-2"},
				new(recordResourcesAction).ForResource("pv"): {"pv-1", "pv-2"},
			},
		},
		{
			name:    "actions with selectors that don't match anything don't run for any resources",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-2", "pvc-2").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVCs(), test.PVs()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForNamespace("ns-1").ForResource("persistentvolumeclaims"): nil,
				new(recordResourcesAction).ForNamespace("ns-2").ForResource("pods"):                   nil,
			},
		},
		{
			name:    "actions run for datauploads resource",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("datauploads.velero.io", builder.ForDataUpload("velero", "du").Result()).
				Done(),
			apiResources: []*test.APIResource{test.DataUploads()},
			actions: map[*recordResourcesAction][]string{
				new(recordResourcesAction).ForNamespace("velero").ForResource("datauploads.velero.io"): {"velero/du"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.AddItems(t, r)
			}

			actions := []riav2.RestoreItemAction{}
			for action := range tc.actions {
				actions = append(actions, action)
			}

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: nil,
				VolumeSnapshots:  nil,
				BackupReader:     tc.tarball,
			}
			warnings, errs := h.restorer.Restore(
				data,
				actions,
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)

			for action, want := range tc.actions {
				sort.Strings(want)
				sort.Strings(action.ids)
				assert.Equal(t, want, action.ids)
			}
		})
	}
}

// pluggableAction is a restore item action that can be plugged with an Execute
// function body at runtime.
type pluggableAction struct {
	selector     velero.ResourceSelector
	executeFunc  func(*velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error)
	progressFunc func(string, *velerov1api.Restore) (velero.OperationProgress, error)
}

func (a *pluggableAction) Execute(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
	if a.executeFunc == nil {
		return &velero.RestoreItemActionExecuteOutput{
			UpdatedItem: input.Item,
		}, nil
	}

	return a.executeFunc(input)
}

func (a *pluggableAction) Name() string {
	return ""
}

func (a *pluggableAction) AppliesTo() (velero.ResourceSelector, error) {
	return a.selector, nil
}

func (a *pluggableAction) Progress(operationID string, restore *velerov1api.Restore) (velero.OperationProgress, error) {
	return velero.OperationProgress{}, nil
}

func (a *pluggableAction) Cancel(operationID string, restore *velerov1api.Restore) error {
	return nil
}

func (a *pluggableAction) addSelector(selector velero.ResourceSelector) *pluggableAction {
	a.selector = selector
	return a
}

func (a *pluggableAction) AreAdditionalItemsReady(additionalItems []velero.ResourceIdentifier, restore *velerov1api.Restore) (bool, error) {
	return true, nil
}

// TestRestoreActionModifications runs restores with restore item actions that modify resources, and
// verifies that the modified item is correctly created in the API. Verification is done by looking
// at the full object in the API.
func TestRestoreActionModifications(t *testing.T) {
	// modifyingActionGetter is a helper function that returns a *pluggableAction, whose Execute(...)
	// method modifies the item being passed in by calling the 'modify' function on it.
	modifyingActionGetter := func(modify func(*unstructured.Unstructured)) *pluggableAction {
		return &pluggableAction{
			executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
				obj, ok := input.Item.(*unstructured.Unstructured)
				if !ok {
					return nil, errors.Errorf("unexpected type %T", input.Item)
				}

				res := obj.DeepCopy()
				modify(res)

				return &velero.RestoreItemActionExecuteOutput{
					UpdatedItem: res,
				}, nil
			},
		}
	}

	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		backup       *velerov1api.Backup
		apiResources []*test.APIResource
		tarball      io.Reader
		actions      []riav2.RestoreItemAction
		want         []*test.APIResource
	}{
		{
			name:         "action that adds a label to item gets restored",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			actions: []riav2.RestoreItemAction{
				modifyingActionGetter(func(item *unstructured.Unstructured) {
					item.SetLabels(map[string]string{"updated": "true"})
				}),
			},
			want: []*test.APIResource{
				test.Pods(
					builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("updated", "true")).Result(),
				),
			},
		},
		{
			name:         "action that removes a label to item gets restored",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithLabels("should-be-removed", "true")).Result()).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			actions: []riav2.RestoreItemAction{
				modifyingActionGetter(func(item *unstructured.Unstructured) {
					item.SetLabels(nil)
				}),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").Result()),
			},
		},
		{
			name:         "action with non-matching label selector doesn't prevent restore",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			actions: []riav2.RestoreItemAction{
				modifyingActionGetter(func(item *unstructured.Unstructured) {
					item.SetLabels(map[string]string{"updated": "true"})
				}).addSelector(velero.ResourceSelector{
					IncludedResources: []string{
						"Pod",
					},
					LabelSelector: "nonmatching=label",
				}),
			},
			want: []*test.APIResource{
				test.Pods(builder.ForPod("ns-1", "pod-1").Result()),
			},
		},
		// TODO action that modifies namespace/name - what's the expected behavior?
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.AddItems(t, r)
			}

			// every restored item should have the restore and backup name labels, set
			// them here so we don't have to do it in every test case definition above.
			for _, resource := range tc.want {
				for _, item := range resource.Items {
					labels := item.GetLabels()
					if labels == nil {
						labels = make(map[string]string)
					}

					labels["velero.io/restore-name"] = tc.restore.Name
					labels["velero.io/backup-name"] = tc.restore.Spec.BackupName

					item.SetLabels(labels)
				}
			}

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: nil,
				VolumeSnapshots:  nil,
				BackupReader:     tc.tarball,
			}
			warnings, errs := h.restorer.Restore(
				data,
				tc.actions,
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)
			assertRestoredItems(t, h, tc.want)
		})
	}
}

// TestRestoreWithAsyncOperations runs restores which return operationIDs and
// verifies that the itemoperations are tracked as appropriate. Verification is done by
// looking at the restore request's itemOperationsList field.
func TestRestoreWithAsyncOperations(t *testing.T) {
	// completedOperationAction is a *pluggableAction, whose Execute(...)
	// method returns an operationID which will always be done when calling Progress.
	completedOperationAction := &pluggableAction{
		executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
			obj, ok := input.Item.(*unstructured.Unstructured)
			if !ok {
				return nil, errors.Errorf("unexpected type %T", input.Item)
			}
			return &velero.RestoreItemActionExecuteOutput{
				UpdatedItem: obj,
				OperationID: obj.GetName() + "-1",
			}, nil
		},
		progressFunc: func(operationID string, restore *velerov1api.Restore) (velero.OperationProgress, error) {
			return velero.OperationProgress{
				Completed:   true,
				Description: "Done!",
			}, nil
		},
	}

	// incompleteOperationAction is a *pluggableAction, whose Execute(...)
	// method returns an operationID which will never be done when calling Progress.
	incompleteOperationAction := &pluggableAction{
		executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
			obj, ok := input.Item.(*unstructured.Unstructured)
			if !ok {
				return nil, errors.Errorf("unexpected type %T", input.Item)
			}
			return &velero.RestoreItemActionExecuteOutput{
				UpdatedItem: obj,
				OperationID: obj.GetName() + "-1",
			}, nil
		},
		progressFunc: func(operationID string, restore *velerov1api.Restore) (velero.OperationProgress, error) {
			return velero.OperationProgress{
				Completed:   false,
				Description: "Working...",
			}, nil
		},
	}

	// noOperationAction is a *pluggableAction, whose Execute(...)
	// method does not return an operationID.
	noOperationAction := &pluggableAction{
		executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
			obj, ok := input.Item.(*unstructured.Unstructured)
			if !ok {
				return nil, errors.Errorf("unexpected type %T", input.Item)
			}
			return &velero.RestoreItemActionExecuteOutput{
				UpdatedItem: obj,
			}, nil
		},
	}

	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		backup       *velerov1api.Backup
		apiResources []*test.APIResource
		tarball      io.Reader
		actions      []riav2.RestoreItemAction
		want         []*itemoperation.RestoreOperation
	}{
		{
			name:         "action that starts a short-running process records operation",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			apiResources: []*test.APIResource{test.Pods()},
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).Done(),
			actions: []riav2.RestoreItemAction{
				completedOperationAction,
			},
			want: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName: "restore-1",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-1"},
						OperationID: "pod-1-1",
					},
					Status: itemoperation.OperationStatus{
						Phase: "New",
					},
				},
			},
		},
		{
			name:         "action that starts a long-running process records operation",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			apiResources: []*test.APIResource{test.Pods()},
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-2").Result()).Done(),
			actions: []riav2.RestoreItemAction{
				incompleteOperationAction,
			},
			want: []*itemoperation.RestoreOperation{
				{
					Spec: itemoperation.RestoreOperationSpec{
						RestoreName: "restore-1",
						ResourceIdentifier: velero.ResourceIdentifier{
							GroupResource: kuberesource.Pods,
							Namespace:     "ns-1",
							Name:          "pod-2"},
						OperationID: "pod-2-1",
					},
					Status: itemoperation.OperationStatus{
						Phase: "New",
					},
				},
			},
		},
		{
			name:         "action that has no operation doesn't record one",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			apiResources: []*test.APIResource{test.Pods()},
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-3").Result()).Done(),
			actions: []riav2.RestoreItemAction{
				noOperationAction,
			},
			want: []*itemoperation.RestoreOperation{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.AddItems(t, r)
			}

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: nil,
				VolumeSnapshots:  nil,
				BackupReader:     tc.tarball,
			}
			warnings, errs := h.restorer.Restore(
				data,
				tc.actions,
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)
			resultOper := *data.GetItemOperationsList()
			// set want Created times so it won't fail the assert.Equal test
			for i, wantOper := range tc.want {
				wantOper.Status.Created = resultOper[i].Status.Created
			}
			assert.Equal(t, tc.want, *data.GetItemOperationsList())
		})
	}
}

// TestRestoreActionAdditionalItems runs restores with restore item actions that return additional items
// to be restored, and verifies that the correct set of items is created in the API. Verification is
// done by looking at the namespaces/names of the items in the API; contents are not checked.
func TestRestoreActionAdditionalItems(t *testing.T) {
	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		backup       *velerov1api.Backup
		tarball      io.Reader
		apiResources []*test.APIResource
		actions      []riav2.RestoreItemAction
		want         map[*test.APIResource][]string
	}{
		{
			name:         "additional items that are already being restored are not restored twice",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					selector: velero.ResourceSelector{IncludedNamespaces: []string{"ns-1"}},
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: input.Item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.Pods, Namespace: "ns-2", Name: "pod-2"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1", "ns-2/pod-2"},
			},
		},
		{
			name:         "when using a restore namespace filter, additional items that are in a non-included namespace are not restored",
			restore:      defaultRestore().IncludedNamespaces("ns-1").Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: input.Item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.Pods, Namespace: "ns-2", Name: "pod-2"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1"},
			},
		},
		{
			name:    "when using a restore namespace filter, additional items that are cluster-scoped are restored when IncludeClusterResources=nil",
			restore: defaultRestore().IncludedNamespaces("ns-1").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: input.Item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1"},
				test.PVs():  {"/pv-1"},
			},
		},
		{
			name:    "additional items that are cluster-scoped are not restored when IncludeClusterResources=false",
			restore: defaultRestore().IncludeClusterResources(false).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: input.Item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1"},
				test.PVs():  nil,
			},
		},
		{
			name:    "when using a restore resource filter, additional items that are non-included resources are not restored",
			restore: defaultRestore().IncludedResources("pods").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: input.Item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1"},
				test.PVs():  nil,
			},
		},
		{
			name:    "must-include annotation bypasses resource exclusion for additional items",
			restore: defaultRestore().IncludedResources("pods").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1"},
				test.PVs():  {"/pv-1"},
			},
		},
		{
			name:         "must-include annotation bypasses namespace exclusion for additional items",
			restore:      defaultRestore().IncludedNamespaces("ns-1").Result(),
			backup:       defaultBackup().Result(),
			tarball:      test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").Result(), builder.ForPod("ns-2", "pod-2").Result()).Done(),
			apiResources: []*test.APIResource{test.Pods()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					selector: velero.ResourceSelector{IncludedNamespaces: []string{"ns-1"}},
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.Pods, Namespace: "ns-2", Name: "pod-2"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1", "ns-2/pod-2"},
			},
		},
		{
			name:    "must-include annotation bypasses IncludeClusterResources=false for additional items",
			restore: defaultRestore().IncludeClusterResources(false).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				Done(),
			apiResources: []*test.APIResource{test.Pods(), test.PVs()},
			actions: []riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-1"},
				test.PVs():  {"/pv-1"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			for _, r := range tc.apiResources {
				h.AddItems(t, r)
			}

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: nil,
				VolumeSnapshots:  nil,
				BackupReader:     tc.tarball,
			}
			warnings, errs := h.restorer.Restore(
				data,
				tc.actions,
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)
			assertAPIContents(t, h, tc.want)
		})
	}
}

// TestRestoreActionAdditionalItemsInvalidJSON verifies that an additional item whose file
// exists in the backup but does not contain valid JSON is reported as an error and skipped,
// rather than being passed to restoreItem as a nil object.
//
// archive.Unmarshal returns (nil, err) for malformed JSON, and restoreItem dereferences its
// obj argument immediately, so failing to skip the item panics the restore reconciler.
func TestRestoreActionAdditionalItemsInvalidJSON(t *testing.T) {
	h := newHarness(t)

	for _, r := range []*test.APIResource{test.Pods(), test.PVs()} {
		h.AddItems(t, r)
	}

	// pv-1.json exists so the Stat check passes, but its contents are not valid JSON.
	tarball := test.NewTarWriter(t).
		AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
		Add("resources/persistentvolumes/cluster/pv-1.json", []byte("not-json")).
		Done()

	actions := []riav2.RestoreItemAction{
		&pluggableAction{
			executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
				return &velero.RestoreItemActionExecuteOutput{
					UpdatedItem: input.Item,
					AdditionalItems: []velero.ResourceIdentifier{
						{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
					},
				}, nil
			},
		},
	}

	data := &Request{
		Log:          h.log,
		Restore:      defaultRestore().Result(),
		Backup:       defaultBackup().Result(),
		BackupReader: tarball,
	}

	// A nil additional item passed on to restoreItem panics here rather than failing.
	warnings, errs := h.restorer.Restore(data, actions, nil)

	assertWantErrsOrWarnings(t, Result{}, warnings)
	assertWantErrsOrWarnings(t, Result{
		Namespaces: map[string][]string{
			"ns-1": {"error restoring additional item persistentvolumes/pv-1"},
		},
	}, errs)

	// The item that triggered the action is still restored, so the loop continued.
	assertAPIContents(t, h, map[*test.APIResource][]string{
		test.Pods(): {"ns-1/pod-1"},
		test.PVs():  {},
	})
}

// TestRestoreMustIncludeAdditionalItems covers restore must-include edge cases beyond the
// basic filter-bypass cases in TestRestoreActionAdditionalItems.
func TestRestoreMustIncludeAdditionalItems(t *testing.T) {
	t.Run("must-include annotation is stripped from the restored item", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.Pods())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						annotations["keep-me"] = "yes"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{UpdatedItem: item}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)

		got, err := h.DynamicClient.Resource(test.Pods().GVR()).Namespace("ns-1").Get(t.Context(), "pod-1", metav1.GetOptions{})
		require.NoError(t, err)
		annotations := got.GetAnnotations()
		assert.NotContains(t, annotations, velerov1api.MustIncludeAdditionalItemRestoreAnnotation)
		assert.Equal(t, "yes", annotations["keep-me"])
	})

	t.Run("non-true must-include annotation is stripped without bypassing filters", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.Pods())
		h.AddItems(t, test.PVs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().IncludedResources("pods").Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "True"
						annotations["keep-me"] = "yes"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)
		assertAPIContents(t, h, map[*test.APIResource][]string{
			test.Pods(): {"ns-1/pod-1"},
			test.PVs():  nil,
		})

		got, err := h.DynamicClient.Resource(test.Pods().GVR()).Namespace("ns-1").Get(t.Context(), "pod-1", metav1.GetOptions{})
		require.NoError(t, err)
		annotations := got.GetAnnotations()
		assert.NotContains(t, annotations, velerov1api.MustIncludeAdditionalItemRestoreAnnotation)
		assert.Equal(t, "yes", annotations["keep-me"])
	})

	t.Run("SkipRestore supersedes must-include annotation and skips additional items", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.Pods())
		h.AddItems(t, test.PVs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().IncludedResources("pods").Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							SkipRestore: true,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)
		assertAPIContents(t, h, map[*test.APIResource][]string{
			test.Pods(): nil,
			test.PVs():  nil,
		})
	})

	t.Run("must-include does not restore additional items missing from the backup tarball", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.Pods())
		h.AddItems(t, test.PVs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().IncludedResources("pods").Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-missing"},
							},
						}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, errs)
		assertNonEmptyResults(t, "warning", warnings)
		assertAPIContents(t, h, map[*test.APIResource][]string{
			test.Pods(): {"ns-1/pod-1"},
			test.PVs():  nil,
		})
	})

	t.Run("transitive must-include requires each RIA level to re-set the annotation", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.Pods())
		h.AddItems(t, test.PVs())
		h.AddItems(t, test.PVCs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().IncludedResources("pods").Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-2", "pvc-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				// Parent pod RIA force-includes the excluded PV.
				&pluggableAction{
					selector: velero.ResourceSelector{IncludedResources: []string{"pods"}},
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
				// Child PV RIA also re-sets the annotation to force-include an excluded PVC.
				&pluggableAction{
					selector: velero.ResourceSelector{IncludedResources: []string{"persistentvolumes"}},
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumeClaims, Namespace: "ns-2", Name: "pvc-1"},
							},
						}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)
		assertAPIContents(t, h, map[*test.APIResource][]string{
			test.Pods(): {"ns-1/pod-1"},
			test.PVs():  {"/pv-1"},
			test.PVCs(): {"ns-2/pvc-1"},
		})
	})

	t.Run("without re-annotating, transitive additional items still respect filters", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.Pods())
		h.AddItems(t, test.PVs())
		h.AddItems(t, test.PVCs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().IncludedResources("pods").Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").Result()).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-2", "pvc-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				&pluggableAction{
					selector: velero.ResourceSelector{IncludedResources: []string{"pods"}},
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumes, Name: "pv-1"},
							},
						}, nil
					},
				},
				// Child PV RIA returns an additional PVC but does NOT set must-include.
				&pluggableAction{
					selector: velero.ResourceSelector{IncludedResources: []string{"persistentvolumes"}},
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: input.Item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.PersistentVolumeClaims, Namespace: "ns-2", Name: "pvc-1"},
							},
						}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)
		assertAPIContents(t, h, map[*test.APIResource][]string{
			test.Pods(): {"ns-1/pod-1"},
			test.PVs():  {"/pv-1"},
			test.PVCs(): nil,
		})
	})

	t.Run("VS must-include restores excluded VolumeSnapshotContent additional item", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.VolumeSnapshots())
		h.AddItems(t, test.VolumeSnapshotContents())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().IncludedResources("volumesnapshots.snapshot.storage.k8s.io").IncludeClusterResources(true).Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("volumesnapshots.snapshot.storage.k8s.io", builder.ForVolumeSnapshot("ns-1", "vs-1").Result()).
				AddItems("volumesnapshotcontents.snapshot.storage.k8s.io", builder.ForVolumeSnapshotContent("vsc-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				&pluggableAction{
					selector: velero.ResourceSelector{IncludedResources: []string{"volumesnapshots.snapshot.storage.k8s.io"}},
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.MustIncludeAdditionalItemRestoreAnnotation] = "true"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{
							UpdatedItem: item,
							AdditionalItems: []velero.ResourceIdentifier{
								{GroupResource: kuberesource.VolumeSnapshotContents, Name: "vsc-1"},
							},
						}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)
		assertAPIContents(t, h, map[*test.APIResource][]string{
			test.VolumeSnapshots():        {"ns-1/vs-1"},
			test.VolumeSnapshotContents(): {"/vsc-1"},
		})
	})
}

// TestRestoreInplaceSelectedNodeCarrierAnnotation verifies the engine translates the
// Velero-internal in-place restore carrier annotation into the Kubernetes selected-node
// annotation after all RestoreItemActions have run, and always strips the carrier.
func TestRestoreInplaceSelectedNodeCarrierAnnotation(t *testing.T) {
	t.Run("carrier annotation is translated to selected-node and stripped", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				// Simulates the PVC CSI RIA setting the carrier during an in-place restore.
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.InplaceRestoreSelectedNodeAnnotation] = "node-1"
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{UpdatedItem: item}, nil
					},
				},
				// The real generic PVC RIA (velero.io/pvc), which unconditionally strips the
				// Kubernetes selected-node annotation. Running it after the carrier-setting
				// action proves the carrier survives the real strip regardless of action order.
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						return riav1.NewPVCAction(
							h.log,
							nil,
						).Execute(input)
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)

		got, err := h.DynamicClient.Resource(test.PVCs().GVR()).Namespace("ns-1").Get(t.Context(), "pvc-1", metav1.GetOptions{})
		require.NoError(t, err)
		annotations := got.GetAnnotations()
		assert.Equal(t, "node-1", annotations["volume.kubernetes.io/selected-node"])
		assert.NotContains(t, annotations, velerov1api.InplaceRestoreSelectedNodeAnnotation)
	})

	t.Run("empty carrier annotation is stripped without setting selected-node", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						if annotations == nil {
							annotations = map[string]string{}
						}
						annotations[velerov1api.InplaceRestoreSelectedNodeAnnotation] = ""
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{UpdatedItem: item}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)

		got, err := h.DynamicClient.Resource(test.PVCs().GVR()).Namespace("ns-1").Get(t.Context(), "pvc-1", metav1.GetOptions{})
		require.NoError(t, err)
		annotations := got.GetAnnotations()
		assert.NotContains(t, annotations, "volume.kubernetes.io/selected-node")
		assert.NotContains(t, annotations, velerov1api.InplaceRestoreSelectedNodeAnnotation)
	})

	t.Run("no carrier annotation leaves selected-node stripped (PVC-absent fallback)", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").
					ObjectMeta(builder.WithAnnotations("volume.kubernetes.io/selected-node", "stale-node")).Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			[]riav2.RestoreItemAction{
				// Simulates the generic PVC RIA stripping the annotation; no action sets the
				// carrier (as when the target PVC does not exist and Velero falls back to
				// provisioning a new PVC).
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						annotations := item.GetAnnotations()
						delete(annotations, "volume.kubernetes.io/selected-node")
						item.SetAnnotations(annotations)
						return &velero.RestoreItemActionExecuteOutput{UpdatedItem: item}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)

		got, err := h.DynamicClient.Resource(test.PVCs().GVR()).Namespace("ns-1").Get(t.Context(), "pvc-1", metav1.GetOptions{})
		require.NoError(t, err)
		assert.NotContains(t, got.GetAnnotations(), "volume.kubernetes.io/selected-node")
	})

	t.Run("carrier annotation baked into backup metadata is not trusted when no action sets it", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())

		data := &Request{
			Log:     h.log,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").
					ObjectMeta(builder.WithAnnotations(velerov1api.InplaceRestoreSelectedNodeAnnotation, "stale-node")).Result()).
				Done(),
		}
		warnings, errs := h.restorer.Restore(
			data,
			// No action sets the carrier during this restore (as in the PVC-absent fallback
			// path where a new PVC is dynamically provisioned), so the carrier from the
			// backup metadata must be stripped and never translated into selected-node.
			[]riav2.RestoreItemAction{
				&pluggableAction{
					executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
						item := input.Item.(*unstructured.Unstructured)
						// The stale carrier from the backup must already be gone before
						// RestoreItemActions execute.
						assert.NotContains(t, item.GetAnnotations(), velerov1api.InplaceRestoreSelectedNodeAnnotation)
						return &velero.RestoreItemActionExecuteOutput{UpdatedItem: item}, nil
					},
				},
			},
			nil,
		)

		assertEmptyResults(t, warnings, errs)

		got, err := h.DynamicClient.Resource(test.PVCs().GVR()).Namespace("ns-1").Get(t.Context(), "pvc-1", metav1.GetOptions{})
		require.NoError(t, err)
		annotations := got.GetAnnotations()
		assert.NotContains(t, annotations, "volume.kubernetes.io/selected-node")
		assert.NotContains(t, annotations, velerov1api.InplaceRestoreSelectedNodeAnnotation)
	})
}

// TestShouldRestore runs the ShouldRestore function for various permutations of
// existing/nonexisting/being-deleted PVs, PVCs, and namespaces, and verifies the
// result/error matches expectations.
func TestShouldRestore(t *testing.T) {
	tests := []struct {
		name         string
		pvName       string
		apiResources []*test.APIResource
		namespaces   []*corev1api.Namespace
		want         bool
		wantErr      error
	}{
		{
			name:   "when PV is not found, result is true",
			pvName: "pv-1",
			want:   true,
		},
		{
			name:   "when PV is found and has Phase=Released, result is false",
			pvName: "pv-1",
			apiResources: []*test.APIResource{
				test.PVs(&corev1api.PersistentVolume{
					TypeMeta: metav1.TypeMeta{
						APIVersion: "v1",
						Kind:       "PersistentVolume",
					},
					ObjectMeta: metav1.ObjectMeta{
						Name: "pv-1",
					},
					Status: corev1api.PersistentVolumeStatus{
						Phase: corev1api.VolumeReleased,
					},
				}),
			},
			want: false,
		},
		{
			name:   "when PV is found and has associated PVC and namespace that aren't deleting, result is false",
			pvName: "pv-1",
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").ClaimRef("ns-1", "pvc-1").Result(),
				),
				test.PVCs(builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result()),
			},
			namespaces: []*corev1api.Namespace{builder.ForNamespace("ns-1").Result()},
			want:       false,
		},
		{
			name:   "when PV is found and has associated PVC that is deleting, result is false + timeout error",
			pvName: "pv-1",
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").ClaimRef("ns-1", "pvc-1").Result(),
				),
				test.PVCs(
					builder.ForPersistentVolumeClaim("ns-1", "pvc-1").ObjectMeta(builder.WithDeletionTimestamp(time.Now())).Result(),
				),
			},
			want:    false,
			wantErr: errors.New("context deadline exceeded"),
		},
		{
			name:   "when PV is found, has associated PVC that's not deleting, has associated NS that is terminating, result is false + timeout error",
			pvName: "pv-1",
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").ClaimRef("ns-1", "pvc-1").Result(),
				),
				test.PVCs(builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result()),
			},
			namespaces: []*corev1api.Namespace{
				builder.ForNamespace("ns-1").Phase(corev1api.NamespaceTerminating).Result(),
			},
			want:    false,
			wantErr: errors.New("context deadline exceeded"),
		},
		{
			name:   "when PV is found, has associated PVC that's not deleting, has associated NS that has deletion timestamp, result is false + timeout error",
			pvName: "pv-1",
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").ClaimRef("ns-1", "pvc-1").Result(),
				),
				test.PVCs(builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result()),
			},
			namespaces: []*corev1api.Namespace{
				builder.ForNamespace("ns-1").ObjectMeta(builder.WithDeletionTimestamp(time.Now())).Result(),
			},
			want:    false,
			wantErr: errors.New("context deadline exceeded"),
		},
		{
			name:   "when PV is found, associated PVC is not found, result is false + timeout error",
			pvName: "pv-1",
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").ClaimRef("ns-1", "pvc-1").Result(),
				),
			},
			want:    false,
			wantErr: errors.New("context deadline exceeded"),
		},
		{
			name:   "when PV is found, has associated PVC, associated namespace not found, result is false + timeout error",
			pvName: "pv-1",
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").ClaimRef("ns-1", "pvc-1").Result(),
				),
				test.PVCs(builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result()),
			},
			want:    false,
			wantErr: errors.New("context deadline exceeded"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			ctx := &restoreContext{
				log:                           h.log,
				dynamicFactory:                client.NewDynamicFactory(h.DynamicClient),
				namespaceClient:               h.KubeClient.CoreV1().Namespaces(),
				resourceTerminatingTimeout:    time.Millisecond,
				resourceDeletionStatusTracker: kube.NewResourceDeletionStatusTracker(),
			}

			for _, resource := range tc.apiResources {
				h.AddItems(t, resource)
			}

			for _, ns := range tc.namespaces {
				_, err := ctx.namespaceClient.Create(t.Context(), ns, metav1.CreateOptions{})
				require.NoError(t, err)
			}

			pvClient, err := ctx.dynamicFactory.ClientForGroupVersionResource(
				schema.GroupVersion{Group: "", Version: "v1"},
				metav1.APIResource{Name: "persistentvolumes"},
				"",
			)
			require.NoError(t, err)

			res, err := ctx.shouldRestore(tc.pvName, pvClient)
			assert.Equal(t, tc.want, res)
			if tc.wantErr != nil {
				if assert.Error(t, err, "expected a non-nil error") {
					assert.EqualError(t, err, tc.wantErr.Error())
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func assertRestoredItems(t *testing.T, h *harness, want []*test.APIResource) {
	t.Helper()

	for _, resource := range want {
		resourceClient := h.DynamicClient.Resource(resource.GVR())
		for _, item := range resource.Items {
			var client dynamic.ResourceInterface
			if item.GetNamespace() != "" {
				client = resourceClient.Namespace(item.GetNamespace())
			} else {
				client = resourceClient
			}

			res, err := client.Get(t.Context(), item.GetName(), metav1.GetOptions{})
			if !assert.NoError(t, err) { //nolint:testifylint // require is inappropriate
				continue
			}

			itemJSON, err := json.Marshal(item)
			if !assert.NoError(t, err) { //nolint:testifylint // require is inappropriate
				continue
			}

			t.Logf("%v", string(itemJSON))

			u := make(map[string]any)
			if !assert.NoError(t, json.Unmarshal(itemJSON, &u)) { //nolint:testifylint // require is inappropriate
				continue
			}
			want := &unstructured.Unstructured{Object: u}

			// These fields get non-nil zero values in the unstructured objects if they're
			// empty in the structured objects. Remove them to make comparison easier.
			unstructured.RemoveNestedField(want.Object, "metadata", "creationTimestamp")
			unstructured.RemoveNestedField(want.Object, "status")
			unstructured.RemoveNestedField(res.Object, "status")

			assert.Equal(t, want, res)
		}
	}
}

// volumeSnapshotterGetter is a simple implementation of the VolumeSnapshotterGetter
// interface that returns vsv1.VolumeSnapshotters from a map if they exist.
type volumeSnapshotterGetter map[string]vsv1.VolumeSnapshotter

func (vsg volumeSnapshotterGetter) GetVolumeSnapshotter(name string) (vsv1.VolumeSnapshotter, error) {
	snapshotter, ok := vsg[name]
	if !ok {
		return nil, errors.New("volume snapshotter not found")
	}

	return snapshotter, nil
}

// volumeSnapshotter is a test fake for the vsv1.VolumeSnapshotter interface
type volumeSnapshotter struct {
	// a map from snapshotID to volumeID
	snapshotVolumes map[string]string

	// a map from volumeID to new pv name
	pvName map[string]string
}

// Init is a no-op.
func (vs *volumeSnapshotter) Init(config map[string]string) error {
	return nil
}

// CreateVolumeFromSnapshot looks up the specified snapshotID in the snapshotVolumes
// map and returns the corresponding volumeID if it exists, or an error otherwise.
func (vs *volumeSnapshotter) CreateVolumeFromSnapshot(snapshotID, volumeType, volumeAZ string, iops *int64) (volumeID string, err error) {
	volumeID, ok := vs.snapshotVolumes[snapshotID]
	if !ok {
		return "", errors.New("snapshot not found")
	}

	return volumeID, nil
}

// SetVolumeID sets the persistent volume's spec.awsElasticBlockStore.volumeID field
// with the provided volumeID.
func (vs *volumeSnapshotter) SetVolumeID(pv runtime.Unstructured, volumeID string) (runtime.Unstructured, error) {
	unstructured.SetNestedField(pv.UnstructuredContent(), volumeID, "spec", "awsElasticBlockStore", "volumeID")

	newPVName, ok := vs.pvName[volumeID]
	if !ok {
		return pv, nil
	}

	unstructured.SetNestedField(pv.UnstructuredContent(), newPVName, "metadata", "name")
	return pv, nil
}

// GetVolumeID panics because it's not expected to be used for restores.
func (*volumeSnapshotter) GetVolumeID(pv runtime.Unstructured) (string, error) {
	panic("GetVolumeID should not be used for restores")
}

// CreateSnapshot panics because it's not expected to be used for restores.
func (*volumeSnapshotter) CreateSnapshot(volumeID, volumeAZ string, tags map[string]string) (snapshotID string, err error) {
	panic("CreateSnapshot should not be used for restores")
}

// GetVolumeInfo panics because it's not expected to be used for restores.
func (*volumeSnapshotter) GetVolumeInfo(volumeID, volumeAZ string) (string, *int64, error) {
	panic("GetVolumeInfo should not be used for restores")
}

// DeleteSnapshot panics because it's not expected to be used for restores.
func (*volumeSnapshotter) DeleteSnapshot(snapshotID string) error {
	panic("DeleteSnapshot should not be used for backups")
}

// TestRestorePersistentVolumes runs restores for persistent volumes and verifies that
// they are restored as expected, including restoring volumes from snapshots when expected.
// Verification is done by looking at the contents of the API and the metadata/spec/status of
// the items in the API.
func TestRestorePersistentVolumes(t *testing.T) {
	testPVCName := "testPVC"
	tests := []struct {
		name                    string
		restore                 *velerov1api.Restore
		backup                  *velerov1api.Backup
		tarball                 io.Reader
		apiResources            []*test.APIResource
		volumeSnapshots         []*volume.Snapshot
		volumeSnapshotLocations []*velerov1api.VolumeSnapshotLocation
		volumeSnapshotterGetter volumeSnapshotterGetter
		csiVolumeSnapshots      []*snapshotv1api.VolumeSnapshot
		dataUploadResult        *corev1api.ConfigMap
		want                    []*test.APIResource
		wantError               bool
		wantWarning             bool
		csiFeatureVerifierErr   string
	}{
		{
			name:    "when a PV with a reclaim policy of delete has no snapshot and does not exist in-cluster, it does not get restored, and its PVC gets reset for dynamic provisioning",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).ClaimRef("ns-1", "pvc-1").Result(),
				).
				AddItems("persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("ns-1", "pvc-1").
						VolumeName("pv-1").
						ObjectMeta(
							builder.WithAnnotations("pv.kubernetes.io/bind-completed", "true", "pv.kubernetes.io/bound-by-controller", "true", "foo", "bar"),
						).
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			want: []*test.APIResource{
				test.PVs(),
				test.PVCs(
					builder.ForPersistentVolumeClaim("ns-1", "pvc-1").
						ObjectMeta(
							builder.WithAnnotations("foo", "bar"),
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a reclaim policy of retain has no snapshot and does not exist in-cluster, it gets restored, with its claim ref",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).ClaimRef("ns-1", "pvc-1").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						ClaimRef("ns-1", "pvc-1").
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a reclaim policy of delete has a snapshot and does not exist in-cluster, the snapshot and PV are restored",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).AWSEBSVolumeID("old-volume").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "pv-1",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-volume"},
				},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).
						AWSEBSVolumeID("new-volume").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a reclaim policy of retain has a snapshot and does not exist in-cluster, the snapshot and PV are restored",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("old-volume").
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "pv-1",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-volume"},
				},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("new-volume").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a reclaim policy of delete has a snapshot and exists in-cluster, neither the snapshot nor the PV are restored",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).
						AWSEBSVolumeID("old-volume").
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).
						AWSEBSVolumeID("old-volume").
						Result(),
				),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "pv-1",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				// the volume snapshotter fake is not configured with any snapshotID -> volumeID
				// mappings as a way to verify that the snapshot is not restored, since if it were
				// restored, we'd get an error of "snapshot not found".
				"provider-1": &volumeSnapshotter{},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimDelete).
						AWSEBSVolumeID("old-volume").
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a reclaim policy of retain has a snapshot and exists in-cluster, neither the snapshot nor the PV are restored",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("old-volume").
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("old-volume").
						Result(),
				),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "pv-1",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				// the volume snapshotter fake is not configured with any snapshotID -> volumeID
				// mappings as a way to verify that the snapshot is not restored, since if it were
				// restored, we'd get an error of "snapshot not found".
				"provider-1": &volumeSnapshotter{},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("old-volume").
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a snapshot is used by a PVC in a namespace that's being remapped, and the original PV exists in-cluster, the PV is renamed",
			restore: defaultRestore().NamespaceMappings("source-ns", "target-ns").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems(
					"persistentvolumes",
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
				).
				AddItems(
					"persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("source-ns", "pvc-1").VolumeName("source-pv").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
				),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "source-pv",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-volume"},
				},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
					builder.ForPersistentVolume("renamed-source-pv").
						ObjectMeta(
							builder.WithAnnotations("velero.io/original-pv-name", "source-pv"),
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
							// the namespace for this PV's claimRef should be the one that the PVC was remapped into.
						).ClaimRef("target-ns", "pvc-1").
						AWSEBSVolumeID("new-volume").
						Result(),
				),
				test.PVCs(
					builder.ForPersistentVolumeClaim("target-ns", "pvc-1").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						VolumeName("renamed-source-pv").
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a snapshot is used by a PVC in a namespace that's being remapped, and the original PV does not exist in-cluster, the PV is not renamed",
			restore: defaultRestore().NamespaceMappings("source-ns", "target-ns").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems(
					"persistentvolumes",
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
				).
				AddItems(
					"persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("source-ns", "pvc-1").VolumeName("source-pv").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "source-pv",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-volume"},
				},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						ClaimRef("target-ns", "pvc-1").
						AWSEBSVolumeID("new-volume").
						Result(),
				),
				test.PVCs(
					builder.ForPersistentVolumeClaim("target-ns", "pvc-1").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						VolumeName("source-pv").
						Result(),
				),
			},
		},
		{
			name:    "when a PV without a snapshot is used by a PVC in a namespace that's being remapped, and the original PV exists in-cluster, the PV is not replaced and there is a restore warning",
			restore: defaultRestore().NamespaceMappings("source-ns", "target-ns").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems(
					"persistentvolumes",
					builder.ForPersistentVolume("source-pv").
						//ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("source-volume").
						ClaimRef("source-ns", "pvc-1").
						Result(),
				).
				AddItems(
					"persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("source-ns", "pvc-1").VolumeName("source-pv").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").
						//ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("source-volume").
						ClaimRef("source-ns", "pvc-1").
						Result(),
				),
				test.PVCs(),
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").
						AWSEBSVolumeID("source-volume").
						ClaimRef("source-ns", "pvc-1").
						Result(),
				),
				test.PVCs(
					builder.ForPersistentVolumeClaim("target-ns", "pvc-1").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						VolumeName("source-pv").
						Result(),
				),
			},
			wantWarning: true,
		},
		{
			name:    "when a PV without a snapshot is used by a PVC in a namespace that's being remapped, and the original PV does not exist in-cluster, the PV is not renamed",
			restore: defaultRestore().NamespaceMappings("source-ns", "target-ns").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems(
					"persistentvolumes",
					builder.ForPersistentVolume("source-pv").
						AWSEBSVolumeID("source-volume").
						ClaimRef("source-ns", "pvc-1").
						Result(),
				).
				AddItems(
					"persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("source-ns", "pvc-1").VolumeName("source-pv").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").
						//ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						// the namespace for this PV's claimRef should be the one that the PVC was remapped into.
						ClaimRef("target-ns", "pvc-1").
						AWSEBSVolumeID("source-volume").
						Result(),
				),
				test.PVCs(
					builder.ForPersistentVolumeClaim("target-ns", "pvc-1").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						VolumeName("source-pv").
						Result(),
				),
			},
		},
		{
			name:    "when a PV is renamed and the original PV does not exist in-cluster, the PV should be renamed",
			restore: defaultRestore().NamespaceMappings("source-ns", "target-ns").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems(
					"persistentvolumes",
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
				).
				AddItems(
					"persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("source-ns", "pvc-1").VolumeName("source-pv").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "source-pv",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-pvname"},
					pvName:          map[string]string{"new-pvname": "new-pvname"},
				},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("new-pvname").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
							builder.WithAnnotations("velero.io/original-pv-name", "source-pv"),
						).
						ClaimRef("target-ns", "pvc-1").
						AWSEBSVolumeID("new-pvname").
						Result(),
				),
				test.PVCs(
					builder.ForPersistentVolumeClaim("target-ns", "pvc-1").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						VolumeName("new-pvname").
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a reclaim policy of retain has a snapshot and exists in-cluster, neither the snapshot nor the PV are restored",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("old-volume").
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("old-volume").
						Result(),
				),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "pv-1",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: velerov1api.DefaultNamespace,
						Name:      "default",
					},
					Spec: velerov1api.VolumeSnapshotLocationSpec{
						Provider: "provider-1",
					},
				},
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				// the volume snapshotter fake is not configured with any snapshotID -> volumeID
				// mappings as a way to verify that the snapshot is not restored, since if it were
				// restored, we'd get an error of "snapshot not found".
				"provider-1": &volumeSnapshotter{},
			},

			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						AWSEBSVolumeID("old-volume").
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a snapshot is used by a PVC in a namespace that's being remapped, and the original PV exists in-cluster, the PV is renamed by volumesnapshotter",
			restore: defaultRestore().NamespaceMappings("source-ns", "target-ns").Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems(
					"persistentvolumes",
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
				).
				AddItems(
					"persistentvolumeclaims",
					builder.ForPersistentVolumeClaim("source-ns", "pvc-1").VolumeName("source-pv").Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
				),
				test.PVCs(),
			},
			volumeSnapshots: []*volume.Snapshot{
				{
					Spec: volume.SnapshotSpec{
						BackupName:           "backup-1",
						Location:             "default",
						PersistentVolumeName: "source-pv",
					},
					Status: volume.SnapshotStatus{
						Phase:              volume.SnapshotPhaseCompleted,
						ProviderSnapshotID: "snapshot-1",
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-volume"},
					pvName:          map[string]string{"new-volume": "volumesnapshotter-renamed-source-pv"},
				},
			},
			want: []*test.APIResource{
				test.PVs(
					builder.ForPersistentVolume("source-pv").AWSEBSVolumeID("source-volume").ClaimRef("source-ns", "pvc-1").Result(),
					builder.ForPersistentVolume("volumesnapshotter-renamed-source-pv").
						ObjectMeta(
							builder.WithAnnotations("velero.io/original-pv-name", "source-pv"),
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						ClaimRef("target-ns", "pvc-1").
						AWSEBSVolumeID("new-volume").
						Result(),
				),
				test.PVCs(
					builder.ForPersistentVolumeClaim("target-ns", "pvc-1").
						ObjectMeta(
							builder.WithLabels("velero.io/backup-name", "backup-1", "velero.io/restore-name", "restore-1"),
						).
						VolumeName("volumesnapshotter-renamed-source-pv").
						Result(),
				),
			},
		},
		{
			name:    "when a PV with a reclaim policy of retain has a CSI VolumeSnapshot and does not exist in-cluster, the PV is not restored",
			restore: defaultRestore().Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						ClaimRef("velero", testPVCName).
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
			},
			csiVolumeSnapshots: []*snapshotv1api.VolumeSnapshot{
				{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "velero",
						Name:      "test",
					},
					Spec: snapshotv1api.VolumeSnapshotSpec{
						Source: snapshotv1api.VolumeSnapshotSource{
							PersistentVolumeClaimName: &testPVCName,
						},
					},
				},
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-volume"},
				},
			},
			want: []*test.APIResource{},
		},
		{
			name:    "when a PV with a reclaim policy of retain has a DataUpload result CM and does not exist in-cluster, the PV is not restored",
			restore: defaultRestore().ObjectMeta(builder.WithUID("fakeUID")).Result(),
			backup:  defaultBackup().Result(),
			tarball: test.NewTarWriter(t).
				AddItems("persistentvolumes",
					builder.ForPersistentVolume("pv-1").
						ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).
						ClaimRef("velero", testPVCName).
						Result(),
				).
				Done(),
			apiResources: []*test.APIResource{
				test.PVs(),
				test.PVCs(),
				test.ConfigMaps(),
			},
			volumeSnapshotLocations: []*velerov1api.VolumeSnapshotLocation{
				builder.ForVolumeSnapshotLocation(velerov1api.DefaultNamespace, "default").Provider("provider-1").Result(),
			},
			volumeSnapshotterGetter: map[string]vsv1.VolumeSnapshotter{
				"provider-1": &volumeSnapshotter{
					snapshotVolumes: map[string]string{"snapshot-1": "new-volume"},
				},
			},
			dataUploadResult: builder.ForConfigMap("velero", "test").ObjectMeta(builder.WithLabelsMap(map[string]string{
				velerov1api.RestoreUIDLabel:       "fakeUID",
				velerov1api.PVCNamespaceNameLabel: "velero.testPVC",
				velerov1api.ResourceUsageLabel:    string(velerov1api.VeleroResourceUsageDataUploadResult),
			})).Result(),
			want: []*test.APIResource{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.restorer.resourcePriorities = types.Priorities{HighPriorities: []string{"persistentvolumes", "persistentvolumeclaims"}}
			h.restorer.pvRenamer = func(oldName string) (string, error) {
				renamed := "renamed-" + oldName
				return renamed, nil
			}

			// set up the VolumeSnapshotLocation client and add test data to it
			for _, vsl := range tc.volumeSnapshotLocations {
				require.NoError(t, h.restorer.kbClient.Create(t.Context(), vsl))
			}

			if tc.dataUploadResult != nil {
				require.NoError(t, h.restorer.kbClient.Create(t.Context(), tc.dataUploadResult))
			}

			for _, r := range tc.apiResources {
				h.AddItems(t, r)
			}

			// Collect the IDs of all of the wanted resources so we can ensure the
			// exact set exists in the API after restore.
			wantIDs := make(map[*test.APIResource][]string)
			for i, resource := range tc.want {
				wantIDs[tc.want[i]] = []string{}

				for _, item := range resource.Items {
					wantIDs[tc.want[i]] = append(wantIDs[tc.want[i]], fmt.Sprintf("%s/%s", item.GetNamespace(), item.GetName()))
				}
			}

			data := &Request{
				Log:                      h.log,
				Restore:                  tc.restore,
				Backup:                   tc.backup,
				VolumeSnapshots:          tc.volumeSnapshots,
				BackupReader:             tc.tarball,
				CSIVolumeSnapshots:       tc.csiVolumeSnapshots,
				RestoreVolumeInfoTracker: volume.NewRestoreVolInfoTracker(tc.restore, h.log, test.NewFakeControllerRuntimeClient(t)),
			}
			warnings, errs := h.restorer.Restore(
				data,
				nil, // restoreItemActions
				tc.volumeSnapshotterGetter,
			)

			if tc.wantWarning {
				assertNonEmptyResults(t, "warning", warnings)
			} else {
				assertEmptyResults(t, warnings)
			}
			if tc.wantError {
				assertNonEmptyResults(t, "error", errs)
			} else {
				assertEmptyResults(t, errs)
			}
			assertAPIContents(t, h, wantIDs)
			assertRestoredItems(t, h, tc.want)
		})
	}
}

type fakePodVolumeRestorerFactory struct {
	restorer *uploadermocks.Restorer
}

func (f *fakePodVolumeRestorerFactory) NewRestorer(context.Context, *velerov1api.Restore) (podvolume.Restorer, error) {
	return f.restorer, nil
}

// TestRestoreWithPodVolume verifies that a call to RestorePodVolumes was made as and when
// expected for the given pods by using a mock for the pod volume restorer.
func TestRestoreWithPodVolume(t *testing.T) {
	tests := []struct {
		name                        string
		restore                     *velerov1api.Restore
		backup                      *velerov1api.Backup
		apiResources                []*test.APIResource
		podVolumeBackups            []*velerov1api.PodVolumeBackup
		podWithPVBs, podWithoutPVBs []*corev1api.Pod
		want                        map[*test.APIResource][]string
	}{
		{
			name:         "a pod that exists in given backup and contains associated PVBs should have RestorePodVolumes called",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			apiResources: []*test.APIResource{test.Pods()},
			podVolumeBackups: []*velerov1api.PodVolumeBackup{
				builder.ForPodVolumeBackup("velero", "pvb-1").PodName("pod-1").SnapshotID("foo").Result(),
				builder.ForPodVolumeBackup("velero", "pvb-2").PodName("pod-2").PodNamespace("ns-1").SnapshotID("foo").Result(),
				builder.ForPodVolumeBackup("velero", "pvb-3").PodName("pod-4").PodNamespace("ns-2").SnapshotID("foo").Result(),
			},
			podWithPVBs: []*corev1api.Pod{
				builder.ForPod("ns-1", "pod-2").
					Result(),
				builder.ForPod("ns-2", "pod-4").
					Result(),
			},
			podWithoutPVBs: []*corev1api.Pod{
				builder.ForPod("ns-2", "pod-3").
					Result(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-2", "ns-2/pod-3", "ns-2/pod-4"},
			},
		},
		{
			name:         "a pod that exists in given backup but does not contain associated PVBs should not have should have RestorePodVolumes called",
			restore:      defaultRestore().Result(),
			backup:       defaultBackup().Result(),
			apiResources: []*test.APIResource{test.Pods()},
			podVolumeBackups: []*velerov1api.PodVolumeBackup{
				builder.ForPodVolumeBackup("velero", "pvb-1").PodName("pod-1").Result(),
				builder.ForPodVolumeBackup("velero", "pvb-2").PodName("pod-2").Result(),
			},
			podWithPVBs: []*corev1api.Pod{},
			podWithoutPVBs: []*corev1api.Pod{
				builder.ForPod("ns-1", "pod-3").
					Result(),
				builder.ForPod("ns-2", "pod-4").
					Result(),
			},
			want: map[*test.APIResource][]string{
				test.Pods(): {"ns-1/pod-3", "ns-2/pod-4"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			restorer := new(uploadermocks.Restorer)
			defer restorer.AssertExpectations(t)
			h.restorer.podVolumeRestorerFactory = &fakePodVolumeRestorerFactory{
				restorer: restorer,
			}

			// needed only to indicate resource types that can be restored, in this case, pods
			for _, resource := range tc.apiResources {
				h.AddItems(t, resource)
			}

			tarball := test.NewTarWriter(t)

			// these backed up pods don't have any PVBs associated with them, so a call to RestorePodVolumes is not expected to be made for them
			for _, pod := range tc.podWithoutPVBs {
				tarball.AddItems("pods", pod)
			}

			// these backed up pods have PVBs associated with them, so a call to RestorePodVolumes will be made for each of them
			for _, pod := range tc.podWithPVBs {
				tarball.AddItems("pods", pod)

				// the restore process adds these labels before restoring, so we must add them here too otherwise they won't match
				pod.Labels = map[string]string{"velero.io/backup-name": tc.backup.Name, "velero.io/restore-name": tc.restore.Name}
				expectedArgs := podvolume.RestoreData{
					Restore:          tc.restore,
					Pod:              pod,
					PodVolumeBackups: tc.podVolumeBackups,
					SourceNamespace:  pod.Namespace,
					BackupLocation:   "",
				}
				restorer.
					On("RestorePodVolumes", expectedArgs, mock.Anything).
					Return(nil)
			}

			data := &Request{
				Log:              h.log,
				Restore:          tc.restore,
				Backup:           tc.backup,
				PodVolumeBackups: tc.podVolumeBackups,
				BackupReader:     tarball.Done(),
			}

			warnings, errs := h.restorer.Restore(
				data,
				nil, // restoreItemActions
				nil, // volume snapshotter getter
			)

			assertEmptyResults(t, warnings, errs)
			assertAPIContents(t, h, tc.want)
		})
	}
}

// TestRestoreInplaceExistingPodWithPodVolumeBackups verifies that an in-place
// restore reports an error when the backed-up pod has PodVolumeBackups to
// restore but already exists in the cluster: the PodVolumeRestores are never
// created for an existing pod, so the volume data restore must not be skipped
// silently. A regular restore keeps the plain "already exists" warning.
func TestRestoreInplaceExistingPodWithPodVolumeBackups(t *testing.T) {
	pvbs := []*velerov1api.PodVolumeBackup{
		builder.ForPodVolumeBackup("velero", "pvb-1").PodName("pod-1").PodNamespace("ns-1").Volume("data").SnapshotID("foo").Result(),
	}
	backedUpPod := builder.ForPod("ns-1", "pod-1").
		Volumes(builder.ForVolume("data").PersistentVolumeClaimSource("pvc-1").Result()).
		Result()
	existingPod := backedUpPod.DeepCopy()
	existingPod.Spec.NodeName = "node-1"

	tests := []struct {
		name         string
		restore      *velerov1api.Restore
		pvbs         []*velerov1api.PodVolumeBackup
		wantErrs     bool
		wantWarnings bool
		wantPVBSkip  bool
	}{
		{
			name:     "in-place restore with an existing pod consuming the backed-up volumes fails the pre-flight check",
			restore:  defaultRestore().ExistingVolumeDataPolicy(string(velerov1api.VolumeDataPolicyTypeFull)).Result(),
			pvbs:     pvbs,
			wantErrs: true,
		},
		{
			name:     "in-place restore with existingResourcePolicy=update and an existing pod still fails the pre-flight check",
			restore:  defaultRestore().ExistingVolumeDataPolicy(string(velerov1api.VolumeDataPolicyTypeFull)).ExistingResourcePolicy(string(velerov1api.ResourcePolicyTypeUpdate)).Result(),
			pvbs:     pvbs,
			wantErrs: true,
		},
		{
			name:         "in-place restore with an existing pod without PodVolumeBackups only warns",
			restore:      defaultRestore().ExistingVolumeDataPolicy(string(velerov1api.VolumeDataPolicyTypeIncremental)).Result(),
			pvbs:         nil,
			wantWarnings: true,
		},
		{
			name:         "regular restore with an existing pod warns that the PodVolumeBackups are not restored",
			restore:      defaultRestore().Result(),
			pvbs:         pvbs,
			wantWarnings: true,
			wantPVBSkip:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			restorer := new(uploadermocks.Restorer)
			defer restorer.AssertExpectations(t)
			h.restorer.podVolumeRestorerFactory = &fakePodVolumeRestorerFactory{restorer: restorer}

			h.AddItems(t, test.Pods(existingPod))

			tarball := test.NewTarWriter(t)
			tarball.AddItems("pods", backedUpPod)

			warnings, errs := h.restorer.Restore(
				&Request{
					Log:              h.log,
					Restore:          tc.restore,
					Backup:           defaultBackup().Result(),
					PodVolumeBackups: tc.pvbs,
					BackupReader:     tarball.Done(),
				},
				nil,
				nil,
			)

			if tc.wantErrs {
				require.Len(t, errs.Namespaces["ns-1"], 1)
				assert.Contains(t, errs.Namespaces["ns-1"][0], "in-place restore pre-flight check failed")
				assert.Contains(t, errs.Namespaces["ns-1"][0], "pod ns-1/pod-1 already exists")
				// The restore of the pod stops at the pre-flight failure.
				assert.Empty(t, warnings.Namespaces)
			} else {
				assert.Empty(t, errs.Namespaces)
			}
			if tc.wantPVBSkip {
				require.Len(t, warnings.Namespaces["ns-1"], 2)
				assert.Contains(t, warnings.Namespaces["ns-1"][0], "PodVolumeBackups will not be restored")
				assert.Contains(t, warnings.Namespaces["ns-1"][1], "already exists")
			} else if tc.wantWarnings {
				require.Len(t, warnings.Namespaces["ns-1"], 1)
				assert.Contains(t, warnings.Namespaces["ns-1"][0], "already exists")
			}
		})
	}
}

// TestRestoreExistingPVCWithSnapshot verifies that restoring onto an existing
// PVC whose volume was backed up by a snapshot warns that the volume data is
// not restored, while volumes restored through PodVolumeRestores do not.
func TestRestoreExistingPVCWithSnapshot(t *testing.T) {
	info := func(method volume.Method, moved bool) map[string]volume.BackupVolumeInfo {
		return map[string]volume.BackupVolumeInfo{
			"pv-1": {PVCNamespace: "ns-1", PVCName: "pvc-1", PVName: "pv-1", BackupMethod: method, SnapshotDataMoved: moved},
		}
	}
	inplace := defaultRestore().ExistingVolumeDataPolicy(string(velerov1api.VolumeDataPolicyTypeFull)).Result()

	tests := []struct {
		name        string
		restore     *velerov1api.Restore
		volumeInfos map[string]volume.BackupVolumeInfo
		wantWarning bool
	}{
		{"CSI snapshot without data move", defaultRestore().Result(), info(volume.CSISnapshot, false), true},
		{"CSI snapshot without data move, in-place", inplace, info(volume.CSISnapshot, false), true},
		{"CSI snapshot with data move", defaultRestore().Result(), info(volume.CSISnapshot, true), true},
		{"native snapshot", defaultRestore().Result(), info(volume.NativeSnapshot, false), false},
		{"pod volume backup, in-place", inplace, info(volume.PodVolumeBackup, false), false},
		{"no backup volume info", defaultRestore().Result(), nil, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)

			existing := builder.ForPersistentVolumeClaim("ns-1", "pvc-1").VolumeName("pv-1").StorageClass("changed").Result()
			h.AddItems(t, test.PVCs(existing))

			warnings, errs := h.restorer.Restore(
				&Request{
					Log:     h.log,
					Restore: tc.restore,
					Backup:  defaultBackup().Result(),
					BackupReader: test.NewTarWriter(t).
						AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").VolumeName("pv-1").Result()).
						Done(),
					BackupVolumeInfoMap: tc.volumeInfos,
				},
				nil,
				nil,
			)

			assert.Empty(t, errs.Namespaces)
			if tc.wantWarning {
				require.Len(t, warnings.Namespaces["ns-1"], 2)
				assert.Contains(t, warnings.Namespaces["ns-1"][0], "its backed-up volume data will not be restored to it")
			} else {
				require.Len(t, warnings.Namespaces["ns-1"], 1)
			}
			assert.Contains(t, warnings.Namespaces["ns-1"][len(warnings.Namespaces["ns-1"])-1], "already exists")
		})
	}
}

// TestRestoreExistingPVWithNativeSnapshot verifies that restoring onto an existing
// PV whose volume was backed up by a native snapshot warns that the volume data is
// not restored.
func TestRestoreExistingPVWithNativeSnapshot(t *testing.T) {
	h := newHarness(t)

	existing := builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).StorageClass("changed").Result()
	h.AddItems(t, test.PVs(existing))

	warnings, errs := h.restorer.Restore(
		&Request{
			Log:     h.log,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("persistentvolumes", builder.ForPersistentVolume("pv-1").ReclaimPolicy(corev1api.PersistentVolumeReclaimRetain).Result()).
				Done(),
			BackupVolumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {PVName: "pv-1", BackupMethod: volume.NativeSnapshot},
			},
			RestoreVolumeInfoTracker: volume.NewRestoreVolInfoTracker(defaultRestore().Result(), h.log, test.NewFakeControllerRuntimeClient(t)),
		},
		nil,
		nil,
	)

	assert.Empty(t, errs.Cluster)
	require.Len(t, warnings.Cluster, 2)
	assert.Contains(t, warnings.Cluster[0], "PV pv-1 already exists, its backed-up volume data will not be restored to it")
	assert.Contains(t, warnings.Cluster[1], "already exists")
}

func TestResetMetadata(t *testing.T) {
	tests := []struct {
		name        string
		obj         *unstructured.Unstructured
		expectedErr bool
		expectedRes *unstructured.Unstructured
	}{
		{
			name:        "no metadata causes error",
			obj:         &unstructured.Unstructured{},
			expectedErr: true,
		},
		{
			name:        "keep name, namespace, labels, annotations, managedFields, finalizers",
			obj:         newTestUnstructured().WithMetadata("name", "namespace", "labels", "annotations", "managedFields", "finalizers").Unstructured,
			expectedErr: false,
			expectedRes: newTestUnstructured().WithMetadata("name", "namespace", "labels", "annotations", "managedFields", "finalizers").Unstructured,
		},
		{
			name:        "remove uid, ownerReferences",
			obj:         newTestUnstructured().WithMetadata("name", "namespace", "uid", "ownerReferences").Unstructured,
			expectedErr: false,
			expectedRes: newTestUnstructured().WithMetadata("name", "namespace").Unstructured,
		},
		{
			name:        "keep status",
			obj:         newTestUnstructured().WithMetadata().WithStatus().Unstructured,
			expectedErr: false,
			expectedRes: newTestUnstructured().WithMetadata().WithStatus().Unstructured,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			res, err := resetMetadata(test.obj)

			if assert.Equal(t, test.expectedErr, err != nil) {
				assert.Equal(t, test.expectedRes, res)
			}
		})
	}
}

func TestResetStatus(t *testing.T) {
	tests := []struct {
		name        string
		obj         *unstructured.Unstructured
		expectedRes *unstructured.Unstructured
	}{
		{
			name:        "no status don't cause error",
			obj:         &unstructured.Unstructured{},
			expectedRes: &unstructured.Unstructured{},
		},
		{
			name:        "remove status",
			obj:         newTestUnstructured().WithMetadata().WithStatus().Unstructured,
			expectedRes: newTestUnstructured().WithMetadata().Unstructured,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resetStatus(test.obj)
			assert.Equal(t, test.expectedRes, test.obj)
		})
	}
}

func TestIsCompleted(t *testing.T) {
	tests := []struct {
		name          string
		expected      bool
		content       string
		groupResource schema.GroupResource
		expectedErr   bool
	}{
		{
			name:          "Failed pods are complete",
			expected:      true,
			content:       `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"ns","name":"pod1"}, "status": {"phase": "Failed"}}`,
			groupResource: schema.GroupResource{Group: "", Resource: "pods"},
		},
		{
			name:          "Succeeded pods are complete",
			expected:      true,
			content:       `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"ns","name":"pod1"}, "status": {"phase": "Succeeded"}}`,
			groupResource: schema.GroupResource{Group: "", Resource: "pods"},
		},
		{
			name:          "Pending pods aren't complete",
			expected:      false,
			content:       `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"ns","name":"pod1"}, "status": {"phase": "Pending"}}`,
			groupResource: schema.GroupResource{Group: "", Resource: "pods"},
		},
		{
			name:          "Running pods aren't complete",
			expected:      false,
			content:       `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"ns","name":"pod1"}, "status": {"phase": "Running"}}`,
			groupResource: schema.GroupResource{Group: "", Resource: "pods"},
		},
		{
			name:          "Jobs without a completion time aren't complete",
			expected:      false,
			content:       `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"ns","name":"pod1"}}`,
			groupResource: schema.GroupResource{Group: "batch", Resource: "jobs"},
		},
		{
			name:          "Jobs with a completion time are completed",
			expected:      true,
			content:       `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"ns","name":"pod1"}, "status": {"completionTime": "bar"}}`,
			groupResource: schema.GroupResource{Group: "batch", Resource: "jobs"},
		},
		{
			name:          "Jobs with an empty completion time are not completed",
			expected:      false,
			content:       `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"ns","name":"pod1"}, "status": {"completionTime": ""}}`,
			groupResource: schema.GroupResource{Group: "batch", Resource: "jobs"},
		},
		{
			name:          "Something not a pod or a job may actually be complete, but we're not concerned with that",
			expected:      false,
			content:       `{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ns"}, "status": {"completionTime": "bar", "phase":"Completed"}}`,
			groupResource: schema.GroupResource{Group: "", Resource: "namespaces"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := test.UnstructuredOrDie(tt.content)
			backup, err := isCompleted(u, tt.groupResource)

			if assert.Equal(t, tt.expectedErr, err != nil) {
				assert.Equal(t, tt.expected, backup)
			}
		})
	}
}

func Test_getOrderedResources(t *testing.T) {
	tests := []struct {
		name               string
		resourcePriorities types.Priorities
		backupResources    map[string]*archive.ResourceItems
		want               []string
	}{
		{
			name:               "when only priorities are specified, they're returned in order",
			resourcePriorities: types.Priorities{HighPriorities: []string{"prio-3", "prio-2", "prio-1"}},
			backupResources:    nil,
			want:               []string{"prio-3", "prio-2", "prio-1"},
		},
		{
			name:               "when only backup resources are specified, they're returned in alphabetical order",
			resourcePriorities: types.Priorities{},
			backupResources: map[string]*archive.ResourceItems{
				"backup-resource-3": nil,
				"backup-resource-2": nil,
				"backup-resource-1": nil,
			},
			want: []string{"backup-resource-1", "backup-resource-2", "backup-resource-3"},
		},
		{
			name:               "when priorities and backup resources are specified, they're returned in the correct order",
			resourcePriorities: types.Priorities{HighPriorities: []string{"prio-3", "prio-2", "prio-1"}},
			backupResources: map[string]*archive.ResourceItems{
				"prio-3":            nil,
				"backup-resource-3": nil,
				"backup-resource-2": nil,
				"backup-resource-1": nil,
			},
			want: []string{"prio-3", "prio-2", "prio-1", "backup-resource-1", "backup-resource-2", "backup-resource-3"},
		},
		{
			name:               "when priorities and backup resources are specified, they're returned in the correct order",
			resourcePriorities: types.Priorities{HighPriorities: []string{"prio-3", "prio-2", "prio-1"}, LowPriorities: []string{"prio-0"}},
			backupResources: map[string]*archive.ResourceItems{
				"prio-3":            nil,
				"prio-0":            nil,
				"backup-resource-3": nil,
				"backup-resource-2": nil,
				"backup-resource-1": nil,
			},
			want: []string{"prio-3", "prio-2", "prio-1", "backup-resource-1", "backup-resource-2", "backup-resource-3", "prio-0"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, getOrderedResources(tc.resourcePriorities, tc.backupResources))
		})
	}
}

// assertResourceCreationOrder ensures that resources were created in the expected
// order. Any resources *not* in resourcePriorities are required to come *after* all
// resources in any order.
func assertResourceCreationOrder(t *testing.T, resourcePriorities []string, createdResources []resourceID) {
	t.Helper()
	// lastSeen tracks the index in 'resourcePriorities' of the last resource type
	// we saw created. Once we've seen a resource in 'resourcePriorities', we should
	// never see another instance of a prior resource.
	lastSeen := 0

	// Find the index in 'resourcePriorities' of the resource type for
	// the current item, if it exists. This index ('current') *must*
	// be greater than or equal to 'lastSeen', which was the last resource
	// we saw, since otherwise the current resource would be out of order. By
	// initializing current to len(ordered), we're saying that if the resource
	// is not explicitly in orderedResources, then it must come *after*
	// all orderedResources.
	for _, r := range createdResources {
		current := len(resourcePriorities)
		for i, item := range resourcePriorities {
			if item == r.groupResource {
				current = i
				break
			}
		}

		// the index of the current resource must be the same as or greater than the index of
		// the last resource we saw for the restored order to be correct.
		assert.GreaterOrEqual(t, current, lastSeen, "%s was restored out of order", r.groupResource)
		lastSeen = current
	}
}

type resourceID struct {
	groupResource string
	nsAndName     string
}

// createRecorder provides a Reactor that can be used to capture
// resources created in a fake client.
type createRecorder struct {
	t         *testing.T
	resources []resourceID
}

func (cr *createRecorder) reactor() func(kubetesting.Action) (bool, runtime.Object, error) {
	return func(action kubetesting.Action) (bool, runtime.Object, error) {
		createAction, ok := action.(kubetesting.CreateAction)
		if !ok {
			return false, nil, nil
		}

		accessor, err := meta.Accessor(createAction.GetObject())
		require.NoError(cr.t, err)

		cr.resources = append(cr.resources, resourceID{
			groupResource: action.GetResource().GroupResource().String(),
			nsAndName:     fmt.Sprintf("%s/%s", action.GetNamespace(), accessor.GetName()),
		})

		return false, nil, nil
	}
}

func defaultRestore() *builder.RestoreBuilder {
	return builder.ForRestore(velerov1api.DefaultNamespace, "restore-1").Backup("backup-1")
}

// withVerbs overrides the discovery verbs reported for an APIResource,
// e.g. to exercise the dynamic informer cache path for resources whose
// API serves the watch verb.
func withVerbs(r *test.APIResource, verbs ...string) *test.APIResource {
	r.Verbs = verbs
	return r
}

// assertAPIContents asserts that the dynamic client on the provided harness contains
// all of the items specified in 'want' (a map from an APIResource definition to a slice
// of resource identifiers, formatted as <namespace>/<name>).
func assertAPIContents(t *testing.T, h *harness, want map[*test.APIResource][]string) {
	t.Helper()

	for r, want := range want {
		res, err := h.DynamicClient.Resource(r.GVR()).List(t.Context(), metav1.ListOptions{})
		require.NoError(t, err)
		if err != nil {
			continue
		}

		got := sets.NewString()
		for _, item := range res.Items {
			got.Insert(fmt.Sprintf("%s/%s", item.GetNamespace(), item.GetName()))
		}

		assert.Equal(t, sets.NewString(want...), got)
	}
}

func assertEmptyResults(t *testing.T, res ...Result) {
	t.Helper()

	for _, r := range res {
		assert.Empty(t, r.Cluster)
		assert.Empty(t, r.Namespaces)
		assert.Empty(t, r.Velero)
	}
}

func assertNonEmptyResults(t *testing.T, typeMsg string, res ...Result) {
	t.Helper()
	total := 0
	for _, r := range res {
		total += len(r.Cluster)
		total += len(r.Namespaces)
		total += len(r.Velero)
	}
	assert.Positive(t, total, "Expected at least one "+typeMsg)
}

type harness struct {
	*test.Harness
	discoveryHelper discovery.Helper
	restorer        *kubernetesRestorer
	log             logrus.FieldLogger
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	apiServer := test.NewAPIServer(t)
	log := logrus.StandardLogger()
	kbClient := test.NewFakeControllerRuntimeClient(t)

	dh, err := discovery.NewHelper(apiServer.DiscoveryClient, log)
	require.NoError(t, err)

	return &harness{
		Harness:         test.NewHarness(t, apiServer),
		discoveryHelper: dh,
		restorer: &kubernetesRestorer{
			discoveryHelper:            dh,
			dynamicFactory:             client.NewDynamicFactory(apiServer.DynamicClient),
			namespaceClient:            apiServer.KubeClient.CoreV1().Namespaces(),
			resourceTerminatingTimeout: time.Minute,
			logger:                     log,
			fileSystem:                 test.NewFakeFileSystem(),

			// unsupported
			podVolumeRestorerFactory:      nil,
			podVolumeTimeout:              0,
			kbClient:                      kbClient,
			resourceDeletionStatusTracker: kube.NewResourceDeletionStatusTracker(),
		},
		log: log,
	}
}

func (h *harness) AddItems(t *testing.T, resource *test.APIResource) {
	t.Helper()
	h.Harness.AddResource(t, h.discoveryHelper, resource)
}

func Test_resetVolumeBindingInfo(t *testing.T) {
	tests := []struct {
		name     string
		obj      *unstructured.Unstructured
		expected *unstructured.Unstructured
	}{
		{
			name: "PVs that are bound have their binding and dynamic provisioning annotations removed",
			obj: newTestUnstructured().WithMetadataField("kind", "persistentVolume").
				WithName("pv-1").WithAnnotations(
				kubeutil.KubeAnnBindCompleted,
				kubeutil.KubeAnnBoundByController,
				kubeutil.KubeAnnDynamicallyProvisioned,
			).WithSpecField("claimRef", map[string]any{
				"namespace":       "ns-1",
				"name":            "pvc-1",
				"uid":             "abc",
				"resourceVersion": "1"}).Unstructured,
			expected: newTestUnstructured().WithMetadataField("kind", "persistentVolume").
				WithName("pv-1").
				WithAnnotations(kubeutil.KubeAnnDynamicallyProvisioned).
				WithSpecField("claimRef", map[string]any{
					"namespace": "ns-1", "name": "pvc-1"}).Unstructured,
		},
		{
			name: "PVCs that are bound have their binding annotations removed, but the volume name stays",
			obj: newTestUnstructured().WithMetadataField("kind", "persistentVolumeClaim").
				WithName("pvc-1").WithAnnotations(
				kubeutil.KubeAnnBindCompleted,
				kubeutil.KubeAnnBoundByController,
			).WithSpecField("volumeName", "pv-1").Unstructured,
			expected: newTestUnstructured().WithMetadataField("kind", "persistentVolumeClaim").
				WithName("pvc-1").WithAnnotations().
				WithSpecField("volumeName", "pv-1").Unstructured,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			actual := resetVolumeBindingInfo(tc.obj)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestIsAlreadyExistsError(t *testing.T) {
	tests := []struct {
		name        string
		apiResource *test.APIResource
		obj         *unstructured.Unstructured
		err         error
		expected    bool
	}{
		{
			name:     "The input error is IsAlreadyExists error",
			err:      apierrors.NewAlreadyExists(schema.GroupResource{}, ""),
			expected: true,
		},
		{
			name: "The input obj isn't service",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "Pod",
				},
			},
			expected: false,
		},
		{
			name: "The StatusError contains no causes",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "Service",
				},
			},
			err: &apierrors.StatusError{
				ErrStatus: metav1.Status{
					Reason: metav1.StatusReasonInvalid,
				},
			},
			expected: false,
		},
		{
			name: "The causes contains not only port already allocated error",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "Service",
				},
			},
			err: &apierrors.StatusError{
				ErrStatus: metav1.Status{
					Reason: metav1.StatusReasonInvalid,
					Details: &metav1.StatusDetails{
						Causes: []metav1.StatusCause{
							{Message: "provided port is already allocated"},
							{Message: "other error"},
						},
					},
				},
			},
			expected: false,
		},
		{
			name: "Get already allocated error but the service doesn't exist",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "Service",
					"metadata": map[string]any{
						"namespace": "default",
						"name":      "test",
					},
				},
			},
			err: &apierrors.StatusError{
				ErrStatus: metav1.Status{
					Reason: metav1.StatusReasonInvalid,
					Details: &metav1.StatusDetails{
						Causes: []metav1.StatusCause{
							{Message: "provided port is already allocated"},
						},
					},
				},
			},
			expected: false,
		},
		{
			name: "Get already allocated error and the service exists",
			apiResource: test.Services(
				builder.ForService("default", "test").Result(),
			),
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": "Service",
					"metadata": map[string]any{
						"namespace": "default",
						"name":      "test",
					},
				},
			},
			err: &apierrors.StatusError{
				ErrStatus: metav1.Status{
					Reason: metav1.StatusReasonInvalid,
					Details: &metav1.StatusDetails{
						Causes: []metav1.StatusCause{
							{Message: "provided port is already allocated"},
						},
					},
				},
			},
			expected: true,
		},
	}
	for _, test := range tests {
		h := newHarness(t)

		ctx := &restoreContext{
			log:                           h.log,
			dynamicFactory:                client.NewDynamicFactory(h.DynamicClient),
			namespaceClient:               h.KubeClient.CoreV1().Namespaces(),
			resourceDeletionStatusTracker: kube.NewResourceDeletionStatusTracker(),
		}

		if test.apiResource != nil {
			h.AddItems(t, test.apiResource)
		}

		client, err := ctx.dynamicFactory.ClientForGroupVersionResource(
			schema.GroupVersion{Group: "", Version: "v1"},
			metav1.APIResource{Name: "services"},
			"default",
		)
		require.NoError(t, err)

		t.Run(test.name, func(t *testing.T) {
			result, err := isAlreadyExistsError(ctx, test.obj, test.err, client)
			require.NoError(t, err)

			assert.Equal(t, test.expected, result)
		})
	}
}

func TestHasCSIVolumeSnapshot(t *testing.T) {
	tests := []struct {
		name           string
		vs             *snapshotv1api.VolumeSnapshot
		obj            *unstructured.Unstructured
		expectedResult bool
	}{
		{
			name: "Invalid PV, expect false.",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": 1,
				},
			},
			expectedResult: false,
		},
		{
			name: "Cannot find VS, expect false",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind":       "PersistentVolume",
					"apiVersion": "v1",
					"metadata": map[string]any{
						"namespace": "default",
						"name":      "test",
					},
				},
			},
			expectedResult: false,
		},
		{
			name: "VS's source PVC is nil, expect false",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind":       "PersistentVolume",
					"apiVersion": "v1",
					"metadata": map[string]any{
						"namespace": "default",
						"name":      "test",
					},
					"spec": map[string]any{
						"claimRef": map[string]any{
							"namespace": "velero",
							"name":      "test",
						},
					},
				},
			},
			vs:             builder.ForVolumeSnapshot("velero", "test").Result(),
			expectedResult: false,
		},
		{
			name: "PVs claimref is nil, expect false.",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind":       "PersistentVolume",
					"apiVersion": "v1",
					"metadata": map[string]any{
						"namespace": "velero",
						"name":      "test",
					},
				},
			},
			vs:             builder.ForVolumeSnapshot("velero", "test").SourcePVC("test").Result(),
			expectedResult: false,
		},

		{
			name: "Find VS, expect true.",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind":       "PersistentVolume",
					"apiVersion": "v1",
					"metadata": map[string]any{
						"namespace": "velero",
						"name":      "test",
					},
					"spec": map[string]any{
						"claimRef": map[string]any{
							"namespace": "velero",
							"name":      "test",
						},
					},
				},
			},
			vs:             builder.ForVolumeSnapshot("velero", "test").SourcePVC("test").Result(),
			expectedResult: true,
		},
	}

	for _, tc := range tests {
		h := newHarness(t)

		ctx := &restoreContext{
			log:                           h.log,
			resourceDeletionStatusTracker: kube.NewResourceDeletionStatusTracker(),
		}

		if tc.vs != nil {
			ctx.csiVolumeSnapshots = []*snapshotv1api.VolumeSnapshot{tc.vs}
		}

		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expectedResult, hasCSIVolumeSnapshot(ctx, tc.obj))
		})
	}
}

func TestHasSnapshotDataUpload(t *testing.T) {
	tests := []struct {
		name           string
		duResult       *corev1api.ConfigMap
		obj            *unstructured.Unstructured
		expectedResult bool
		restore        *velerov1api.Restore
	}{
		{
			name: "Invalid PV, expect false.",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind": 1,
				},
			},
			expectedResult: false,
		},
		{
			name: "PV without ClaimRef, expect false",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind":       "PersistentVolume",
					"apiVersion": "v1",
					"metadata": map[string]any{
						"namespace": "default",
						"name":      "test",
					},
				},
			},
			duResult:       builder.ForConfigMap("velero", "test").Result(),
			restore:        builder.ForRestore("velero", "test").ObjectMeta(builder.WithUID("fakeUID")).Result(),
			expectedResult: false,
		},
		{
			name: "Cannot find DataUploadResult CM, expect false",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind":       "PersistentVolume",
					"apiVersion": "v1",
					"metadata": map[string]any{
						"namespace": "default",
						"name":      "test",
					},
					"spec": map[string]any{
						"claimRef": map[string]any{
							"namespace": "velero",
							"name":      "testPVC",
						},
					},
				},
			},
			duResult:       builder.ForConfigMap("velero", "test").Result(),
			restore:        builder.ForRestore("velero", "test").ObjectMeta(builder.WithUID("fakeUID")).Result(),
			expectedResult: false,
		},
		{
			name: "Find DataUploadResult CM, expect true",
			obj: &unstructured.Unstructured{
				Object: map[string]any{
					"kind":       "PersistentVolume",
					"apiVersion": "v1",
					"metadata": map[string]any{
						"namespace": "default",
						"name":      "test",
					},
					"spec": map[string]any{
						"claimRef": map[string]any{
							"namespace": "velero",
							"name":      "testPVC",
						},
					},
				},
			},
			duResult: builder.ForConfigMap("velero", "test").ObjectMeta(builder.WithLabelsMap(map[string]string{
				velerov1api.RestoreUIDLabel:       "fakeUID",
				velerov1api.PVCNamespaceNameLabel: "velero/testPVC",
				velerov1api.ResourceUsageLabel:    string(velerov1api.VeleroResourceUsageDataUploadResult),
			})).Result(),
			restore:        builder.ForRestore("velero", "test").ObjectMeta(builder.WithUID("fakeUID")).Result(),
			expectedResult: false,
		},
	}

	for _, tc := range tests {
		h := newHarness(t)

		ctx := &restoreContext{
			log:                           h.log,
			kbClient:                      h.restorer.kbClient,
			restore:                       tc.restore,
			resourceDeletionStatusTracker: kube.NewResourceDeletionStatusTracker(),
		}

		if tc.duResult != nil {
			require.NoError(t, ctx.kbClient.Create(t.Context(), tc.duResult))
		}

		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expectedResult, hasSnapshotDataUpload(ctx, tc.obj))
		})
	}
}

func TestDetermineRestoreStatus(t *testing.T) {
	tests := []struct {
		name                string
		annotations         map[string]string
		restoreSpecIncludes *bool
		expectedDecision    bool
	}{
		{
			name:                "No annotation, fallback to restore spec",
			annotations:         nil,
			restoreSpecIncludes: boolptr.True(),
			expectedDecision:    true,
		},
		{
			name:                "No annotation, restore spec excludes",
			annotations:         nil,
			restoreSpecIncludes: boolptr.False(),
			expectedDecision:    false,
		},
		{
			name:                "Annotation explicitly set to true, restore spec is false",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: "true"},
			restoreSpecIncludes: boolptr.False(),
			expectedDecision:    true,
		},
		{
			name:                "Annotation explicitly set to false, restore spec is true",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: "false"},
			restoreSpecIncludes: boolptr.True(),
			expectedDecision:    false,
		},
		{
			name:                "Invalid annotation value, fallback to restore spec",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: "foo"},
			restoreSpecIncludes: boolptr.True(),
			expectedDecision:    true,
		},
		{
			name:                "Empty annotation value, fallback to restore spec",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: ""},
			restoreSpecIncludes: boolptr.False(),
			expectedDecision:    false,
		},
		{
			name:                "Mixed-case annotation value 'True' should be treated as true",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: "True"},
			restoreSpecIncludes: boolptr.True(),
			expectedDecision:    true,
		},
		{
			name:                "Mixed-case annotation value 'FALSE' should be treated as false",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: "FALSE"},
			restoreSpecIncludes: boolptr.True(),
			expectedDecision:    false,
		},
		{
			name:                "Nil IncludesExcludes, but annotation is 'true'",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: "true"},
			restoreSpecIncludes: nil,
			expectedDecision:    true,
		},
		{
			name:                "Nil IncludesExcludes, but annotation is 'false'",
			annotations:         map[string]string{ObjectStatusRestoreAnnotationKey: "false"},
			restoreSpecIncludes: nil,
			expectedDecision:    false,
		},
		{
			name:                "Nil IncludesExcludes, no annotation (default to false)",
			annotations:         nil,
			restoreSpecIncludes: nil,
			expectedDecision:    false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			obj := &unstructured.Unstructured{}
			obj.SetAnnotations(test.annotations)

			var includesExcludes *collections.IncludesExcludes
			if test.restoreSpecIncludes != nil {
				includesExcludes = collections.NewIncludesExcludes()
				if *test.restoreSpecIncludes {
					includesExcludes.Includes("*")
				} else {
					includesExcludes.Excludes("*")
				}
			}

			log := logrus.New()
			result := determineRestoreStatus(obj, includesExcludes, "testGroupResource", log)

			assert.Equal(t, test.expectedDecision, result)
		})
	}
}

func TestHasPodVolumeBackup(t *testing.T) {
	pvUnstructured := func() *unstructured.Unstructured {
		pv := &corev1api.PersistentVolume{
			TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PersistentVolume"},
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-pv",
			},
			Spec: corev1api.PersistentVolumeSpec{
				ClaimRef: &corev1api.ObjectReference{
					Namespace: "test-ns",
					Name:      "test-pvc",
				},
			},
		}
		obj, _ := runtime.DefaultUnstructuredConverter.ToUnstructured(pv)
		return &unstructured.Unstructured{Object: obj}
	}

	makePVB := func(phase velerov1api.PodVolumeBackupPhase, snapshotID string) *velerov1api.PodVolumeBackup {
		return &velerov1api.PodVolumeBackup{
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{
					"velero.io/pvc-name": "test-pvc",
				},
			},
			Spec: velerov1api.PodVolumeBackupSpec{
				Pod: corev1api.ObjectReference{
					Namespace: "test-ns",
				},
			},
			Status: velerov1api.PodVolumeBackupStatus{
				Phase:      phase,
				SnapshotID: snapshotID,
			},
		}
	}

	tests := []struct {
		name     string
		pvbs     []*velerov1api.PodVolumeBackup
		expected bool
	}{
		{
			name:     "no pvbs",
			pvbs:     nil,
			expected: false,
		},
		{
			name:     "completed pvb with snapshot ID",
			pvbs:     []*velerov1api.PodVolumeBackup{makePVB(velerov1api.PodVolumeBackupPhaseCompleted, "snap-123")},
			expected: true,
		},
		{
			name:     "in-progress pvb should not match",
			pvbs:     []*velerov1api.PodVolumeBackup{makePVB(velerov1api.PodVolumeBackupPhaseInProgress, "")},
			expected: false,
		},
		{
			name:     "completed pvb with empty snapshot ID should not match",
			pvbs:     []*velerov1api.PodVolumeBackup{makePVB(velerov1api.PodVolumeBackupPhaseCompleted, "")},
			expected: false,
		},
		{
			name:     "failed pvb should not match",
			pvbs:     []*velerov1api.PodVolumeBackup{makePVB(velerov1api.PodVolumeBackupPhaseFailed, "")},
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &restoreContext{
				podVolumeBackups: tc.pvbs,
				log:              logrus.New(),
			}
			result := hasPodVolumeBackup(pvUnstructured(), ctx)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestRestoreInplaceSourceSizeCarrierAnnotation(t *testing.T) {
	newRequest := func(t *testing.T, h *harness, volumeInfos map[string]volume.BackupVolumeInfo) *Request {
		t.Helper()
		return &Request{
			Log:     h.log,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").VolumeName("pv-1").Result()).
				Done(),
			BackupVolumeInfoMap: volumeInfos,
		}
	}

	// captureCarrier records the source-size carrier the RIA sees on the item.
	captureCarrier := func(seen *string) riav2.RestoreItemAction {
		return &pluggableAction{
			executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
				item := input.Item.(*unstructured.Unstructured)
				*seen = item.GetAnnotations()[velerov1api.InplaceRestoreSourceSizeAnnotation]
				return &velero.RestoreItemActionExecuteOutput{UpdatedItem: item}, nil
			},
		}
	}

	t.Run("source size from volume info is carried to RIAs and stripped from the cluster object", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())
		var seen string

		warnings, errs := h.restorer.Restore(
			newRequest(t, h, map[string]volume.BackupVolumeInfo{
				"pv-1": {PVCNamespace: "ns-1", PVCName: "pvc-1", PVBInfo: &volume.PodVolumeBackupInfo{SourceSize: 31457288}},
			}),
			[]riav2.RestoreItemAction{captureCarrier(&seen)},
			nil,
		)
		assertEmptyResults(t, warnings, errs)
		assert.Equal(t, "31457288", seen)

		got, err := h.DynamicClient.Resource(test.PVCs().GVR()).Namespace("ns-1").Get(t.Context(), "pvc-1", metav1.GetOptions{})
		require.NoError(t, err)
		assert.NotContains(t, got.GetAnnotations(), velerov1api.InplaceRestoreSourceSizeAnnotation)
	})

	t.Run("volume handle from volume info is carried to RIAs and stripped from the cluster object", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())
		var seen string
		capture := &pluggableAction{
			executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
				item := input.Item.(*unstructured.Unstructured)
				seen = item.GetAnnotations()[velerov1api.InplaceRestoreVolumeHandleAnnotation]
				return &velero.RestoreItemActionExecuteOutput{UpdatedItem: item}, nil
			},
		}

		warnings, errs := h.restorer.Restore(
			newRequest(t, h, map[string]volume.BackupVolumeInfo{
				"pv-1": {PVCNamespace: "ns-1", PVCName: "pvc-1", PVInfo: &volume.PVInfo{VolumeHandle: "vol-1"}},
			}),
			[]riav2.RestoreItemAction{capture},
			nil,
		)
		assertEmptyResults(t, warnings, errs)
		assert.Equal(t, "vol-1", seen)

		got, err := h.DynamicClient.Resource(test.PVCs().GVR()).Namespace("ns-1").Get(t.Context(), "pvc-1", metav1.GetOptions{})
		require.NoError(t, err)
		assert.NotContains(t, got.GetAnnotations(), velerov1api.InplaceRestoreVolumeHandleAnnotation)
	})

	t.Run("no carrier when the volume info has no source size", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())
		var seen string

		warnings, errs := h.restorer.Restore(
			newRequest(t, h, map[string]volume.BackupVolumeInfo{
				"pv-1": {PVCNamespace: "ns-1", PVCName: "pvc-1", PVBInfo: &volume.PodVolumeBackupInfo{}},
			}),
			[]riav2.RestoreItemAction{captureCarrier(&seen)},
			nil,
		)
		assertEmptyResults(t, warnings, errs)
		assert.Empty(t, seen)
	})

	t.Run("stale carrier from the backup metadata is not trusted", func(t *testing.T) {
		h := newHarness(t)
		h.AddItems(t, test.PVCs())
		var seen string

		req := newRequest(t, h, nil)
		req.BackupReader = test.NewTarWriter(t).
			AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").
				ObjectMeta(builder.WithAnnotations(velerov1api.InplaceRestoreSourceSizeAnnotation, "999")).Result()).
			Done()
		warnings, errs := h.restorer.Restore(req, []riav2.RestoreItemAction{captureCarrier(&seen)}, nil)
		assertEmptyResults(t, warnings, errs)
		assert.Empty(t, seen)

		got, err := h.DynamicClient.Resource(test.PVCs().GVR()).Namespace("ns-1").Get(t.Context(), "pvc-1", metav1.GetOptions{})
		require.NoError(t, err)
		assert.NotContains(t, got.GetAnnotations(), velerov1api.InplaceRestoreSourceSizeAnnotation)
	})
}

func TestGroupMemberHandlesFromVolumeInfo(t *testing.T) {
	csiInfo := func(groupHandle, snapshotHandle string) volume.BackupVolumeInfo {
		return volume.BackupVolumeInfo{
			BackupMethod: volume.CSISnapshot,
			CSISnapshotInfo: &volume.CSISnapshotInfo{
				VolumeGroupSnapshotHandle: groupHandle,
				SnapshotHandle:            snapshotHandle,
			},
		}
	}

	got := groupMemberHandlesFromVolumeInfo(map[string]volume.BackupVolumeInfo{
		"pv-1": csiInfo("group-1", "snap-c"),
		"pv-2": csiInfo("group-1", "snap-a"),
		"pv-3": csiInfo("group-1", "snap-b"),
		"pv-4": csiInfo("group-1", "snap-a"),
		"pv-5": csiInfo("group-2", "snap-d"),
		"pv-6": csiInfo("", "snap-e"),
		"pv-7": csiInfo("group-3", ""),
		"pv-8": {BackupMethod: volume.PodVolumeBackup},
	})

	assert.Equal(t, map[string][]string{
		"group-1": {"snap-a", "snap-b", "snap-c"},
		"group-2": {"snap-d"},
	}, got)
}

// TestRestoreFillsGroupMemberHandles covers VolumeGroupSnapshot backups taken
// before Velero recorded the group members: the restorer fills the member
// handles in from the backup volume info, so the CSI VolumeSnapshot restore
// action can create a stub VolumeGroupSnapshotContent that lists all of them.
func TestRestoreFillsGroupMemberHandles(t *testing.T) {
	volumeInfos := map[string]volume.BackupVolumeInfo{
		"pv-1": {BackupMethod: volume.CSISnapshot, CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-1", SnapshotHandle: "snap-c"}},
		"pv-2": {BackupMethod: volume.CSISnapshot, CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-1", SnapshotHandle: "snap-a"}},
		"pv-3": {BackupMethod: volume.CSISnapshot, CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-1", SnapshotHandle: "snap-b"}},
		"pv-4": {BackupMethod: volume.CSISnapshot, CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-2", SnapshotHandle: "snap-d"}},
	}

	tests := []struct {
		name        string
		annotations []string
		want        string
		wantSet     bool
	}{
		{
			name: "backup without member handles gets them from the volume info",
			annotations: []string{
				velerov1api.VolumeGroupSnapshotHandleAnnotation, "group-1",
				velerov1api.VolumeSnapshotHandleAnnotation, "snap-b",
			},
			want:    `["snap-a","snap-b","snap-c"]`,
			wantSet: true,
		},
		{
			name: "member handles recorded at backup time are kept",
			annotations: []string{
				velerov1api.VolumeGroupSnapshotHandleAnnotation, "group-1",
				velerov1api.VolumeSnapshotHandleAnnotation, "snap-b",
				velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation, `["snap-x","snap-b"]`,
			},
			want:    `["snap-x","snap-b"]`,
			wantSet: true,
		},
		{
			name: "group missing from the volume info is left without member handles",
			annotations: []string{
				velerov1api.VolumeGroupSnapshotHandleAnnotation, "group-9",
				velerov1api.VolumeSnapshotHandleAnnotation, "snap-z",
			},
		},
		{
			name: "snapshot not taken in a group is left alone",
			annotations: []string{
				velerov1api.VolumeSnapshotHandleAnnotation, "snap-a",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.AddItems(t, test.VolumeSnapshots())

			var fromItem, fromBackup string
			var setOnItem, setOnBackup bool
			capture := &pluggableAction{
				selector: velero.ResourceSelector{IncludedResources: []string{"volumesnapshots.snapshot.storage.k8s.io"}},
				executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
					fromItem, setOnItem = input.Item.(*unstructured.Unstructured).GetAnnotations()[velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation]
					fromBackup, setOnBackup = input.ItemFromBackup.(*unstructured.Unstructured).GetAnnotations()[velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation]
					return &velero.RestoreItemActionExecuteOutput{UpdatedItem: input.Item}, nil
				},
			}

			warnings, errs := h.restorer.Restore(
				&Request{
					Log:     h.log,
					Restore: defaultRestore().Result(),
					Backup:  defaultBackup().Result(),
					BackupReader: test.NewTarWriter(t).
						AddItems("volumesnapshots.snapshot.storage.k8s.io",
							builder.ForVolumeSnapshot("ns-1", "vs-1").ObjectMeta(builder.WithAnnotations(tc.annotations...)).Result()).
						Done(),
					BackupVolumeInfoMap: volumeInfos,
				},
				[]riav2.RestoreItemAction{capture},
				nil,
			)
			assertEmptyResults(t, warnings, errs)

			assert.Equal(t, tc.wantSet, setOnItem, "member handles on the item")
			assert.Equal(t, tc.want, fromItem)

			// The item from the backup must reach every restore action unchanged.
			var inBackup string
			var setInBackup bool
			for i := 0; i+1 < len(tc.annotations); i += 2 {
				if tc.annotations[i] == velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation {
					inBackup, setInBackup = tc.annotations[i+1], true
				}
			}
			assert.Equal(t, setInBackup, setOnBackup, "member handles on the item from the backup")
			assert.Equal(t, inBackup, fromBackup)
		})
	}
}

// TestRestoreFillsGroupMemberHandlesOncePerVolumeSnapshot covers a VolumeSnapshot
// that is reached twice, as an additional item of its PVC and again in the main
// loop, and a backup with two groups. Each VolumeSnapshot gets its own group's
// members, and the fallback runs once per VolumeSnapshot.
func TestRestoreFillsGroupMemberHandlesOncePerVolumeSnapshot(t *testing.T) {
	h := newHarness(t)
	h.AddItems(t, test.PVCs())
	h.AddItems(t, test.VolumeSnapshots())

	logger, hook := logrustest.NewNullLogger()
	logger.SetLevel(logrus.DebugLevel)

	groupVS := func(name, groupHandle, snapshotHandle string) *snapshotv1api.VolumeSnapshot {
		return builder.ForVolumeSnapshot("ns-1", name).ObjectMeta(builder.WithAnnotations(
			velerov1api.VolumeGroupSnapshotHandleAnnotation, groupHandle,
			velerov1api.VolumeSnapshotHandleAnnotation, snapshotHandle,
		)).Result()
	}

	pvcAction := &pluggableAction{
		selector: velero.ResourceSelector{IncludedResources: []string{"persistentvolumeclaims"}},
		executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
			return &velero.RestoreItemActionExecuteOutput{
				UpdatedItem: input.Item,
				AdditionalItems: []velero.ResourceIdentifier{
					{GroupResource: kuberesource.VolumeSnapshots, Namespace: "ns-1", Name: "vs-1"},
				},
			}, nil
		},
	}
	seen := map[string]string{}
	inBackupItem := map[string]bool{}
	vsAction := &pluggableAction{
		selector: velero.ResourceSelector{IncludedResources: []string{"volumesnapshots.snapshot.storage.k8s.io"}},
		executeFunc: func(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
			item := input.Item.(*unstructured.Unstructured)
			seen[item.GetName()] = item.GetAnnotations()[velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation]
			fromBackup := input.ItemFromBackup.(*unstructured.Unstructured)
			_, inBackupItem[fromBackup.GetName()] = fromBackup.GetAnnotations()[velerov1api.VolumeGroupSnapshotMemberHandlesAnnotation]
			return &velero.RestoreItemActionExecuteOutput{UpdatedItem: input.Item}, nil
		},
	}

	warnings, errs := h.restorer.Restore(
		&Request{
			Log:     logger,
			Restore: defaultRestore().Result(),
			Backup:  defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).
				AddItems("persistentvolumeclaims", builder.ForPersistentVolumeClaim("ns-1", "pvc-1").Result()).
				AddItems("volumesnapshots.snapshot.storage.k8s.io",
					groupVS("vs-1", "group-1", "snap-b"),
					groupVS("vs-2", "group-2", "snap-d"),
				).
				Done(),
			BackupVolumeInfoMap: map[string]volume.BackupVolumeInfo{
				"pv-1": {BackupMethod: volume.CSISnapshot, CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-1", SnapshotHandle: "snap-b"}},
				"pv-2": {BackupMethod: volume.CSISnapshot, CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-1", SnapshotHandle: "snap-a"}},
				"pv-3": {BackupMethod: volume.CSISnapshot, CSISnapshotInfo: &volume.CSISnapshotInfo{VolumeGroupSnapshotHandle: "group-2", SnapshotHandle: "snap-d"}},
			},
		},
		[]riav2.RestoreItemAction{pvcAction, vsAction},
		nil,
	)
	assertEmptyResults(t, warnings, errs)

	assert.Equal(t, map[string]string{
		"vs-1": `["snap-a","snap-b"]`,
		"vs-2": `["snap-d"]`,
	}, seen)
	assert.Equal(t, map[string]bool{"vs-1": false, "vs-2": false}, inBackupItem,
		"the item from the backup must reach the restore actions unchanged")

	fallbacks, skippedVS1 := 0, false
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, "recorded in the backup volume info") {
			fallbacks++
		}
		if strings.Contains(entry.Message, "already been restored") && strings.Contains(entry.Message, "vs-1") {
			skippedVS1 = true
		}
	}
	assert.True(t, skippedVS1, "vs-1 should be reached a second time and skipped")
	assert.Equal(t, 2, fallbacks, "the fallback should run once per VolumeSnapshot")
}

// recordingDynamicFactory keeps the informer factory a restore creates, so a
// test can read the informer cache after the restore.
type recordingDynamicFactory struct {
	client.DynamicFactory
	informers dynamicinformer.DynamicSharedInformerFactory
}

func (f *recordingDynamicFactory) DynamicSharedInformerFactory() dynamicinformer.DynamicSharedInformerFactory {
	f.informers = f.DynamicFactory.DynamicSharedInformerFactory()
	return f.informers
}

func TestRestoreDoesNotModifyInformerCacheObject(t *testing.T) {
	h := newHarness(t)
	h.AddItems(t, withVerbs(
		test.Pods(builder.ForPod("ns-1", "pod-1").ObjectMeta(builder.WithUID("uid-1")).Result()),
		"list", "create", "get", "delete", "watch",
	))
	factory := &recordingDynamicFactory{DynamicFactory: h.restorer.dynamicFactory}
	h.restorer.dynamicFactory = factory

	warnings, errs := h.restorer.Restore(
		&Request{
			Log:          h.log,
			Restore:      defaultRestore().Result(),
			Backup:       defaultBackup().Result(),
			BackupReader: test.NewTarWriter(t).AddItems("pods", builder.ForPod("ns-1", "pod-1").Result()).Done(),
		},
		nil,
		nil,
	)
	assertEmptyResults(t, warnings, errs)

	cached, err := factory.informers.ForResource(test.Pods().GVR()).Lister().ByNamespace("ns-1").Get("pod-1")
	require.NoError(t, err)
	pod := cached.(*unstructured.Unstructured)
	assert.Equal(t, "uid-1", string(pod.GetUID()))
	assert.NotContains(t, pod.GetLabels(), velerov1api.RestoreNameLabel)
}
