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

package volumehelper

import (
	corev1api "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"strings"
)

// PVCMustInclusionTracker provides read-only checks for whether a PVC is included
// in the backup as BIA's additionalItems through annotation
// backup.velero.io/must-include-additional-items.
type PVCMustInclusionTracker interface {
	IsPVCIncluded(namespace, pvcName string) bool
}

// VolumePolicyResolution keeps a policy decision and its compatibility diagnostics
// together. ResolvedPatterns precedes source compatibility; Patterns is transported.
type VolumePolicyResolution struct {
	Matched          bool
	Action           string
	Parameters       map[string]any
	DataMover        string
	SnapshotClass    string
	SourceMode       corev1api.PersistentVolumeMode
	ResolvedPatterns []string
	Patterns         []string
	Dropped          bool
	IgnoreReason     string
}

type VolumeHelper interface {
	ResolveVolumePolicy(pv *corev1api.PersistentVolume, pvc *corev1api.PersistentVolumeClaim, forDataMovement bool) (*VolumePolicyResolution, error)
	ShouldPerformSnapshot(obj runtime.Unstructured, groupResource schema.GroupResource) (bool, error)
	ShouldPerformFSBackup(volume corev1api.Volume, pod corev1api.Pod) (bool, error)
	ShouldPerformCustomAction(obj runtime.Unstructured, groupResource schema.GroupResource, matchParams map[string]any) (bool, error)
	GetActionParameters(obj runtime.Unstructured, groupResource schema.GroupResource) (bool, string, map[string]any, error)
	GetSnapshotClass(obj runtime.Unstructured, groupResource schema.GroupResource) (string, error)
	GetDataMoverFromActionParameters(obj runtime.Unstructured, groupResource schema.GroupResource) string
	// GetEffectiveExclude omits patterns with a warning for raw-block data movement.
	// Snapshot-only callers pass false so they can report unapplied patterns.
	GetEffectiveExclude(obj runtime.Unstructured, groupResource schema.GroupResource, forDataMovement bool) (patterns []string, dropped bool, err error)
}

// IsPodVolumeDataSource excludes pod infrastructure volumes whose data Velero
// never sends to a volume backup. Policy diagnostics must use the same boundary
// as selection, otherwise a catch-all policy also warns about service accounts.
func IsPodVolumeDataSource(volume corev1api.Volume) bool {
	return volume.HostPath == nil && volume.Secret == nil && volume.ConfigMap == nil &&
		volume.Projected == nil && volume.DownwardAPI == nil && !strings.HasPrefix(volume.Name, "default-token")
}
