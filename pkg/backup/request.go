/*
Copyright 2020 the Velero contributors.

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

package backup

import (
	"sync"

	"github.com/gobwas/glob"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/velero-io/velero/internal/hook"
	"github.com/velero-io/velero/internal/itemoutcome"
	"github.com/velero-io/velero/internal/resourcepolicies"
	"github.com/velero-io/velero/internal/volume"
	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/itemoperation"
	"github.com/velero-io/velero/pkg/plugin/framework"
	"github.com/velero-io/velero/pkg/util/collections"
)

type itemKey struct {
	resource  string
	namespace string
	name      string
}

// ResolvedResourceFilter holds the materialized filter state for one kind-group
// within a namespace.
type ResolvedResourceFilter struct {
	LabelSelector    labels.Selector
	OrLabelSelectors []labels.Selector
	NameIE           *collections.IncludesExcludes
}

// ResolvedNamespaceFilter holds the materialized filter state for a namespace.
// ResourceFilterMap is keyed by the resolved group-resource string.
type ResolvedNamespaceFilter struct {
	ResourceFilterMap map[string]*ResolvedResourceFilter
	CatchAllFilter    *ResolvedResourceFilter
}

type SynchronizedVSList struct {
	sync.Mutex
	VolumeSnapshotList []*volume.Snapshot
}

func (s *SynchronizedVSList) Add(vs *volume.Snapshot) {
	s.Lock()
	defer s.Unlock()
	s.VolumeSnapshotList = append(s.VolumeSnapshotList, vs)
}

func (s *SynchronizedVSList) Get() []*volume.Snapshot {
	s.Lock()
	defer s.Unlock()
	return s.VolumeSnapshotList
}

// Request is a request for a backup, with all references to other objects
// materialized (e.g. backup/snapshot locations, includes/excludes, etc.)
type Request struct {
	*velerov1api.Backup
	StorageLocation           *velerov1api.BackupStorageLocation
	SnapshotLocations         []*velerov1api.VolumeSnapshotLocation
	NamespaceIncludesExcludes *collections.NamespaceIncludesExcludes
	ResourceIncludesExcludes  collections.IncludesExcludesInterface
	ResourceHooks             []hook.ResourceHook
	ResolvedActions           []framework.BackupItemResolvedActionV2
	ResolvedItemBlockActions  []framework.ItemBlockResolvedAction
	VolumeSnapshots           SynchronizedVSList
	PodVolumeBackups          []*velerov1api.PodVolumeBackup
	BackedUpItems             *backedUpItemsMap
	// MustIncludeAdditionalItemPVCs keeps track of PVCs that are returned as additionalItems
	// by a BackupItemAction plugin with the must-include annotation. This is specifically
	// used to ensure PodVolumeBackups (FSB) are created for these PVCs even when PVCs are
	// excluded by global or fine-grained backup resource filters.
	MustIncludeAdditionalItemPVCs *backedUpItemsMap
	itemOperationsList            *[]*itemoperation.BackupOperation
	itemOperationsLock            sync.Mutex
	ResPolicies                   *resourcepolicies.Policies
	SkippedVolumeTracker          *skipVolumeTracker
	VolumesInformation            volume.BackupVolumesInformation
	WorkerPool                    *ItemBlockWorkerPool

	// ItemOutcomes records the per-item outcome of this backup. It is nil
	// when the feature is disabled for this backup, in which case recording
	// is a no-op.
	ItemOutcomes *itemoutcome.Recorder

	// ClusterScopedFilterMap holds resolved global filters for cluster-scoped resources.
	// Key is the resolved group-resource string.
	ClusterScopedFilterMap map[string]*ResolvedResourceFilter

	// NamespacedFilterMap holds resolved per-namespace filters.
	// Key is either an exact namespace name or a glob pattern.
	NamespacedFilterMap map[string]*ResolvedNamespaceFilter

	// NamespacedFilterPatterns preserves the order of patterns for first-match semantics
	// and caches pre-compiled globs to avoid repeated compilation in the hot path.
	NamespacedFilterPatterns []NamespacedFilterPattern

	// NamespaceFilterCache memoizes the resolved filter for a given namespace.
	// sync.Map is used because item backuppers access this concurrently.
	NamespaceFilterCache sync.Map
}

// NamespacedFilterPattern pairs a namespace pattern string with its pre-compiled
// glob so that GetNamespaceFilter does not recompile on every call.
// Compiled is nil for exact-match (non-glob) patterns, which are looked up
// directly in NamespacedFilterMap.
type NamespacedFilterPattern struct {
	Pattern  string
	Compiled *glob.Pattern
}

// BackupVolumesInformation contains the information needs by generating
// the backup BackupVolumeInfo array.

// GetItemOperationsList returns ItemOperationsList, initializing it if necessary
func (r *Request) GetItemOperationsList() *[]*itemoperation.BackupOperation {
	r.itemOperationsLock.Lock()
	defer r.itemOperationsLock.Unlock()
	return r.itemOperationsListLocked()
}

// AddItemOperation appends an operation to ItemOperationsList. It is safe for concurrent use.
func (r *Request) AddItemOperation(op *itemoperation.BackupOperation) {
	r.itemOperationsLock.Lock()
	defer r.itemOperationsLock.Unlock()
	list := r.itemOperationsListLocked()
	*list = append(*list, op)
}

func (r *Request) itemOperationsListLocked() *[]*itemoperation.BackupOperation {
	if r.itemOperationsList == nil {
		list := []*itemoperation.BackupOperation{}
		r.itemOperationsList = &list
	}
	return r.itemOperationsList
}

// BackupResourceList returns the list of backed up resources grouped by the API
// Version and Kind
func (r *Request) BackupResourceList() map[string][]string {
	return r.BackedUpItems.ResourceMap()
}

func (r *Request) FillVolumesInformation() {
	var skippedVolumes []volume.SkippedVolume

	for _, skippedVolume := range r.SkippedVolumeTracker.Summary() {
		skippedVolumes = append(skippedVolumes, volume.SkippedVolume{
			PVName:       skippedVolume.PVName,
			PVCName:      skippedVolume.PVCName,
			PVCNamespace: skippedVolume.PVCNamespace,
			Reasons:      skippedVolume.SerializeSkipReasons(),
		})
	}

	r.VolumesInformation.SkippedVolumes = skippedVolumes
	r.VolumesInformation.NativeSnapshots = r.VolumeSnapshots.Get()
	r.VolumesInformation.PodVolumeBackups = r.PodVolumeBackups
	r.VolumesInformation.BackupOperations = *r.GetItemOperationsList()
	r.VolumesInformation.BackupName = r.Backup.Name
}

func (r *Request) StopWorkerPool() {
	r.WorkerPool.Stop()
}

// GetNamespaceFilter returns the resolved filter for a namespace, or nil
// if the namespace should use global filters. Uses first-match semantics
// when multiple patterns could match the same namespace, but exact matches
// always take precedence over glob patterns regardless of definition order.
func (r *Request) GetNamespaceFilter(namespace string) *ResolvedNamespaceFilter {
	if r.NamespacedFilterMap == nil {
		return nil
	}

	// 1. Check the concurrent cache first
	if val, ok := r.NamespaceFilterCache.Load(namespace); ok {
		if val == nil {
			return nil
		}
		return val.(*ResolvedNamespaceFilter)
	}

	// 2. Check for exact match first
	if f, ok := r.NamespacedFilterMap[namespace]; ok {
		r.NamespaceFilterCache.Store(namespace, f)
		return f
	}

	// 3. Walk patterns in definition order using pre-compiled globs
	for _, p := range r.NamespacedFilterPatterns {
		if p.Compiled != nil && p.Compiled.Match(namespace) {
			filter := r.NamespacedFilterMap[p.Pattern]
			r.NamespaceFilterCache.Store(namespace, filter)
			return filter
		}
	}

	// 4. Cache the miss
	r.NamespaceFilterCache.Store(namespace, nil)
	return nil
}
