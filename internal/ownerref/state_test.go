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

package ownerref

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
)

func TestRegistryCompletionAndConcurrentRegistration(t *testing.T) {
	s := NewState(NewScope())
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			uid := types.UID(strconv.Itoa(i))
			s.Register(uid, UIDMappingRecord{LiveUID: uid, Name: "parent"})
			s.Enqueue(OwnerPatchRequest{Name: string(uid)})
		})
	}
	wg.Wait()
	records, queue := s.Complete()
	require.Len(t, records, 100)
	require.Len(t, queue, 100)
	s.Register("late", UIDMappingRecord{LiveUID: "later"})
	s.Enqueue(OwnerPatchRequest{Name: "late"})
	delete(records, "0")
	records, queue = s.Complete()
	assert.Empty(t, records)
	assert.Empty(t, queue)
}

func TestRegistryRegistrationAndQueueAreIndependent(t *testing.T) {
	scope := NewScope()
	s := NewState(scope)
	assert.Same(t, scope, s.Scope)
	assert.Equal(t, 10*time.Minute, DefaultRelinkTimeout)
	parent := UIDMappingRecord{
		LiveUID: "live-parent", GroupKind: schema.GroupKind{Kind: "Pod"},
		Name: "parent", Namespace: "target", APIVersion: "v1",
	}
	s.Register("backup-parent", parent)
	s.Register("", parent)
	s.Register("missing-live-uid", UIDMappingRecord{Name: "unobserved"})
	s.Enqueue(OwnerPatchRequest{
		Group: "example.io", Version: "v1", Kind: "Child", Name: "child",
		Namespace: "target", RestoredUID: "created-child",
		OriginalOwnerReferences: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: "parent", UID: "backup-parent"}},
	})
	records, queue := s.Complete()
	require.Len(t, records, 1)
	assert.Equal(t, parent, records["backup-parent"], "denied children can still supply parent identities")
	assert.NotContains(t, records, types.UID("live-parent"))
	require.Len(t, queue, 1)
	assert.Equal(t, types.UID("created-child"), queue[0].RestoredUID)
	assert.Equal(t, types.UID("backup-parent"), queue[0].OriginalOwnerReferences[0].UID)
	assert.Nil(t, s.uidMap, "completion must release retained records")
	assert.Nil(t, s.queue, "completion must release the retained queue")
	s.Register("late", parent)
	s.Enqueue(OwnerPatchRequest{Name: "late"})
	assert.Len(t, records, 1)
	assert.Len(t, queue, 1)
	records, queue = s.Complete()
	assert.Nil(t, records)
	assert.Nil(t, queue)
}

func TestRegistryCapturesIndependentCopies(t *testing.T) {
	s := NewState(NewScope())
	versions := []string{"example.io/v1", "example.io/v2"}
	s.Register("backup", UIDMappingRecord{LiveUID: "live", ServedAPIVersions: versions})
	refs := []metav1.OwnerReference{{
		APIVersion: "example.io/v1", Kind: "Parent", Name: "parent", UID: "backup",
		Controller: ptr.To(true), BlockOwnerDeletion: ptr.To(false),
	}}
	s.Enqueue(OwnerPatchRequest{Name: "child", OriginalOwnerReferences: refs})
	versions[0] = "changed/v1"
	*refs[0].Controller = false
	*refs[0].BlockOwnerDeletion = true
	refs[0].UID = "changed"
	records, queue := s.Complete()
	assert.Equal(t, []string{"example.io/v1", "example.io/v2"}, records["backup"].ServedAPIVersions)
	require.Len(t, queue, 1)
	require.Len(t, queue[0].OriginalOwnerReferences, 1)
	ref := queue[0].OriginalOwnerReferences[0]
	assert.Equal(t, types.UID("backup"), ref.UID)
	assert.True(t, *ref.Controller)
	assert.False(t, *ref.BlockOwnerDeletion)
}

func TestCopyReferencesPreservesNilAndEmptyValues(t *testing.T) {
	assert.Nil(t, CopyReferences(nil))
	empty := CopyReferences([]metav1.OwnerReference{})
	require.NotNil(t, empty)
	assert.Empty(t, empty)
	refs := []metav1.OwnerReference{{Name: "parent"}}
	copied := CopyReferences(refs)
	require.Len(t, copied, 1)
	assert.Nil(t, copied[0].Controller)
	assert.Nil(t, copied[0].BlockOwnerDeletion)
	copied[0].Name = "changed"
	assert.Equal(t, "parent", refs[0].Name)
}

func TestRegistryCaptureWithoutCounterpart(t *testing.T) {
	t.Run("registration without queue", func(t *testing.T) {
		s := NewState(NewScope())
		s.Register("backup", UIDMappingRecord{LiveUID: "live"})
		records, queue := s.Complete()
		require.Len(t, records, 1)
		assert.Nil(t, records["backup"].ServedAPIVersions)
		assert.Empty(t, queue)
	})
	t.Run("queue without registration", func(t *testing.T) {
		s := NewState(NewScope())
		s.Enqueue(OwnerPatchRequest{Name: "nil-refs"})
		s.Enqueue(OwnerPatchRequest{Name: "empty-refs", OriginalOwnerReferences: []metav1.OwnerReference{}})
		records, queue := s.Complete()
		assert.Empty(t, records)
		require.Len(t, queue, 2)
		assert.Nil(t, queue[0].OriginalOwnerReferences)
		require.NotNil(t, queue[1].OriginalOwnerReferences)
		assert.Empty(t, queue[1].OriginalOwnerReferences)
	})
	t.Run("empty state", func(t *testing.T) {
		s := NewState(NewScope())
		records, queue := s.Complete()
		assert.Empty(t, records)
		assert.Empty(t, queue)
	})
}
