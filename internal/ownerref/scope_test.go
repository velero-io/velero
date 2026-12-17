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
	"fmt"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestScopeValidationAndSourcePrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, scope       string
		baseline, invalid bool
	}{
		{"group", "- group: apps", true, false},
		{"kind", "- group: example.io\n  kind: Parent", false, false},
		{"empty", "- {}", false, true},
		{"malformed", "[", false, true},
		{"unknown field", "- group: apps\n  version: v1", false, true},
		{"pod denied", "- kind: Pod", false, true},
		{"pod baseline denied", "- kind: Pod", true, true},
		{"replica set denied", "- group: apps\n  kind: ReplicaSet", false, true},
		{"replica set baseline denied", "- group: apps\n  kind: ReplicaSet", true, true},
		{"replication controller denied", "- kind: ReplicationController", false, true},
		{"replication controller baseline denied", "- kind: ReplicationController", true, true},
		{"job baseline allowed", "- group: batch\n  kind: Job", true, false},
		{"job per-restore allowed", "- group: batch\n  kind: Job", false, false},
		{"namespace baseline allowed", "- kind: Namespace", true, false},
		{"namespace per-restore allowed", "- group: ''\n  kind: Namespace", false, false},
		{"pvc baseline allowed", "- kind: PersistentVolumeClaim", true, false},
		{"pvc delta", "- kind: PersistentVolumeClaim", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewScope()
			err := s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: tc.scope}}, tc.baseline)
			if tc.invalid {
				require.Error(t, err)
				assert.Empty(t, s.entries)
			} else {
				require.NoError(t, err)
			}
			assert.False(t, s.IsInScope(schema.GroupVersionKind{Group: "apps", Kind: "ReplicaSet"}))
		})
	}
	s := NewScope()
	require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- group: example.io"}}, true))
	assert.True(t, s.IsInScope(schema.GroupVersionKind{Group: "example.io", Version: "v9", Kind: "Anything"}))
	for _, section := range []string{"specRefPaths", "quiesceOnRestore", "unknown"} {
		require.Error(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{section: "[]"}}, false))
	}
}

func TestScopeNamespaceUsesCommonSelection(t *testing.T) {
	namespace := schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}
	for _, baseline := range []bool{false, true} {
		t.Run(fmt.Sprintf("baseline=%t", baseline), func(t *testing.T) {
			s := NewScope()
			assert.False(t, s.IsInScope(namespace))
			assert.False(t, IsDeniedChildGroupKind(namespace.GroupKind()))
			require.Error(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- kind: Namespace\n- kind: Pod"}}, baseline))
			assert.Empty(t, s.entries, "failed validation must not add any inclusions")
			assert.False(t, s.IsInScope(namespace))
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- kind: Namespace"}}, baseline))
			assert.True(t, s.IsInScope(namespace))
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{OutOfScopeConfigKey: "- kind: Namespace"}}, false))
			assert.False(t, s.IsInScope(namespace), "per-restore exclusions win over either inclusion source")
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- kind: Namespace"}}, baseline))
			assert.False(t, s.IsInScope(namespace), "reapplying inclusions must not override exclusions")
			assert.False(t, IsDeniedGroupKind(namespace.GroupKind()), "Namespace must remain eligible as a PVC parent")
		})
	}
	for _, workload := range DenyListGroupKinds {
		assert.True(t, IsDeniedChildGroupKind(workload))
		assert.True(t, IsDeniedGroupKind(workload))
	}
}

func TestScopeExclusionPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, baseline, included, excluded string
		gvk                                schema.GroupVersionKind
		want                               bool
	}{
		{"kind overrides baseline group", "- group: example.io", "", "- group: example.io\n  kind: Child", schema.GroupVersionKind{Group: "example.io", Version: "v2", Kind: "Child"}, false},
		{"kind overrides baseline kind", "- group: example.io\n  kind: Child", "", "- group: example.io\n  kind: Child", schema.GroupVersionKind{Group: "example.io", Kind: "Child"}, false},
		{"kind overrides restore group", "", "- group: example.io", "- group: example.io\n  kind: Child", schema.GroupVersionKind{Group: "example.io", Kind: "Child"}, false},
		{"group overrides both exact inclusions", "- group: example.io\n  kind: Child", "- group: example.io\n  kind: Child", "- group: example.io", schema.GroupVersionKind{Group: "example.io", Version: "v9", Kind: "Child"}, false},
		{"unexcluded sibling", "- group: example.io", "", "- group: example.io\n  kind: Child", schema.GroupVersionKind{Group: "example.io", Kind: "Sibling"}, true},
		{"unexcluded group", "- group: another.io", "", "- group: example.io", schema.GroupVersionKind{Group: "another.io", Kind: "Child"}, true},
		{"PVC exclusion overrides restore inclusion", "", "- kind: PersistentVolumeClaim", "- kind: PersistentVolumeClaim", schema.GroupVersionKind{Version: "v1", Kind: "PersistentVolumeClaim"}, false},
		{"PVC baseline selected", "- kind: PersistentVolumeClaim", "", "", schema.GroupVersionKind{Version: "v1", Kind: "PersistentVolumeClaim"}, true},
		{"PVC baseline excluded", "- kind: PersistentVolumeClaim", "", "- kind: PersistentVolumeClaim", schema.GroupVersionKind{Version: "v1", Kind: "PersistentVolumeClaim"}, false},
		{"PVC default excluded", "", "", "", schema.GroupVersionKind{Version: "v1", Kind: "PersistentVolumeClaim"}, false},
		{"PVC restore selected", "", "- kind: PersistentVolumeClaim", "", schema.GroupVersionKind{Version: "v1", Kind: "PersistentVolumeClaim"}, true},
		{"Job default excluded", "", "", "", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, false},
		{"Job baseline selected", "- group: batch\n  kind: Job", "", "", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, true},
		{"Job restore selected", "", "- group: batch\n  kind: Job", "", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, true},
		{"Job baseline group selected", "- group: batch", "", "", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, true},
		{"Job restore group selected", "", "- group: batch", "", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, true},
		{"Job exclusion overrides baseline group", "- group: batch", "", "- group: batch\n  kind: Job", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, false},
		{"Job exclusion overrides restore inclusion", "", "- group: batch\n  kind: Job", "- group: batch\n  kind: Job", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, false},
		{"batch exclusion overrides Job baseline", "- group: batch\n  kind: Job", "", "- group: batch", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, false},
		{"batch exclusion overrides Job restore", "", "- group: batch\n  kind: Job", "- group: batch", schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}, false},
		{"denied exclusion allowed", "- group: apps", "", "- group: apps\n  kind: ReplicaSet", schema.GroupVersionKind{Group: "apps", Kind: "ReplicaSet"}, false},
		{"deny list still wins", "- group: apps", "", "[]", schema.GroupVersionKind{Group: "apps", Kind: "ReplicaSet"}, false},
		{"empty list preserves baseline", "- group: example.io", "", "[]", schema.GroupVersionKind{Group: "example.io", Kind: "Child"}, true},
		{"empty value preserves baseline", "- group: example.io", "", "", schema.GroupVersionKind{Group: "example.io", Kind: "Child"}, true},
		{"exclusion does not include", "", "", "- group: other.io", schema.GroupVersionKind{Group: "example.io", Kind: "Child"}, false},
		{"duplicate exclusions", "- group: example.io", "", "- group: example.io\n- group: example.io", schema.GroupVersionKind{Group: "example.io", Kind: "Child"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewScope()
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: tc.baseline}}, true))
			data := map[string]string{OutOfScopeConfigKey: tc.excluded}
			if tc.included != "" {
				data[InScopeConfigKey] = tc.included
			}
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: data}, false))
			assert.Equal(t, tc.want, s.IsInScope(tc.gvk))
			// Reapplying a configuration is harmless and cannot restore excluded kinds.
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: data}, false))
			assert.Equal(t, tc.want, s.IsInScope(tc.gvk))
		})
	}
}

func TestScopeExclusionValidationIsAtomic(t *testing.T) {
	for _, tc := range []struct {
		name      string
		data      map[string]string
		baseline  bool
		wantError string
	}{
		{"baseline exclusions", map[string]string{OutOfScopeConfigKey: "- group: example.io"}, true, "server baseline"},
		{"baseline empty list", map[string]string{OutOfScopeConfigKey: "[]"}, true, "server baseline"},
		{"baseline empty value", map[string]string{OutOfScopeConfigKey: ""}, true, "server baseline"},
		{"malformed exclusions", map[string]string{InScopeConfigKey: "- group: added.io", OutOfScopeConfigKey: "["}, false, "outOfScope"},
		{"unknown field", map[string]string{OutOfScopeConfigKey: "- group: example.io\n  version: v1"}, false, "outOfScope"},
		{"empty entry after valid entry", map[string]string{InScopeConfigKey: "- group: added.io", OutOfScopeConfigKey: "- group: example.io\n- {}"}, false, "outOfScope"},
		{"core group needs kind", map[string]string{OutOfScopeConfigKey: "- group: ''"}, false, "outOfScope"},
		{"mapping instead of list", map[string]string{OutOfScopeConfigKey: "group: example.io"}, false, "outOfScope"},
		{"invalid inclusion with valid exclusions", map[string]string{InScopeConfigKey: "[", OutOfScopeConfigKey: "- group: example.io"}, false, "inScope"},
		{"exclusion cannot hide denied inclusion", map[string]string{InScopeConfigKey: "- kind: Pod", OutOfScopeConfigKey: "- kind: Pod"}, false, "deny list"},
		{"unknown section", map[string]string{OutOfScopeConfigKey: "- group: example.io", "deScope": "[]"}, false, "unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewScope()
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{
				InScopeConfigKey: "- group: example.io", OutOfScopeConfigKey: "- group: example.io\n  kind: ExistingExclusion",
			}}, false))
			beforeIncluded, beforeExcluded := maps.Clone(s.entries), maps.Clone(s.excludedEntries)
			require.ErrorContains(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: tc.data}, tc.baseline), tc.wantError)
			assert.Equal(t, beforeIncluded, s.entries)
			assert.Equal(t, beforeExcluded, s.excludedEntries)
		})
	}
}

func TestScopeMatchingAndInclusionUnion(t *testing.T) {
	var absent *Scope
	child := schema.GroupVersionKind{Group: "example.io", Version: "v1", Kind: "Child"}
	assert.False(t, absent.IsInScope(child))
	s := NewScope()
	assert.False(t, s.IsInScope(child))
	require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{
		InScopeConfigKey: "- group: example.io\n  kind: Child\n- group: example.io\n  kind: Child",
	}}, true))
	require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{
		InScopeConfigKey: "- group: other.io\n- kind: PersistentVolumeClaim",
	}}, false))
	assert.Len(t, s.entries, 3, "duplicate inclusions must collapse")
	assert.True(t, s.IsInScope(child))
	child.Version = "v99"
	assert.True(t, s.IsInScope(child), "matching is independent of API version")
	assert.False(t, s.IsInScope(schema.GroupVersionKind{Group: "example.io", Kind: "Sibling"}))
	assert.True(t, s.IsInScope(schema.GroupVersionKind{Group: "other.io", Kind: "Anything"}))
	assert.True(t, s.IsInScope(schema.GroupVersionKind{Kind: "PersistentVolumeClaim"}))
	assert.False(t, s.IsInScope(schema.GroupVersionKind{Group: "unlisted.io", Kind: "Child"}))
}

func TestScopeDeniesChildrenThroughGroupMatching(t *testing.T) {
	for _, gk := range DenyListGroupKinds {
		t.Run(gk.String(), func(t *testing.T) {
			s := NewScope()
			// Core-group wildcards cannot be configured, but broad matching must
			// still never bypass the child deny list.
			s.entries[ScopeEntry{Group: gk.Group}] = struct{}{}
			assert.False(t, s.IsInScope(gk.WithVersion("v1")))
		})
	}
}

func TestScopeHasEligibleChildren(t *testing.T) {
	for _, tc := range []struct {
		name, baseline, included, excluded string
		want                               bool
	}{
		{name: "empty"},
		{name: "explicit empty lists", baseline: "[]", included: "[]", excluded: "[]"},
		{name: "exclusions only", excluded: "- group: example.io"},
		{name: "baseline exact", baseline: "- kind: Namespace", want: true},
		{name: "restore exact", included: "- kind: PersistentVolumeClaim", want: true},
		{name: "exact excluded", baseline: "- kind: Namespace", excluded: "- kind: Namespace"},
		{name: "group excluded", baseline: "- group: example.io", excluded: "- group: example.io"},
		{name: "group excludes exact", included: "- group: example.io\n  kind: Child", excluded: "- group: example.io"},
		{name: "partial group exclusion", baseline: "- group: example.io", excluded: "- group: example.io\n  kind: Child", want: true},
		{name: "all sources excluded", baseline: "- group: example.io", included: "- kind: PersistentVolumeClaim", excluded: "- group: example.io\n- kind: PersistentVolumeClaim"},
		{name: "restore survives", baseline: "- group: example.io", included: "- kind: Secret", excluded: "- group: example.io", want: true},
		{name: "group contains allowed siblings", baseline: "- group: apps", excluded: "- group: apps\n  kind: ReplicaSet", want: true},
		{name: "no backup scan needed", included: "- group: unseen.io\n  kind: Unseen", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewScope()
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: tc.baseline}}, true))
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{
				InScopeConfigKey: tc.included, OutOfScopeConfigKey: tc.excluded,
			}}, false))
			assert.Equal(t, tc.want, s.hasEligibleChildren())
		})
	}
}

func TestScopeInvalidSourcePreservesExistingSelection(t *testing.T) {
	for _, tc := range []struct {
		name string
		cm   corev1api.ConfigMap
	}{
		{"binary data", corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- group: added.io"}, BinaryData: map[string][]byte{"inScope": []byte("[]")}}},
		{"unknown section", corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- group: added.io", "unknown": "[]"}}},
		{"unknown inclusion field", corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- group: added.io\n  version: v1"}}},
		{"invalid later inclusion", corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- group: added.io\n- {}"}}},
		{"denied later inclusion", corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- group: added.io\n- kind: Pod"}}},
		{"duplicate YAML field", corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "- group: added.io\n  group: other.io"}}},
		{"mapping instead of inclusion list", corev1api.ConfigMap{Data: map[string]string{InScopeConfigKey: "group: added.io"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewScope()
			require.NoError(t, s.MergeConfigMap(&corev1api.ConfigMap{Data: map[string]string{
				InScopeConfigKey: "- group: existing.io", OutOfScopeConfigKey: "- group: existing.io\n  kind: Excluded",
			}}, false))
			included, excluded := maps.Clone(s.entries), maps.Clone(s.excludedEntries)
			require.Error(t, s.MergeConfigMap(&tc.cm, false))
			assert.Equal(t, included, s.entries)
			assert.Equal(t, excluded, s.excludedEntries)
		})
	}
}
