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
package resourcepolicies

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"

	uploaderutil "github.com/velero-io/velero/pkg/uploader/util"
	"github.com/velero-io/velero/pkg/util/boolptr"
)

func TestCapacityConditionValidate(t *testing.T) {
	testCases := []struct {
		name     string
		capacity *capacity
		wantErr  bool
	}{
		{
			name:     "lower and upper are both zero",
			capacity: &capacity{lower: *resource.NewQuantity(0, resource.DecimalSI), upper: *resource.NewQuantity(0, resource.DecimalSI)},
			wantErr:  false,
		},
		{
			name:     "lower is zero and upper is greater than zero",
			capacity: &capacity{lower: *resource.NewQuantity(0, resource.DecimalSI), upper: *resource.NewQuantity(100, resource.DecimalSI)},
			wantErr:  false,
		},
		{
			name:     "lower is greater than upper",
			capacity: &capacity{lower: *resource.NewQuantity(100, resource.DecimalSI), upper: *resource.NewQuantity(50, resource.DecimalSI)},
			wantErr:  true,
		},
		{
			name:     "lower and upper are equal",
			capacity: &capacity{lower: *resource.NewQuantity(100, resource.DecimalSI), upper: *resource.NewQuantity(100, resource.DecimalSI)},
			wantErr:  false,
		},
		{
			name:     "lower is greater than zero and upper is zero",
			capacity: &capacity{lower: *resource.NewQuantity(100, resource.DecimalSI), upper: *resource.NewQuantity(0, resource.DecimalSI)},
			wantErr:  false,
		},
		{
			name:     "lower and upper are both not zero and lower is less than upper",
			capacity: &capacity{lower: *resource.NewQuantity(100, resource.DecimalSI), upper: *resource.NewQuantity(200, resource.DecimalSI)},
			wantErr:  false,
		},
		{
			name:     "lower and upper are both not zero and lower is equal to upper",
			capacity: &capacity{lower: *resource.NewQuantity(100, resource.DecimalSI), upper: *resource.NewQuantity(100, resource.DecimalSI)},
			wantErr:  false,
		},
		{
			name:     "lower and upper are both not zero and lower is greater than upper",
			capacity: &capacity{lower: *resource.NewQuantity(200, resource.DecimalSI), upper: *resource.NewQuantity(100, resource.DecimalSI)},
			wantErr:  true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			c := &capacityCondition{capacity: *tc.capacity}
			err := c.validate()

			if (err != nil) != tc.wantErr {
				t.Fatalf("Expected error %v, but got error %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	testCases := []struct {
		name    string
		res     *ResourcePolicies
		wantErr bool
	}{
		{
			name: "unknown key in yaml",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"unknown":      "",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "error format of capacity",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "error format of storageClass",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": "ebs-sc",
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "error format of csi",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi":          "aws.efs.csi.driver",
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "error format of csi driver",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi": any(
								map[string]any{
									"driver": []string{"aws.efs.csi.driver"},
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "error format of csi driver volumeAttributes",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi": any(
								map[string]any{
									"driver":           "aws.efs.csi.driver",
									"volumeAttributes": "test",
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "unsupported version",
			res: &ResourcePolicies{
				Version: "v2",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity": "0,10Gi",
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "unsupported action",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "unsupported"},
						Conditions: map[string]any{
							"capacity": "0,10Gi",
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "error format of nfs",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"nfs":          "aws.efs.csi.driver",
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "supported format volume policies only csi driver",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "unsupported format volume policies only csi volumeattributes",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"csi": any(
								map[string]any{
									"volumeAttributes": map[string]string{
										"key1": "value1",
									},
								}),
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "supported format volume policies with csi driver and volumeattributes",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
									"volumeAttributes": map[string]string{
										"key1": "value1",
									},
								}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported format volume policies",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
							"nfs": any(
								map[string]any{
									"server": "192.168.20.90",
									"path":   "/mnt/data/",
								}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported format volume policies, action type snapshot",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "snapshot"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
							"nfs": any(
								map[string]any{
									"server": "192.168.20.90",
									"path":   "/mnt/data/",
								}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported format volume policies, action type fs-backup",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "fs-backup"},
						Conditions: map[string]any{
							"capacity":     "0,10Gi",
							"storageClass": []string{"gp2", "ebs-sc"},
							"csi": any(
								map[string]any{
									"driver": "aws.efs.csi.driver",
								}),
							"nfs": any(
								map[string]any{
									"server": "192.168.20.90",
									"path":   "/mnt/data/",
								}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported format volume policies, action type fs-backup and snapshot",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: Snapshot},
						Conditions: map[string]any{
							"storageClass": []string{"gp2"},
						},
					},
					{
						Action: Action{Type: FSBackup},
						Conditions: map[string]any{
							"nfs": any(
								map[string]any{
									"server": "192.168.20.90",
									"path":   "/mnt/data/",
								}),
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "supported format volume policies with pvcLabels (valid map)",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"pvcLabels": map[string]string{
								"environment": "production",
								"app":         "database",
							},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "error format volume policies with pvcLabels (not a map)",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"pvcLabels": "production",
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: " '*' in the filters of include exclude policy - 1",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"pvcLabels": map[string]string{
								"environment": "production",
								"app":         "database",
							},
						},
					},
				},
				IncludeExcludePolicy: &IncludeExcludePolicy{
					IncludedClusterScopedResources:   []string{"*"},
					ExcludedClusterScopedResources:   []string{"crds"},
					IncludedNamespaceScopedResources: []string{"pods"},
					ExcludedNamespaceScopedResources: []string{"secrets"},
				},
			},
			wantErr: true,
		},
		{
			name: " '*' in the filters of include exclude policy - 2",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"pvcLabels": map[string]string{
								"environment": "production",
								"app":         "database",
							},
						},
					},
				},
				IncludeExcludePolicy: &IncludeExcludePolicy{
					IncludedClusterScopedResources:   []string{"persistentvolumes"},
					ExcludedClusterScopedResources:   []string{"crds"},
					IncludedNamespaceScopedResources: []string{"pods"},
					ExcludedNamespaceScopedResources: []string{"*"},
				},
			},
			wantErr: true,
		},
		{
			name: " dup item in both the include and exclude filters of include exclude policy",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"pvcLabels": map[string]string{
								"environment": "production",
								"app":         "database",
							},
						},
					},
				},
				IncludeExcludePolicy: &IncludeExcludePolicy{
					IncludedClusterScopedResources:   []string{"persistentvolumes"},
					ExcludedClusterScopedResources:   []string{"crds"},
					IncludedNamespaceScopedResources: []string{"pods", "configmaps"},
					ExcludedNamespaceScopedResources: []string{"secrets", "pods"},
				},
			},
			wantErr: true,
		},
		{
			name: " valid volume policies and valid include/exclude policy",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"pvcLabels": map[string]string{
								"environment": "production",
								"app":         "database",
							},
						},
					},
				},
				IncludeExcludePolicy: &IncludeExcludePolicy{
					IncludedClusterScopedResources:   []string{"persistentvolumes"},
					ExcludedClusterScopedResources:   []string{"crds"},
					IncludedNamespaceScopedResources: []string{"pods", "configmaps"},
					ExcludedNamespaceScopedResources: []string{"secrets"},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with valid dataMover velero-fs",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"dataMover": "velero-fs"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with valid dataMover velero-block",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"dataMover": "velero-block"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with valid dataMover velero",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"dataMover": "velero"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with invalid dataMover value",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"dataMover": "unknown-mover"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "snapshot action with non-string dataMover value",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"dataMover": 123},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "dataMover parameter on non-snapshot action is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       FSBackup,
							Parameters: map[string]any{"dataMover": "velero-fs"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "snapshot action without parameters still valid",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action:     Action{Type: Snapshot},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with valid snapshotClass",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"snapshotClass": "my-vsc"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with both snapshotClass and dataMover",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"snapshotClass": "my-vsc", "dataMover": "velero-fs"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshotClass parameter on non-snapshot action is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       FSBackup,
							Parameters: map[string]any{"snapshotClass": "my-vsc"},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "snapshot action with non-string snapshotClass is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"snapshotClass": 123},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "snapshot action with empty snapshotClass is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       Snapshot,
							Parameters: map[string]any{"snapshotClass": ""},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "fs-backup action with exclude list is accepted",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: FSBackup,
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{"/cache/*", "*.tmp"},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with exclude and velero-fs is accepted",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Snapshot,
							Parameters: map[string]any{
								"dataMover": "velero-fs",
							},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{"/cache/*", "*.tmp"},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "snapshot action with exclude and omitted dataMover is accepted",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Snapshot,
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{"*.log"},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "skip action with exclude is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Skip,
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{"*.tmp"},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "custom action with exclude is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Custom,
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{"*.tmp"},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "snapshot action with exclude and velero-block is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Snapshot,
							Parameters: map[string]any{
								"dataMover": "velero-block",
							},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{"*.tmp"},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "empty exclude list is accepted as no-op",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: FSBackup,
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "empty exclude list on skip is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Skip,
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "empty exclude list on snapshot with velero-block is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Snapshot,
							Parameters: map[string]any{
								"dataMover": "velero-block",
							},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "exclude with empty-after-trim entry is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: FSBackup,
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
						Exclude:    []string{"*.tmp", "  "},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "inheritExcludes on fs-backup is accepted",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: FSBackup,
						},
						Conditions:      map[string]any{"storageClass": []string{"gp2"}},
						InheritExcludes: boolptr.False(),
					},
				},
			},
			wantErr: false,
		},
		{
			name: "inheritExcludes on skip is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Skip,
						},
						Conditions:      map[string]any{"storageClass": []string{"gp2"}},
						InheritExcludes: boolptr.False(),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "inheritExcludes on velero-block is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type: Snapshot,
							Parameters: map[string]any{
								"dataMover": "velero-block",
							},
						},
						Conditions:      map[string]any{"storageClass": []string{"gp2"}},
						InheritExcludes: boolptr.False(),
					},
				},
			},
			wantErr: true,
		},
		{
			name: "action parameters with exclude is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       FSBackup,
							Parameters: map[string]any{ExcludeParameter: []string{"*.tmp"}},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "action parameters with inheritExcludes is rejected",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{
							Type:       FSBackup,
							Parameters: map[string]any{InheritExcludesParameter: false},
						},
						Conditions: map[string]any{"storageClass": []string{"gp2"}},
					},
				},
			},
			wantErr: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policies := &Policies{}
			err1 := policies.BuildPolicy(tc.res)
			err2 := policies.Validate()

			if tc.wantErr {
				if err1 == nil && err2 == nil {
					t.Fatalf("Expected error %v, but not get error", tc.wantErr)
				}
			} else {
				if err1 != nil || err2 != nil {
					t.Fatalf("Expected error %v, but got error %v %v", tc.wantErr, err1, err2)
				}
			}
		})
	}
}

func TestValidateForRestore(t *testing.T) {
	testCases := []struct {
		name    string
		res     *ResourcePolicies
		wantErr bool
	}{
		{
			name: "valid restore policies",
			res: &ResourcePolicies{
				Version: "v1",
				ClusterScopedFilterPolicy: &ClusterScopedFilterPolicy{
					ResourceFilters: []ResourceFilter{
						{
							Kinds: []string{"ClusterRole"},
						},
					},
				},
				NamespacedFilterPolicies: []NamespacedFilterPolicy{
					{
						Namespaces: []string{"default"},
						ResourceFilters: []ResourceFilter{
							{
								Kinds: []string{"Pod"},
							},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "unsupported volumePolicies for restore",
			res: &ResourcePolicies{
				Version: "v1",
				VolumePolicies: []VolumePolicy{
					{
						Action: Action{Type: "skip"},
						Conditions: map[string]any{
							"capacity": "10Gi",
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "unsupported includeExcludePolicy for restore",
			res: &ResourcePolicies{
				Version: "v1",
				IncludeExcludePolicy: &IncludeExcludePolicy{
					IncludedClusterScopedResources: []string{"persistentvolumes"},
				},
			},
			wantErr: true,
		},
		{
			name: "wrong version",
			res: &ResourcePolicies{
				Version: "v2",
			},
			wantErr: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			policies := &Policies{}
			err1 := policies.BuildPolicy(tc.res)
			err2 := policies.ValidateForRestore()

			if tc.wantErr {
				if err1 == nil && err2 == nil {
					t.Fatalf("Expected error %v, but not get error", tc.wantErr)
				}
			} else {
				if err1 != nil || err2 != nil {
					t.Fatalf("Expected error %v, but got error %v %v", tc.wantErr, err1, err2)
				}
			}
		})
	}
}

func TestVolumePolicyExcludeLimits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		patterns []string
		wantErr  string
	}{
		{"count", slices.Repeat([]string{"*"}, uploaderutil.MaxExcludePatterns+1), "maximum is 128"},
		{"pattern bytes", []string{strings.Repeat("x", uploaderutil.MaxExcludePatternBytes+1)}, "maximum is 4096 bytes per pattern"},
		{"encoded bytes", slices.Repeat([]string{strings.Repeat("<", 683)}, 16), "maximum is 65536 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Policies{}
			err := p.BuildPolicy(&ResourcePolicies{Version: "v1", VolumePolicies: []VolumePolicy{{
				Conditions: map[string]any{"storageClass": []string{"unmatched"}},
				Action:     Action{Type: FSBackup}, Exclude: tc.patterns,
			}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Validate(); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("policy validation error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
