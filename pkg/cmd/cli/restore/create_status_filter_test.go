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
	"testing"

	"github.com/stretchr/testify/require"
	kbclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	factorymocks "github.com/velero-io/velero/pkg/client/mocks"
	"github.com/velero-io/velero/pkg/util"
)

func TestCreateRestoreStatusFilters(t *testing.T) {
	for _, test := range []struct {
		name     string
		flags    []string
		expected *velerov1.RestoreStatusSpec
	}{
		{"default", nil, nil},
		{"include", []string{"--status-include-resources=deployments.apps"}, &velerov1.RestoreStatusSpec{IncludedResources: []string{"deployments.apps"}}},
		{"exclude only", []string{"--status-exclude-resources=configmaps"}, &velerov1.RestoreStatusSpec{ExcludedResources: []string{"configmaps"}}},
		{"include and exclude", []string{"--status-include-resources=*", "--status-exclude-resources=configmaps"}, &velerov1.RestoreStatusSpec{IncludedResources: []string{"*"}, ExcludedResources: []string{"configmaps"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := fake.NewClientBuilder().WithScheme(util.VeleroScheme).
				WithObjects(builder.ForBackup("velero", "source").Result()).Build()
			factory := &factorymocks.Factory{}
			factory.On("Namespace").Return("velero")
			factory.On("KubebuilderWatchClient").Return(client, nil)
			command := NewCreateCommand(factory, "create")
			command.SetArgs(append([]string{"requested", "--from-backup=source"}, test.flags...))
			require.NoError(t, command.Execute())
			created := &velerov1.Restore{}
			require.NoError(t, client.Get(t.Context(), kbclient.ObjectKey{Namespace: "velero", Name: "requested"}, created))
			require.Equal(t, test.expected, created.Spec.RestoreStatus)
		})
	}
}
