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
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	clientfeatures "k8s.io/client-go/features"
	featuretesting "k8s.io/client-go/features/testing"
	kbclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	factorymocks "github.com/velero-io/velero/pkg/client/mocks"
	"github.com/velero-io/velero/pkg/cmd/util/output"
	"github.com/velero-io/velero/pkg/util"
)

func TestCreateWaitDeletionResult(t *testing.T) {
	// Fake watches support the regular list/watch path, not streaming initial events.
	featuretesting.SetFeatureDuringTest(t, clientfeatures.WatchListClient, false)
	for _, test := range []struct {
		name, phase     string
		deleted, missed bool
	}{
		{"in-progress deletion", "InProgress", true, false},
		{"completed deletion", "Completed", true, false},
		{"completed update", "Completed", false, false},
		{"missed in-progress deletion", "InProgress", true, true},
		{"missed completed deletion", "Completed", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			created := make(chan struct{})
			var operation *velerov1.Restore
			client := fake.NewClientBuilder().WithScheme(util.VeleroScheme).
				WithObjects(builder.ForBackup("velero", "source").Result()).
				WithInterceptorFuncs(interceptor.Funcs{
					Create: func(ctx context.Context, client kbclient.WithWatch, obj kbclient.Object, opts ...kbclient.CreateOption) error {
						operation = obj.(*velerov1.Restore)
						if test.missed {
							operation.Status.Phase = velerov1.RestorePhase(test.phase)
						}
						err := client.Create(ctx, obj, opts...)
						close(created)
						return err
					},
					List: func(ctx context.Context, client kbclient.WithWatch, list kbclient.ObjectList, opts ...kbclient.ListOption) error {
						select {
						case <-created:
						case <-ctx.Done():
							return ctx.Err()
						}
						return client.List(ctx, list, opts...)
					},
					Watch: func(ctx context.Context, client kbclient.WithWatch, _ kbclient.ObjectList, _ ...kbclient.ListOption) (watch.Interface, error) {
						updated := operation.DeepCopy()
						updated.Status.Phase = velerov1.RestorePhase(test.phase)
						watcher := watch.NewRaceFreeFake()
						if test.deleted {
							if err := client.Delete(ctx, operation); err != nil {
								return nil, err
							}
							if test.missed {
								// Expire the watch after deletion: the next list must synthesize a tombstone.
								watcher.Error(&metav1.Status{Reason: metav1.StatusReasonExpired, Code: 410})
							} else {
								watcher.Delete(updated)
							}
						} else {
							watcher.Modify(updated)
						}
						return watcher, nil
					},
				}).Build()
			factory := &factorymocks.Factory{}
			factory.On("Namespace").Return("velero")
			factory.On("KubebuilderWatchClient").Return(client, nil)
			options := NewCreateOptions()
			command := &cobra.Command{}
			options.BindFlags(command.Flags())
			output.BindFlags(command.Flags())
			output.ClearOutputFlagDefault(command)
			options.Wait = true
			options.BackupName = "source"
			require.NoError(t, options.Complete([]string{"requested"}, factory))
			err := options.Run(command, factory)
			if test.deleted && test.phase == "InProgress" {
				require.EqualError(t, err, "restore \"requested\" was deleted before completion")
			} else {
				require.NoError(t, err)
			}
			factory.AssertExpectations(t)
		})
	}
}
