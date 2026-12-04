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

package backup_test

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/watch"
	kbclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	factorymocks "github.com/velero-io/velero/pkg/client/mocks"
	"github.com/velero-io/velero/pkg/cmd/cli/backup"
	"github.com/velero-io/velero/pkg/cmd/cli/restore"
	"github.com/velero-io/velero/pkg/util"
)

func TestCreateWaitDeletedOperation(t *testing.T) {
	for _, kind := range []string{"backup", "restore"} {
		for _, phase := range []string{"InProgress", "Completed"} {
			t.Run(kind+"/"+phase, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCreateWaitDeletedOperationHelper$")
				// Fake watches do not implement streaming initial events; exercise regular list/watch.
				command.Env = append(os.Environ(), "VELERO_WAIT_DELETED_KIND="+kind,
					"VELERO_WAIT_DELETED_PHASE="+phase, "KUBE_FEATURE_WatchListClient=false")
				logs, err := command.CombinedOutput()
				if phase == "Completed" {
					require.NoError(t, err, "%s", logs)
					require.Contains(t, string(logs), "completed with status: Completed")
				} else {
					require.Error(t, err, "%s", logs)
					var exitError *exec.ExitError
					require.ErrorAs(t, err, &exitError)
					require.Equal(t, 1, exitError.ExitCode(), "wait hung instead of reporting deletion: %s", logs)
					require.Contains(t, string(logs), "was deleted before completion")
				}
			})
		}
	}
}

func TestCreateWaitDeletedOperationHelper(t *testing.T) {
	kind := os.Getenv("VELERO_WAIT_DELETED_KIND")
	if kind == "" {
		t.Skip("subprocess helper")
	}
	created := make(chan struct{})
	var operation kbclient.Object
	client := fake.NewClientBuilder().WithScheme(util.VeleroScheme).
		WithObjects(builder.ForBackup("velero", "source").Result()).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, client kbclient.WithWatch, obj kbclient.Object, opts ...kbclient.CreateOption) error {
				phase := os.Getenv("VELERO_WAIT_DELETED_PHASE")
				switch object := obj.(type) {
				case *velerov1.Backup:
					object.Status.Phase = velerov1.BackupPhase(phase)
				case *velerov1.Restore:
					object.Status.Phase = velerov1.RestorePhase(phase)
				}
				err := client.Create(ctx, obj, opts...)
				operation = obj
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
				if err := client.Delete(ctx, operation); err != nil {
					return nil, err
				}
				watcher := watch.NewRaceFreeFake()
				watcher.Delete(operation.DeepCopyObject())
				return watcher, nil
			},
		}).Build()
	factory := &factorymocks.Factory{}
	factory.On("Namespace").Return("velero")
	factory.On("KubebuilderWatchClient").Return(client, nil)
	command := backup.NewCreateCommand(factory, "create")
	args := []string{"requested", "--wait"}
	if kind == "restore" {
		command = restore.NewCreateCommand(factory, "create")
		args = append(args, "--from-backup=source")
	}
	command.SetArgs(args)
	require.NoError(t, command.Execute())
}
