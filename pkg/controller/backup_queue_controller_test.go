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

package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	//metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlClient "sigs.k8s.io/controller-runtime/pkg/client"

	//"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
	velerotest "github.com/velero-io/velero/pkg/test"
)

func TestBackupQueueReconciler(t *testing.T) {
	scheme := runtime.NewScheme()
	velerov1api.AddToScheme(scheme)

	tests := []struct {
		name                string
		priorBackups        []*velerov1api.Backup
		namespaces          []string
		backup              *velerov1api.Backup
		concurrentBackups   int
		expectError         bool
		expectPhase         velerov1api.BackupPhase
		expectQueuePosition int
	}{
		{
			name:                "New Backup gets queued",
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 1,
		},
		{
			name:        "InProgress Backup is ignored",
			backup:      builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).Result(),
			expectPhase: velerov1api.BackupPhaseInProgress,
		},
		{
			name: "Second New Backup gets queued with queuePosition 2",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result(),
			},
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-12").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 2,
		},
		{
			name:        "Queued Backup moves to ReadyToStart if no others are running",
			backup:      builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseQueued).Result(),
			expectPhase: velerov1api.BackupPhaseReadyToStart,
		},
		{
			name: "Queued Backup remains queued if no spaces available",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).Result(),
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-12").Phase(velerov1api.BackupPhaseInProgress).Result(),
			},
			concurrentBackups:   2,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 1,
		},
		{
			name: "Queued Backup remains queued if no spaces available including ReadyToStart",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).Result(),
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-12").Phase(velerov1api.BackupPhaseReadyToStart).Result(),
			},
			concurrentBackups:   2,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 1,
		},
		{
			name: "Queued Backup remains queued if earlier runnable backup is also queued",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).Result(),
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-12").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result(),
			},
			concurrentBackups:   3,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(2).Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 2,
		},
		{
			name: "Queued Backup remains queued if in conflict with running backup",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).IncludedNamespaces("foo").Result(),
			},
			namespaces:          []string{"foo"},
			concurrentBackups:   3,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).IncludedNamespaces("foo").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 1,
		},
		{
			name: "Queued Backup remains queued if in conflict with ReadyToStart backup",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseReadyToStart).IncludedNamespaces("foo").Result(),
			},
			namespaces:          []string{"foo"},
			concurrentBackups:   3,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).IncludedNamespaces("foo").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 1,
		},
		{
			name: "Queued Backup remains queued if in conflict with earlier queued backup",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).IncludedNamespaces("foo").Result(),
			},
			namespaces:          []string{"foo", "bar"},
			concurrentBackups:   3,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(2).IncludedNamespaces("foo", "bar").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 2,
		},
		{
			name: "Queued Backup remains queued if earlier non-ns-conflict backup exists",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).IncludedNamespaces("bar").Result(),
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-12").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).IncludedNamespaces("foo").Result(),
			},
			namespaces:          []string{"foo", "bar", "baz"},
			concurrentBackups:   3,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(2).IncludedNamespaces("baz").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 2,
		},
		{
			name: "Running all-namespace backup conflicts with queued one-namespace backup ",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).IncludedNamespaces("*").Result(),
			},
			namespaces:          []string{"foo", "bar"},
			concurrentBackups:   3,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).IncludedNamespaces("foo").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 1,
		},
		{
			name: "Running one-namespace backup conflicts with queued all-namespace backup ",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).IncludedNamespaces("bar").Result(),
			},
			namespaces:          []string{"foo", "bar"},
			concurrentBackups:   3,
			backup:              builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).IncludedNamespaces("*").Result(),
			expectPhase:         velerov1api.BackupPhaseQueued,
			expectQueuePosition: 1,
		},
		{
			name: "Queued Backup moves to ReadyToStart if running count < concurrentBackups",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseInProgress).Result(),
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-12").Phase(velerov1api.BackupPhaseInProgress).Result(),
			},
			concurrentBackups: 3,
			backup:            builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result(),
			expectPhase:       velerov1api.BackupPhaseReadyToStart,
		},
		{
			name: "Queued Backup moves to ReadyToStart if running count < concurrentBackups and no ns conflict found",
			priorBackups: []*velerov1api.Backup{
				builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseReadyToStart).IncludedNamespaces("foo").Result(),
			},
			namespaces:        []string{"foo", "bar"},
			concurrentBackups: 3,
			backup:            builder.ForBackup(velerov1api.DefaultNamespace, "backup-20").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).IncludedNamespaces("bar").Result(),
			expectPhase:       velerov1api.BackupPhaseReadyToStart,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.backup == nil {
				return
			}

			backupTracker := NewBackupTracker()
			initObjs := []runtime.Object{}
			for _, priorBackup := range test.priorBackups {
				initObjs = append(initObjs, priorBackup)
				if priorBackup.Status.Phase == velerov1api.BackupPhaseReadyToStart {
					backupTracker.AddReadyToStart(priorBackup.Namespace, priorBackup.Name)
				} else if priorBackup.Status.Phase == velerov1api.BackupPhaseInProgress {
					backupTracker.Add(priorBackup.Namespace, priorBackup.Name)
				}
			}
			for _, ns := range test.namespaces {
				initObjs = append(initObjs, builder.ForNamespace(ns).Result())
			}
			initObjs = append(initObjs, test.backup)

			fakeClient := velerotest.NewFakeControllerRuntimeClient(t, initObjs...)
			logger := logrus.New()
			log := logger.WithField("controller", "backup-queue-test")
			r := NewBackupQueueReconciler(fakeClient, scheme, log, test.concurrentBackups, backupTracker)
			req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: test.backup.Namespace, Name: test.backup.Name}}
			res, err := r.Reconcile(t.Context(), req)
			gotErr := err != nil
			require.NoError(t, err)
			assert.Equal(t, ctrl.Result{}, res)
			assert.Equal(t, test.expectError, gotErr)
			backupAfter := velerov1api.Backup{}
			err = fakeClient.Get(t.Context(), types.NamespacedName{
				Namespace: test.backup.Namespace,
				Name:      test.backup.Name,
			}, &backupAfter)

			require.NoError(t, err)
			assert.Equal(t, test.expectPhase, backupAfter.Status.Phase)
			assert.Equal(t, test.expectQueuePosition, backupAfter.Status.QueuePosition)
		})
	}
}

// TestBackupQueueReconcilerTrackerNotLeakedWhenBackupCompletesDuringPatch verifies the fix for
// https://github.com/velero-io/velero/issues/10519: if backupReconciler picks up the
// ReadyToStart phase change (e.g. because the backup fails validation immediately) and calls
// BackupTracker.Add/Delete before backupQueueReconciler reaches its own AddReadyToStart call,
// the queue controller must not re-insert a tracker entry nobody will ever delete.
func TestBackupQueueReconcilerTrackerNotLeakedWhenBackupCompletesDuringPatch(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, velerov1api.AddToScheme(scheme))

	backup := builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result()
	backupTracker := NewBackupTracker()

	fakeClient := velerotest.NewFakeControllerRuntimeClientBuilder(t).
		WithRuntimeObjects(backup).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c ctrlClient.WithWatch, obj ctrlClient.Object, patch ctrlClient.Patch, opts ...ctrlClient.PatchOption) error {
				if err := c.Patch(ctx, obj, patch, opts...); err != nil {
					return err
				}
				// Simulate backupReconciler racing ahead of this goroutine: it sees
				// the ReadyToStart patch land, runs, and immediately completes the
				// backup (e.g. FailedValidation), calling Add then its deferred
				// Delete before backupQueueReconciler's next statement executes.
				if b, ok := obj.(*velerov1api.Backup); ok && b.Status.Phase == velerov1api.BackupPhaseReadyToStart {
					backupTracker.Add(b.Namespace, b.Name)
					backupTracker.Delete(b.Namespace, b.Name)
				}
				return nil
			},
		}).
		Build()

	logger := logrus.New()
	log := logger.WithField("controller", "backup-queue-test")
	r := NewBackupQueueReconciler(fakeClient, scheme, log, 1, backupTracker)
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: backup.Namespace, Name: backup.Name}}
	_, err := r.Reconcile(t.Context(), req)
	require.NoError(t, err)

	assert.Equal(t, 0, backupTracker.RunningCount(),
		"tracker entry must not be leaked when a racing reconcile completes the backup before AddReadyToStart runs")
}

// TestBackupQueueReconcilerTrackerRolledBackWhenPatchFails verifies that if the
// ReadyToStart patch itself fails, the AddReadyToStart call made just before it is
// rolled back via Delete, so a failed patch doesn't itself permanently consume a
// concurrency slot.
func TestBackupQueueReconcilerTrackerRolledBackWhenPatchFails(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, velerov1api.AddToScheme(scheme))

	backup := builder.ForBackup(velerov1api.DefaultNamespace, "backup-11").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result()
	backupTracker := NewBackupTracker()

	patchErr := errors.New("simulated patch failure")
	fakeClient := velerotest.NewFakeControllerRuntimeClientBuilder(t).
		WithRuntimeObjects(backup).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c ctrlClient.WithWatch, obj ctrlClient.Object, patch ctrlClient.Patch, opts ...ctrlClient.PatchOption) error {
				if b, ok := obj.(*velerov1api.Backup); ok && b.Status.Phase == velerov1api.BackupPhaseReadyToStart {
					return patchErr
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}).
		Build()

	logger := logrus.New()
	log := logger.WithField("controller", "backup-queue-test")
	r := NewBackupQueueReconciler(fakeClient, scheme, log, 1, backupTracker)
	req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: backup.Namespace, Name: backup.Name}}
	_, err := r.Reconcile(t.Context(), req)
	require.Error(t, err)

	assert.Equal(t, 0, backupTracker.RunningCount(),
		"tracker entry must be rolled back when the ReadyToStart patch fails")
}

func countLogEntriesByLevel(hook *logrustest.Hook, level logrus.Level) []*logrus.Entry {
	var entries []*logrus.Entry
	for _, entry := range hook.AllEntries() {
		if entry.Level == level {
			entries = append(entries, entry)
		}
	}
	return entries
}

func TestBackupQueueReconcilerConcurrencyWarning(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, velerov1api.AddToScheme(scheme))

	t.Run("emits deduplicated warning when queued behind default concurrent-backups=1 and clears after dequeue", func(t *testing.T) {
		running := builder.ForBackup(velerov1api.DefaultNamespace, "backup-running").Phase(velerov1api.BackupPhaseInProgress).Result()
		queued := builder.ForBackup(velerov1api.DefaultNamespace, "backup-queued").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result()

		backupTracker := NewBackupTracker()
		backupTracker.Add(running.Namespace, running.Name)

		fakeClient := velerotest.NewFakeControllerRuntimeClient(t, running, queued)
		logger, hook := logrustest.NewNullLogger()
		r := NewBackupQueueReconciler(fakeClient, scheme, logger, 1, backupTracker)

		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: queued.Namespace, Name: queued.Name}}

		// First reconcile while running slot is occupied should warn once.
		_, err := r.Reconcile(t.Context(), req)
		require.NoError(t, err)
		warnings := countLogEntriesByLevel(hook, logrus.WarnLevel)
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0].Message, "--concurrent-backups")

		// Subsequent reconcile for the same queued backup must not emit duplicate warnings.
		_, err = r.Reconcile(t.Context(), req)
		require.NoError(t, err)
		assert.Len(t, countLogEntriesByLevel(hook, logrus.WarnLevel), 1)

		// Finish the running backup so the queued backup dequeues, clearing its warned state.
		backupTracker.Delete(running.Namespace, running.Name)
		_, err = r.Reconcile(t.Context(), req)
		require.NoError(t, err)
		assert.Len(t, countLogEntriesByLevel(hook, logrus.WarnLevel), 1)

		// If the backup enters Queued again while the slot is occupied, it must warn again
		// (proving clearQueuedWarning removed the previous entry on dequeue).
		require.NoError(t, fakeClient.Get(t.Context(), req.NamespacedName, queued))
		queued.Status.Phase = velerov1api.BackupPhaseQueued
		queued.Status.QueuePosition = 1
		require.NoError(t, fakeClient.Update(t.Context(), queued))
		backupTracker.Delete(queued.Namespace, queued.Name)
		backupTracker.Add(running.Namespace, running.Name)

		_, err = r.Reconcile(t.Context(), req)
		require.NoError(t, err)
		assert.Len(t, countLogEntriesByLevel(hook, logrus.WarnLevel), 2)
	})

	t.Run("does not warn when concurrent-backups is already greater than 1", func(t *testing.T) {
		running1 := builder.ForBackup(velerov1api.DefaultNamespace, "backup-running-1").Phase(velerov1api.BackupPhaseInProgress).Result()
		running2 := builder.ForBackup(velerov1api.DefaultNamespace, "backup-running-2").Phase(velerov1api.BackupPhaseInProgress).Result()
		queued := builder.ForBackup(velerov1api.DefaultNamespace, "backup-queued").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result()

		backupTracker := NewBackupTracker()
		backupTracker.Add(running1.Namespace, running1.Name)
		backupTracker.Add(running2.Namespace, running2.Name)

		fakeClient := velerotest.NewFakeControllerRuntimeClient(t, running1, running2, queued)
		logger, hook := logrustest.NewNullLogger()
		r := NewBackupQueueReconciler(fakeClient, scheme, logger, 2, backupTracker)

		req := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: queued.Namespace, Name: queued.Name}}
		_, err := r.Reconcile(t.Context(), req)
		require.NoError(t, err)

		assert.Empty(t, countLogEntriesByLevel(hook, logrus.WarnLevel))
		assert.NotEmpty(t, countLogEntriesByLevel(hook, logrus.InfoLevel))
	})

	t.Run("tracks by UID, lazily initializes map, and prunes entries for backups no longer queued", func(t *testing.T) {
		running := builder.ForBackup(velerov1api.DefaultNamespace, "backup-running").Phase(velerov1api.BackupPhaseInProgress).Result()
		queued1 := builder.ForBackup(velerov1api.DefaultNamespace, "backup-queued-1").Phase(velerov1api.BackupPhaseQueued).QueuePosition(1).Result()
		queued1.UID = types.UID("uid-queued-1")
		queued2 := builder.ForBackup(velerov1api.DefaultNamespace, "backup-queued-2").Phase(velerov1api.BackupPhaseQueued).QueuePosition(2).Result()
		queued2.UID = types.UID("uid-queued-2")

		backupTracker := NewBackupTracker()
		backupTracker.Add(running.Namespace, running.Name)

		fakeClient := velerotest.NewFakeControllerRuntimeClient(t, running, queued1, queued2)
		logger, hook := logrustest.NewNullLogger()
		// Construct with nil warnedQueued to exercise lazy map initialization.
		r := &backupQueueReconciler{
			Client:            fakeClient,
			Scheme:            scheme,
			logger:            logger,
			concurrentBackups: 1,
			backupTracker:     backupTracker,
		}

		req1 := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: queued1.Namespace, Name: queued1.Name}}
		_, err := r.Reconcile(t.Context(), req1)
		require.NoError(t, err)
		require.Len(t, countLogEntriesByLevel(hook, logrus.WarnLevel), 1)
		assert.Contains(t, r.warnedQueued, string(queued1.UID))

		// Remove queued1 from the Queued phase without going through dequeue/clearQueuedWarning.
		require.NoError(t, fakeClient.Delete(t.Context(), queued1))

		req2 := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: queued2.Namespace, Name: queued2.Name}}
		_, err = r.Reconcile(t.Context(), req2)
		require.NoError(t, err)
		assert.Len(t, countLogEntriesByLevel(hook, logrus.WarnLevel), 2)
		assert.NotContains(t, r.warnedQueued, string(queued1.UID))
		assert.Contains(t, r.warnedQueued, string(queued2.UID))
	})
}
