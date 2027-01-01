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
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	fcache "k8s.io/client-go/tools/cache/testing"

	"github.com/velero-io/velero/internal/hook"
	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/builder"
)

// podSource is the source of one pod. watched is true once a watch has started.
type podSource struct {
	*fcache.FakeControllerSource
	watched atomic.Bool
}

func (s *podSource) Watch(options metav1.ListOptions) (watch.Interface, error) {
	w, err := s.FakeControllerSource.Watch(options)
	if err == nil {
		s.watched.Store(true)
	}
	return w, err
}

// podSources serves each pod from its own source, so that a test can change
// one pod without the hooks of the other pod noticing.
type podSources map[string]*podSource

func (s podSources) NewListWatch(_ string, selector fields.Selector) cache.ListerWatcher {
	name, _ := selector.RequiresExactMatch("metadata.name")
	return s[name]
}

// fakeHookExecutor fails the command "fail" and records if a hook ran in pod-b.
type fakeHookExecutor struct {
	ranInPodB atomic.Bool
}

func (e *fakeHookExecutor) ExecutePodCommand(_ logrus.FieldLogger, _ map[string]any, _, podName, _ string, hook *velerov1api.ExecHook) error {
	if podName == "pod-b" {
		e.ranInPodB.Store(true)
	}
	if hook.Command[0] == "fail" {
		return errors.New("command failed")
	}
	return nil
}

// TestRestoreExecHookFailureInAnotherPod checks if the hook of pod-b still runs
// after a hook of pod-a failed. Only a hook with OnError mode Fail may stop it.
func TestRestoreExecHookFailureInAnotherPod(t *testing.T) {
	const (
		unset        = velerov1api.HookErrorMode("")
		continueMode = velerov1api.HookErrorModeContinue
		failMode     = velerov1api.HookErrorModeFail
	)
	execHook := func(command string, onError velerov1api.HookErrorMode) velerov1api.RestoreResourceHook {
		return velerov1api.RestoreResourceHook{Exec: &velerov1api.ExecRestoreHook{
			Container: "app",
			Command:   []string{command},
			OnError:   onError,
		}}
	}
	expiringHook := func(onError velerov1api.HookErrorMode) velerov1api.RestoreResourceHook {
		h := execHook("ok", onError)
		h.Exec.WaitTimeout = metav1.Duration{Duration: 50 * time.Millisecond}
		return h
	}

	start := func(_ *testing.T, source *podSource, pod *corev1api.Pod) {
		pod.Status.ContainerStatuses[0].State = corev1api.ContainerState{Running: &corev1api.ContainerStateRunning{}}
		source.Modify(pod)
	}
	remove := func(t *testing.T, source *podSource, pod *corev1api.Pod) {
		t.Helper()
		// The deletion is only noticed if the pod is already being watched.
		require.Eventually(t, source.watched.Load, 5*time.Second, 5*time.Millisecond)
		source.Delete(pod)
	}
	complete := func(_ *testing.T, source *podSource, pod *corev1api.Pod) {
		pod.Status.Phase = corev1api.PodSucceeded
		source.Modify(pod)
	}
	neverStart := func(*testing.T, *podSource, *corev1api.Pod) {}

	tests := []struct {
		name string
		// hooks are the hooks of pod-a, and changePodA is what happens to it.
		hooks      []velerov1api.RestoreResourceHook
		changePodA func(*testing.T, *podSource, *corev1api.Pod)
		wantFailed int
		wantPodB   bool
	}{
		{"Continue hook fails", []velerov1api.RestoreResourceHook{execHook("fail", continueMode)}, start, 1, true},
		{"hook without OnError fails", []velerov1api.RestoreResourceHook{execHook("fail", unset)}, start, 1, true},
		{"Fail hook fails", []velerov1api.RestoreResourceHook{execHook("fail", failMode)}, start, 1, false},

		{"Continue hook fails, then Fail hook succeeds", []velerov1api.RestoreResourceHook{execHook("fail", continueMode), execHook("ok", failMode)}, start, 1, true},
		{"Continue hook fails, then Fail hook fails", []velerov1api.RestoreResourceHook{execHook("fail", continueMode), execHook("fail", failMode)}, start, 2, false},
		{"Fail hook fails before Continue hook runs", []velerov1api.RestoreResourceHook{execHook("fail", failMode), execHook("ok", continueMode)}, start, 2, false},

		{"Continue hook times out waiting for the container", []velerov1api.RestoreResourceHook{expiringHook(continueMode)}, neverStart, 1, true},
		{"Fail hook times out waiting for the container", []velerov1api.RestoreResourceHook{expiringHook(failMode)}, neverStart, 1, false},
		{"pod is deleted before Continue hook runs", []velerov1api.RestoreResourceHook{execHook("ok", continueMode)}, remove, 1, true},
		{"pod is deleted before Fail hook runs", []velerov1api.RestoreResourceHook{execHook("ok", failMode)}, remove, 1, false},
		{"pod completes before Continue hook runs", []velerov1api.RestoreResourceHook{execHook("ok", continueMode)}, complete, 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			restore := builder.ForRestore("velero", "restore-1").Result()
			restore.Spec.Hooks.Resources = []velerov1api.RestoreResourceHookSpec{{Name: "hook-1", PostHooks: tc.hooks}}

			newPod := func(name string) *corev1api.Pod {
				return builder.ForPod("ns-1", name).
					Containers(&corev1api.Container{Name: "app"}).
					ContainerStatuses(&corev1api.ContainerStatus{Name: "app"}).
					Result()
			}
			podA, podB := newPod("pod-a"), newPod("pod-b")
			// pod-b has a hook of its own, which replaces the hooks of the restore.
			podB.Annotations = map[string]string{"post.hook.restore.velero.io/command": "ok"}

			sources := podSources{
				"pod-a": {FakeControllerSource: fcache.NewFakeControllerSource()},
				"pod-b": {FakeControllerSource: fcache.NewFakeControllerSource()},
			}
			executor := &fakeHookExecutor{}
			tracker := hook.NewMultiHookTracker()
			hwe, err := newHooksWaitExecutor(restore, &hook.DefaultWaitExecHookHandler{ListWatchFactory: sources, PodCommandExecutor: executor})
			require.NoError(t, err)
			defer hwe.hooksCancelFunc()

			for _, pod := range []*corev1api.Pod{podA, podB} {
				sources[pod.Name].Add(pod.DeepCopy())
				hooks, err := hwe.groupHooks(restore.Name, pod, tracker)
				require.NoError(t, err)
				hwe.exec(hooks, pod, tracker, restore.Name)
			}

			tc.changePodA(t, sources["pod-a"], podA.DeepCopy())
			require.Eventually(t, func() bool {
				_, failed := tracker.Stat(restore.Name)
				return failed >= tc.wantFailed
			}, 5*time.Second, 5*time.Millisecond)

			canceled := func() bool { return hwe.hooksContext.Err() != nil }
			if tc.wantPodB {
				require.Never(t, canceled, 100*time.Millisecond, 5*time.Millisecond, "hooks of other pods were canceled")
			} else {
				require.Eventually(t, canceled, 5*time.Second, 5*time.Millisecond, "hooks of other pods were not canceled")
			}

			start(t, sources["pod-b"], podB.DeepCopy())
			require.Eventually(t, func() bool { return tracker.IsComplete(restore.Name) }, 5*time.Second, 5*time.Millisecond)
			assert.Equal(t, tc.wantPodB, executor.ranInPodB.Load())
		})
	}
}
