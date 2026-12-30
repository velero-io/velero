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

package actions

import (
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/sirupsen/logrus"
	corev1api "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/velero-io/velero/pkg/kuberesource"
	"github.com/velero-io/velero/pkg/plugin/velero"
	"github.com/velero-io/velero/pkg/util/kube"
)

// serviceAccountTokenMountPath is where Kubernetes mounts the token of the pod's service account.
const serviceAccountTokenMountPath = "/var/run/secrets/kubernetes.io/serviceaccount" //nolint:gosec // This is a path, not a credential.

type PodAction struct {
	logger logrus.FieldLogger
}

func NewPodAction(logger logrus.FieldLogger) *PodAction {
	return &PodAction{logger: logger}
}

func (a *PodAction) AppliesTo() (velero.ResourceSelector, error) {
	return velero.ResourceSelector{
		IncludedResources: []string{"pods"},
	}, nil
}

func (a *PodAction) Execute(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
	pod := new(corev1api.Pod)
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(input.Item.UnstructuredContent(), pod); err != nil {
		return nil, errors.WithStack(err)
	}

	pod.Spec.NodeName = ""
	pod.Spec.Priority = nil

	tokenVolumes := sets.New[string]()
	var preservedVolumes []corev1api.Volume
	for _, vol := range pod.Spec.Volumes {
		if isServiceAccountTokenVolume(pod, vol.Name) {
			tokenVolumes.Insert(vol.Name)
		} else {
			preservedVolumes = append(preservedVolumes, vol)
		}
	}
	pod.Spec.Volumes = preservedVolumes

	pod.Spec.Containers = filterContainerVolumeMounts(pod.Spec.Containers, tokenVolumes)
	pod.Spec.InitContainers = filterContainerVolumeMounts(pod.Spec.InitContainers, tokenVolumes)
	pod.Spec.EphemeralContainers = filterEphemeralContainerVolumeMounts(pod.Spec.EphemeralContainers, tokenVolumes)

	res, err := runtime.DefaultUnstructuredConverter.ToUnstructured(pod)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	restoreExecuteOutput := velero.NewRestoreItemActionExecuteOutput(&unstructured.Unstructured{Object: res})
	if pod.Spec.PriorityClassName != "" {
		a.logger.Infof("Adding priorityclass %s to AdditionalItems", pod.Spec.PriorityClassName)
		restoreExecuteOutput.AdditionalItems = []velero.ResourceIdentifier{
			{GroupResource: kuberesource.PriorityClasses, Name: pod.Spec.PriorityClassName}}
	}
	return restoreExecuteOutput, nil
}

// isServiceAccountTokenVolume returns whether Kubernetes added the volume to the pod to mount the token
// of its service account. The volume is named after the token secret, which may be a manually created one,
// so also check whether it is mounted where Kubernetes mounts the token.
func isServiceAccountTokenVolume(pod *corev1api.Pod, volumeName string) bool {
	if kube.IsAutoCreatedTokenName(pod.Spec.ServiceAccountName, volumeName) {
		return true
	}
	if !strings.HasPrefix(volumeName, pod.Spec.ServiceAccountName+"-token-") {
		return false
	}
	for _, container := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		for _, mount := range container.VolumeMounts {
			if mount.Name == volumeName && mount.MountPath == serviceAccountTokenMountPath {
				return true
			}
		}
	}
	return false
}

func filterVolumeMounts(mounts []corev1api.VolumeMount, tokenVolumes sets.Set[string]) []corev1api.VolumeMount {
	var preserved []corev1api.VolumeMount
	for _, mount := range mounts {
		if !tokenVolumes.Has(mount.Name) {
			preserved = append(preserved, mount)
		}
	}
	return preserved
}

func filterContainerVolumeMounts(containers []corev1api.Container, tokenVolumes sets.Set[string]) []corev1api.Container {
	for i, container := range containers {
		containers[i].VolumeMounts = filterVolumeMounts(container.VolumeMounts, tokenVolumes)
	}
	return containers
}

func filterEphemeralContainerVolumeMounts(containers []corev1api.EphemeralContainer, tokenVolumes sets.Set[string]) []corev1api.EphemeralContainer {
	for i, container := range containers {
		containers[i].VolumeMounts = filterVolumeMounts(container.VolumeMounts, tokenVolumes)
	}
	return containers
}
