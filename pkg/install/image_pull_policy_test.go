/*
Copyright 2026 The Velero Contributors.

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

package install

import (
	"testing"

	"github.com/stretchr/testify/assert"
	corev1api "k8s.io/api/core/v1"
)

func TestImagePullPolicy(t *testing.T) {
	tests := []struct {
		image string
		want  corev1api.PullPolicy
	}{
		{"velero/velero", corev1api.PullAlways},
		{"velero/velero:latest", corev1api.PullAlways},
		{"velero/velero:v1.0.0", corev1api.PullIfNotPresent},
		{"localhost:5000/velero", corev1api.PullAlways},
		{"localhost:5000/velero:latest", corev1api.PullAlways},
		{"localhost:5000/velero:v1.0.0", corev1api.PullIfNotPresent},
		{"velero/velero@sha256:abc123", corev1api.PullIfNotPresent},
		{"localhost:5000/velero:v1.0.0@sha256:abc123", corev1api.PullIfNotPresent},
		{"localhost:5000/velero:latest@sha256:abc123", corev1api.PullIfNotPresent},
	}
	for _, test := range tests {
		assert.Equal(t, test.want, imagePullPolicy(test.image), test.image)
	}
}
