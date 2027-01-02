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
	"strings"

	corev1api "k8s.io/api/core/v1"
)

// imagePullPolicy returns PullAlways for images without a tag or with the
// latest tag, and PullIfNotPresent otherwise. A digest-pinned image is
// immutable, so it never needs to be pulled again. The tag is the part
// after the last colon following the last slash, so a registry port such
// as localhost:5000/velero:v1.0.0 is not mistaken for a tag.
func imagePullPolicy(image string) corev1api.PullPolicy {
	if strings.Contains(image, "@") {
		return corev1api.PullIfNotPresent
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon <= lastSlash {
		return corev1api.PullAlways
	}
	if tag := image[lastColon+1:]; tag == "" || tag == "latest" {
		return corev1api.PullAlways
	}
	return corev1api.PullIfNotPresent
}
