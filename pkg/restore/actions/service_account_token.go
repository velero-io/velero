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

import "strings"

// isAutoCreatedServiceAccountTokenName reports whether name matches the
// Kubernetes-generated `<saName>-token-<5 lowercase alphanumeric chars>` pattern.
func isAutoCreatedServiceAccountTokenName(name, saName string) bool {
	if saName == "" {
		return false
	}
	suffix, ok := strings.CutPrefix(name, saName+"-token-")
	if !ok || len(suffix) != 5 {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}
