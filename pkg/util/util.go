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

package util

import (
	"crypto/sha256"
	"encoding/hex"
)

func Contains(slice []string, key string) bool {
	for _, i := range slice {
		if i == key {
			return true
		}
	}
	return false
}

// GenerateSha256FromTwoStrings deterministically derives a hex-encoded SHA256
// digest from two strings, for callers that need a stable, collision-resistant
// name suffix derived from two identifiers (e.g. restore UID + VS name, so a
// VS and VSC RIA action can agree on the same VSC name; or backup UID + a VGS
// handle, so repeated processing derives the same object name).
func GenerateSha256FromTwoStrings(a, b string) string {
	sha256Bytes := sha256.Sum256([]byte(a + "/" + b))
	return hex.EncodeToString(sha256Bytes[:])
}
