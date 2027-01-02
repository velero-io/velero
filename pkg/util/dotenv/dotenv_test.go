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

package dotenv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseValueDoubleQuotedEscapes(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{"real newline escape", `"line1\nline2"`, "line1\nline2"},
		{"real carriage return escape", `"a\rb"`, "a\rb"},
		{"escaped quote", `"say \"hi\""`, `say "hi"`},
		{"escaped backslash", `"a\\b"`, `a\b`},
		// An escaped backslash immediately followed by n/r/" must not combine
		// into the newline/CR/quote escape.
		{"escaped backslash then n", `"a\\nb"`, `a\nb`},
		{"escaped backslash then r", `"x\\rbad"`, `x\rbad`},
		{"windows style path", `"C:\\new\\folder"`, `C:\new\folder`},
		{"unknown escape kept", `"tab\tvalue"`, `tab\tvalue`},
		{"trailing backslash kept", `"end\"`, `end\`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseValue(tc.value); got != tc.want {
				t.Errorf("parseValue(%q) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}

func TestReadDoubleQuotedValue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte(`SECRET="a\\nb"`+"\n"), 0o600); err != nil {
		t.Fatalf("write temp env: %v", err)
	}

	envMap, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if got, want := envMap["SECRET"], `a\nb`; got != want {
		t.Errorf("SECRET = %q, want %q", got, want)
	}
}
