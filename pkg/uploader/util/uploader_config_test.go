/*
Copyright The Velero Contributors.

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
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
)

func TestStoreBackupConfig(t *testing.T) {
	config := &velerov1api.UploaderConfigForBackup{
		ParallelFilesUpload:  3,
		ParallelBlocksUpload: 7,
	}

	expectedData := map[string]string{
		ParallelFilesUpload:  "3",
		ParallelBlocksUpload: "7",
	}

	result := StoreBackupConfig(config)

	if !reflect.DeepEqual(result, expectedData) {
		t.Errorf("Expected: %v, but got: %v", expectedData, result)
	}
}

func TestStoreRestoreConfig(t *testing.T) {
	var (
		boolTrue  = true
		boolFalse = false
	)
	testCases := []struct {
		name         string
		config       *velerov1api.UploaderConfigForRestore
		expectedData map[string]string
	}{
		{
			name: "WriteSparseFiles is true",
			config: &velerov1api.UploaderConfigForRestore{
				WriteSparseFiles: &boolTrue,
			},
			expectedData: map[string]string{
				WriteSparseFiles: "true",
				DeleteExtraFiles: "false",
			},
		},
		{
			name: "WriteSparseFiles is false",
			config: &velerov1api.UploaderConfigForRestore{
				WriteSparseFiles: &boolFalse,
			},
			expectedData: map[string]string{
				WriteSparseFiles: "false",
				DeleteExtraFiles: "false",
			},
		},
		{
			name: "WriteSparseFiles is nil",
			config: &velerov1api.UploaderConfigForRestore{
				WriteSparseFiles: nil,
			},
			expectedData: map[string]string{
				WriteSparseFiles: "false", // Assuming default value is false for nil case
				DeleteExtraFiles: "false",
			},
		},
		{
			name: "Parallel is set",
			config: &velerov1api.UploaderConfigForRestore{
				ParallelFilesDownload: 5,
			},
			expectedData: map[string]string{
				RestoreConcurrency: "5",
				WriteSparseFiles:   "false",
				DeleteExtraFiles:   "false",
			},
		},
		{
			name: "DeleteExtraFiles is true",
			config: &velerov1api.UploaderConfigForRestore{
				DeleteExtraFiles: &boolTrue,
			},
			expectedData: map[string]string{
				WriteSparseFiles: "false",
				DeleteExtraFiles: "true",
			},
		},
		{
			name: "DeleteExtraFiles is false",
			config: &velerov1api.UploaderConfigForRestore{
				DeleteExtraFiles: &boolFalse,
			},
			expectedData: map[string]string{
				WriteSparseFiles: "false",
				DeleteExtraFiles: "false",
			},
		},
		{
			name: "DeleteExtraFiles is nil",
			config: &velerov1api.UploaderConfigForRestore{
				DeleteExtraFiles: nil,
			},
			expectedData: map[string]string{
				WriteSparseFiles: "false",
				DeleteExtraFiles: "false", // Assuming default value is false for nil case
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := StoreRestoreConfig(tc.config)

			if !reflect.DeepEqual(result, tc.expectedData) {
				t.Errorf("Expected: %v, but got: %v", tc.expectedData, result)
			}
		})
	}
}

func TestGetParallelFilesUpload(t *testing.T) {
	tests := []struct {
		name           string
		uploaderCfg    map[string]string
		expectedResult int
		expectedError  error
	}{
		{
			name:           "Valid ParallelFilesUpload",
			uploaderCfg:    map[string]string{ParallelFilesUpload: "5"},
			expectedResult: 5,
			expectedError:  nil,
		},
		{
			name:           "Missing ParallelFilesUpload",
			uploaderCfg:    map[string]string{},
			expectedResult: 0,
			expectedError:  nil,
		},
		{
			name:           "Invalid ParallelFilesUpload (not a number)",
			uploaderCfg:    map[string]string{ParallelFilesUpload: "invalid"},
			expectedResult: 0,
			expectedError:  errors.Wrap(errors.New("strconv.Atoi: parsing \"invalid\": invalid syntax"), "failed to parse ParallelFilesUpload config"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := GetParallelFilesUpload(test.uploaderCfg)

			if result != test.expectedResult {
				t.Errorf("Expected result %d, but got %d", test.expectedResult, result)
			}

			if (err == nil && test.expectedError != nil) || (err != nil && test.expectedError == nil) || (err != nil && test.expectedError != nil && err.Error() != test.expectedError.Error()) {
				t.Errorf("Expected error '%v', but got '%v'", test.expectedError, err)
			}
		})
	}
}

func TestGetWriteSparseFiles(t *testing.T) {
	tests := []struct {
		name           string
		uploaderCfg    map[string]string
		expectedResult bool
		expectedError  error
	}{
		{
			name:           "Valid WriteSparseFiles (true)",
			uploaderCfg:    map[string]string{WriteSparseFiles: "true"},
			expectedResult: true,
			expectedError:  nil,
		},
		{
			name:           "Valid WriteSparseFiles (false)",
			uploaderCfg:    map[string]string{WriteSparseFiles: "false"},
			expectedResult: false,
			expectedError:  nil,
		},
		{
			name:           "Invalid WriteSparseFiles (not a boolean)",
			uploaderCfg:    map[string]string{WriteSparseFiles: "invalid"},
			expectedResult: false,
			expectedError:  errors.Wrap(errors.New("strconv.ParseBool: parsing \"invalid\": invalid syntax"), "failed to parse WriteSparseFiles config"),
		},
		{
			name:           "Missing WriteSparseFiles",
			uploaderCfg:    map[string]string{},
			expectedResult: false,
			expectedError:  nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := GetWriteSparseFiles(test.uploaderCfg)

			if result != test.expectedResult {
				t.Errorf("Expected result %t, but got %t", test.expectedResult, result)
			}

			if (err == nil && test.expectedError != nil) || (err != nil && test.expectedError == nil) || (err != nil && test.expectedError != nil && err.Error() != test.expectedError.Error()) {
				t.Errorf("Expected error '%v', but got '%v'", test.expectedError, err)
			}
		})
	}
}

func TestGetRestoreConcurrency(t *testing.T) {
	testCases := []struct {
		Name             string
		UploaderCfg      map[string]string
		ExpectedResult   int
		ExpectedError    bool
		ExpectedErrorMsg string
	}{
		{
			Name:           "Valid Configuration",
			UploaderCfg:    map[string]string{RestoreConcurrency: "10"},
			ExpectedResult: 10,
			ExpectedError:  false,
		},
		{
			Name:           "Missing Configuration",
			UploaderCfg:    map[string]string{},
			ExpectedResult: 0,
			ExpectedError:  false,
		},
		{
			Name:             "Invalid Configuration",
			UploaderCfg:      map[string]string{RestoreConcurrency: "not_an_integer"},
			ExpectedResult:   0,
			ExpectedError:    true,
			ExpectedErrorMsg: "failed to parse RestoreConcurrency config: strconv.Atoi: parsing \"not_an_integer\": invalid syntax",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			result, err := GetRestoreConcurrency(tc.UploaderCfg)

			if tc.ExpectedError {
				if err.Error() != tc.ExpectedErrorMsg {
					t.Errorf("Expected error message %s, but got %s", tc.ExpectedErrorMsg, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("Expected no error, but got %v", err)
				}
			}

			if result != tc.ExpectedResult {
				t.Errorf("Expected result %d, but got %d", tc.ExpectedResult, result)
			}
		})
	}
}

func TestGetDeleteExtraFiles(t *testing.T) {
	tests := []struct {
		name           string
		uploaderCfg    map[string]string
		expectedResult bool
		expectedError  error
	}{
		{
			name:           "Valid DeleteExtraFiles (true)",
			uploaderCfg:    map[string]string{DeleteExtraFiles: "true"},
			expectedResult: true,
			expectedError:  nil,
		},
		{
			name:           "Valid DeleteExtraFiles (false)",
			uploaderCfg:    map[string]string{DeleteExtraFiles: "false"},
			expectedResult: false,
			expectedError:  nil,
		},
		{
			name:           "Invalid DeleteExtraFiles (not a boolean)",
			uploaderCfg:    map[string]string{DeleteExtraFiles: "invalid"},
			expectedResult: false,
			expectedError:  errors.Wrap(errors.New("strconv.ParseBool: parsing \"invalid\": invalid syntax"), "failed to parse DeleteExtraFiles config"),
		},
		{
			name:           "Missing DeleteExtraFiles",
			uploaderCfg:    map[string]string{},
			expectedResult: false,
			expectedError:  nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := GetDeleteExtraFiles(test.uploaderCfg)

			if result != test.expectedResult {
				t.Errorf("Expected result %t, but got %t", test.expectedResult, result)
			}

			if (err == nil && test.expectedError != nil) || (err != nil && test.expectedError == nil) || (err != nil && test.expectedError != nil && err.Error() != test.expectedError.Error()) {
				t.Errorf("Expected error '%v', but got '%v'", test.expectedError, err)
			}
		})
	}
}

func TestStoreExclude(t *testing.T) {
	got, err := StoreExclude(nil)
	if err != nil {
		t.Fatalf("StoreExclude(nil) error: %v", err)
	}
	if got != "" {
		t.Errorf("StoreExclude(nil) = %q, want empty", got)
	}

	got, err = StoreExclude([]string{})
	if err != nil {
		t.Fatalf("StoreExclude(empty) error: %v", err)
	}
	if got != "" {
		t.Errorf("StoreExclude(empty) = %q, want empty", got)
	}
}

func TestGetExclude(t *testing.T) {
	tests := []struct {
		name           string
		uploaderCfg    map[string]string
		expectedResult []string
		expectErr      bool
	}{
		{name: "nil configuration"},
		{name: "empty array", uploaderCfg: map[string]string{Exclude: `[]`}, expectedResult: []string{}},
		{name: "null payload", uploaderCfg: map[string]string{Exclude: `null`}},
		{name: "null entry", uploaderCfg: map[string]string{Exclude: `["a",null]`}, expectedResult: []string{"a", ""}},
		{name: "numeric entry", uploaderCfg: map[string]string{Exclude: `[42]`}, expectErr: true},
		{name: "scalar payload", uploaderCfg: map[string]string{Exclude: `"*.tmp"`}, expectErr: true},
		{
			name:        "missing key",
			uploaderCfg: map[string]string{},
		},
		{
			name:        "empty value",
			uploaderCfg: map[string]string{Exclude: "  "},
		},
		{
			name:           "round-trip including comma in pattern",
			uploaderCfg:    map[string]string{Exclude: `["/cache/*","foo,bar.txt","*.tmp"]`},
			expectedResult: []string{"/cache/*", "foo,bar.txt", "*.tmp"},
		},
		{
			name:        "malformed JSON",
			uploaderCfg: map[string]string{Exclude: "not-json"},
			expectErr:   true,
		},
		{
			name:        "JSON object instead of array",
			uploaderCfg: map[string]string{Exclude: `{"files":"*.tmp"}`},
			expectErr:   true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := GetExclude(test.uploaderCfg)
			if test.expectErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(result, test.expectedResult) {
				t.Errorf("got %v, want %v", result, test.expectedResult)
			}
		})
	}
}

func TestStoreExcludeRoundTrip(t *testing.T) {
	patterns := []string{"/cache/*", "foo,bar.txt", "*.tmp", "!keep.tmp", "界", `path\file`, `a"b`, "*.tmp"}
	serialized, err := StoreExclude(patterns)
	if err != nil {
		t.Fatalf("StoreExclude: %v", err)
	}
	got, err := GetExclude(map[string]string{Exclude: serialized})
	if err != nil {
		t.Fatalf("GetExclude: %v", err)
	}
	if !reflect.DeepEqual(got, patterns) {
		t.Errorf("round-trip got %v, want %v", got, patterns)
	}
}

func TestMergeExclude(t *testing.T) {
	got, err := MergeExclude(nil, nil)
	if err != nil {
		t.Fatalf("MergeExclude(nil, nil): %v", err)
	}
	if got != nil {
		t.Errorf("MergeExclude(nil, empty) = %v, want nil", got)
	}

	existing := map[string]string{ParallelFilesUpload: "3", Exclude: `["previous/*"]`}
	got, err = MergeExclude(existing, nil)
	if err != nil {
		t.Fatalf("MergeExclude existing empty: %v", err)
	}
	if !reflect.DeepEqual(got, existing) || got[Exclude] != `["previous/*"]` {
		t.Errorf("empty patterns changed existing configuration: %v", got)
	}

	got, err = MergeExclude(nil, []string{"*.tmp"})
	if err != nil {
		t.Fatalf("MergeExclude nil cfg: %v", err)
	}
	if got[Exclude] != `["*.tmp"]` {
		t.Errorf("got Exclude=%q", got[Exclude])
	}

	existingWithEntries := map[string]string{"ExistingKey": "val", Exclude: `["previous/*"]`}
	got, err = MergeExclude(existingWithEntries, []string{"*.log"})
	if err != nil {
		t.Fatalf("MergeExclude existingWithEntries: %v", err)
	}
	if got["ExistingKey"] != "val" || got[Exclude] != `["*.log"]` {
		t.Errorf("got %v, want ExistingKey preserved and Exclude set", got)
	}
}

func TestExcludePayloadLimits(t *testing.T) {
	boundary := slices.Repeat([]string{strings.Repeat("a", 4093)}, 16)
	boundary[15] = strings.Repeat("a", 4092)
	overBoundary := slices.Clone(boundary)
	overBoundary[15] += "a"
	for _, tc := range []struct {
		name     string
		patterns []string
		wantErr  string
	}{
		{"maximum count", slices.Repeat([]string{"*"}, MaxExcludePatterns), ""},
		{"too many patterns", slices.Repeat([]string{"*"}, MaxExcludePatterns+1), "maximum is 128"},
		{"maximum pattern bytes", []string{strings.Repeat("a", MaxExcludePatternBytes)}, ""},
		{"pattern too long", []string{strings.Repeat("a", MaxExcludePatternBytes+1)}, "maximum is 4096 bytes per pattern"},
		{"UTF-8 byte length", []string{strings.Repeat("界", 1366)}, "maximum is 4096 bytes per pattern"},
		{"maximum JSON bytes", boundary, ""},
		{"one JSON byte too many", overBoundary, "maximum is 65536 bytes"},
		{"JSON escaping exceeds limit", slices.Repeat([]string{strings.Repeat("<", 683)}, 16), "maximum is 65536 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := StoreExclude(tc.patterns)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("StoreExclude error = %v, want %q", err, tc.wantErr)
				}
				if encoded != "" {
					t.Fatal("oversized payload was returned")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.name == "maximum JSON bytes" && len(encoded) != MaxExcludeEncodedBytes {
				t.Fatalf("boundary fixture is %d bytes", len(encoded))
			}
			raw, err := json.Marshal(tc.patterns)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := GetExclude(map[string]string{Exclude: string(raw)})
			if (err != nil) != (tc.wantErr != "") {
				t.Fatalf("GetExclude error = %v, want failure = %v", err, tc.wantErr != "")
			}
			if err == nil && !reflect.DeepEqual(decoded, tc.patterns) {
				t.Fatal("patterns changed")
			}
		})
	}
}

func TestMergeExcludeCombinedLimit(t *testing.T) {
	global := slices.Repeat([]string{"global/*"}, MaxExcludePatterns/2+1)
	local := slices.Repeat([]string{"local/*"}, MaxExcludePatterns/2+1)
	if err := ValidateExclude(global); err != nil {
		t.Fatal(err)
	}
	if err := ValidateExclude(local); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]string{Exclude: `["previous/*"]`, ParallelFilesUpload: "3"}
	before := map[string]string{Exclude: `["previous/*"]`, ParallelFilesUpload: "3"}
	got, err := MergeExclude(cfg, append(global, local...))
	if err == nil || got != nil {
		t.Fatal("combined oversized list was accepted")
	}
	if !reflect.DeepEqual(cfg, before) {
		t.Fatal("configuration was modified on failure")
	}
}
