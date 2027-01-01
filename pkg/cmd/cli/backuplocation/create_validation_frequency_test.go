/*
Copyright the Velero Contributors.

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

package backuplocation

import (
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateOptionsValidateValidationFrequency(t *testing.T) {
	tests := []struct {
		name                string
		validationFrequency time.Duration
		wantErr             string
	}{
		{name: "zero", validationFrequency: 0},
		{name: "positive", validationFrequency: time.Minute},
		{
			name:                "negative",
			validationFrequency: -time.Minute,
			wantErr:             "--validation-frequency must be non-negative",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := NewCreateOptions()
			options.Provider = "aws"
			options.Bucket = "bucket"
			options.ValidationFrequency = tt.validationFrequency

			err := options.Validate(&cobra.Command{}, nil, nil)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.wantErr)
			}
		})
	}
}
