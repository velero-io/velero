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

package kube

import (
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	storagev1api "k8s.io/api/storage/v1"
	storagev1beta1api "k8s.io/api/storage/v1beta1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	clientTesting "k8s.io/client-go/testing"
)

func TestGetVolumeAttributesClassDriver(t *testing.T) {
	tests := []struct {
		name        string
		kubeObjects []runtime.Object
		reactors    []reactor
		expected    string
		notFound    bool
		expectedErr string
	}{
		{
			name: "found in v1",
			kubeObjects: []runtime.Object{
				&storagev1api.VolumeAttributesClass{ObjectMeta: metav1.ObjectMeta{Name: "gold"}, DriverName: "fake-driver"},
			},
			expected: "fake-driver",
		},
		{
			name: "found only in v1beta1",
			kubeObjects: []runtime.Object{
				&storagev1beta1api.VolumeAttributesClass{ObjectMeta: metav1.ObjectMeta{Name: "gold"}, DriverName: "fake-beta-driver"},
			},
			expected: "fake-beta-driver",
		},
		{
			name:     "not found",
			notFound: true,
		},
		{
			name: "v1 get fails",
			reactors: []reactor{
				{
					verb:     "get",
					resource: "volumeattributesclasses",
					reactorFunc: func(clientTesting.Action) (bool, runtime.Object, error) {
						return true, nil, errors.New("fake-get-error")
					},
				},
			},
			expectedErr: "error getting VolumeAttributesClass gold: fake-get-error",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			kubeClient := fake.NewSimpleClientset(test.kubeObjects...)
			for _, r := range test.reactors {
				kubeClient.Fake.PrependReactor(r.verb, r.resource, r.reactorFunc)
			}

			driver, err := GetVolumeAttributesClassDriver(t.Context(), kubeClient, "gold")
			switch {
			case test.notFound:
				assert.True(t, apierrors.IsNotFound(err))
			case test.expectedErr != "":
				require.EqualError(t, err, test.expectedErr)
			default:
				require.NoError(t, err)
				assert.Equal(t, test.expected, driver)
			}
		})
	}
}

func TestGetStorageClassProvisioner(t *testing.T) {
	now := metav1.Now()
	older := metav1.NewTime(now.Add(-time.Hour))

	sc := func(name, provisioner, annotation string, created metav1.Time) *storagev1api.StorageClass {
		obj := &storagev1api.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: name, CreationTimestamp: created},
			Provisioner: provisioner,
		}
		if annotation != "" {
			obj.Annotations = map[string]string{annotation: "true"}
		}
		return obj
	}

	named := "fake-sc"
	empty := ""

	tests := []struct {
		name        string
		kubeObjects []runtime.Object
		scName      *string
		expected    string
		expectErr   bool
	}{
		{
			name:        "named StorageClass",
			kubeObjects: []runtime.Object{sc(named, "fake-driver", "", now)},
			scName:      &named,
			expected:    "fake-driver",
		},
		{
			name:      "named StorageClass not found",
			scName:    &named,
			expectErr: true,
		},
		{
			name:   "empty name means no StorageClass",
			scName: &empty,
		},
		{
			name:        "nil name without a default StorageClass",
			kubeObjects: []runtime.Object{sc(named, "fake-driver", "", now)},
		},
		{
			name: "nil name uses the newest default StorageClass",
			kubeObjects: []runtime.Object{
				sc("old-default", "old-driver", defaultStorageClassAnnotation, older),
				sc("new-default", "new-driver", defaultStorageClassAnnotation, now),
				sc("not-default", "other-driver", "", now),
			},
			expected: "new-driver",
		},
		{
			name: "nil name breaks ties by name and honors the beta annotation",
			kubeObjects: []runtime.Object{
				sc("b-default", "b-driver", defaultStorageClassAnnotation, now),
				sc("a-default", "a-driver", betaDefaultStorageClassAnnotation, now),
			},
			expected: "a-driver",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			kubeClient := fake.NewSimpleClientset(test.kubeObjects...)

			provisioner, err := GetStorageClassProvisioner(t.Context(), kubeClient, test.scName)
			if test.expectErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.expected, provisioner)
		})
	}
}
