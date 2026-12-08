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

package velero

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"

	"github.com/velero-io/velero/test"
)

func Test_getVersionWithoutPatch(t *testing.T) {
	versionTests := []struct {
		caseName string
		version  string
		result   string
	}{
		{
			caseName: "main version",
			version:  "main",
			result:   "main",
		},
		{
			caseName: "release version",
			version:  "release-1.18-dev",
			result:   "v1.18",
		},
		{
			caseName: "tag version",
			version:  "v1.17.2",
			result:   "v1.17",
		},
	}

	for _, test := range versionTests {
		t.Run(test.caseName, func(t *testing.T) {
			res := getVersionWithoutPatch(test.version)
			require.Equal(t, test.result, res)
		})
	}
}

func TestVSpherePluginSelection(t *testing.T) {
	for _, version := range []string{"v1.13.2", "v1.17.2", "v1.18.4", "main"} {
		t.Run(version, func(t *testing.T) {
			images := ImagesMatrix[getVersionWithoutPatch(version)]
			plugins, err := getPluginsByVersion(version, test.Vsphere)
			require.NoError(t, err)
			require.Equal(t, images[test.AWS], plugins)

			for _, hasVSpherePlugin := range []bool{false, true} {
				for _, moveData := range []bool{false, true} {
					config, err := SetImagesToDefaultValues(test.VeleroConfig{
						CloudProvider:    test.Vsphere,
						HasVspherePlugin: hasVSpherePlugin,
						SnapshotMoveData: moveData,
					}, version)
					require.NoError(t, err)
					require.Equal(t, images[test.AWS][0], config.Plugins)
				}
			}
		})
	}
}

func TestV118PluginSelection(t *testing.T) {
	for provider, image := range map[string]string{
		test.AWS:   "velero/velero-plugin-for-aws:v1.14.4",
		test.Azure: "velero/velero-plugin-for-microsoft-azure:v1.14.4",
		test.GCP:   "velero/velero-plugin-for-gcp:v1.14.4",
	} {
		t.Run(provider, func(t *testing.T) {
			plugins, err := getPluginsByVersion("v1.18.4", provider)
			require.NoError(t, err)
			require.Equal(t, []string{image}, plugins)
		})
	}
}

func Test_writeTempCACert(t *testing.T) {
	data := []byte("-----BEGIN CERTIFICATE-----\nnot-a-real-cert\n-----END CERTIFICATE-----\n")

	path, cleanup, err := writeTempCACert(data)
	require.NoError(t, err)
	t.Cleanup(cleanup)

	require.NotEmpty(t, path, "expected a path to the written bundle")

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, data, got, "the bundle handed to the CLI must be the one read back from the BSL")

	cleanup()
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), "cleanup must remove the temporary bundle, got err=%v", err)
}

func Test_createBackupLocationArgs(t *testing.T) {
	// argValue returns the value following flag, and whether flag was present.
	argValue := func(args []string, flag string) (string, bool) {
		for i, a := range args {
			if a == flag && i+1 < len(args) {
				return args[i+1], true
			}
		}
		return "", false
	}

	const (
		namespace = "velero"
		bslName   = "additional-bsl"
		provider  = "aws"
		bucket    = "additional-bucket"
		config    = "region=minio,s3ForcePathStyle=\"true\",s3Url=https://minio.example.com:9000"
		caCert    = "/tmp/minio-certs/public.crt"
	)

	t.Run("emits --cacert when a CA bundle is configured", func(t *testing.T) {
		args := createBackupLocationArgs(
			namespace, bslName, provider, bucket, "", config,
			"bsl-credentials", "creds-aws", caCert,
		)

		require.Equal(t, []string{
			"--namespace", namespace,
			"create", "backup-location", bslName,
			"--provider", provider,
			"--bucket", bucket,
		}, args[:9], "leading subcommand shape changed")

		value, found := argValue(args, "--cacert")
		require.True(t, found, "expected --cacert to be emitted, got %v", args)
		require.Equal(t, caCert, value, "--cacert must be followed by the bundle path")
	})

	t.Run("omits --cacert when no CA bundle is configured", func(t *testing.T) {
		args := createBackupLocationArgs(
			namespace, bslName, provider, bucket, "", config,
			"bsl-credentials", "creds-aws", "",
		)

		_, found := argValue(args, "--cacert")
		require.False(t, found, "did not expect --cacert, got %v", args)
	})
}

func TestVeleroCreateBackupLocationLookupErrors(t *testing.T) {
	const namespace = "velero"
	for _, withDefault := range []bool{false, true} {
		name := "missing default location"
		if withDefault {
			name = "missing certificate secret"
		}
		t.Run(name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			require.NoError(t, corev1api.AddToScheme(scheme))
			require.NoError(t, velerov1.AddToScheme(scheme))
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if withDefault {
				builder.WithObjects(&velerov1.BackupStorageLocation{
					ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: namespace},
					Spec: velerov1.BackupStorageLocationSpec{
						ObjectStorage: &velerov1.ObjectStorageLocation{
							CACertRef: &corev1api.SecretKeySelector{
								LocalObjectReference: corev1api.LocalObjectReference{Name: "missing-ca"},
								Key:                  "ca.crt",
							},
						},
					},
				})
			}
			err := VeleroCreateBackupLocation(t.Context(), builder.Build(),
				"must-not-run-velero", namespace, "additional", "aws", "bucket", "", "", "", "")
			require.Error(t, err)
			if withDefault {
				require.ErrorContains(t, err, "certificate secret missing-ca not found")
			} else {
				require.True(t, apierrors.IsNotFound(err))
			}
		})
	}
}
