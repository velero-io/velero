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
	"context"

	"github.com/cockroachdb/errors"
	storagev1api "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	defaultStorageClassAnnotation     = "storageclass.kubernetes.io/is-default-class"
	betaDefaultStorageClassAnnotation = "storageclass.beta.kubernetes.io/is-default-class"
)

// GetVolumeAttributesClassDriver returns the driverName of the named VolumeAttributesClass.
// It reads storage.k8s.io/v1 first and falls back to v1beta1 for clusters that only serve the beta API.
// A NotFound error is returned when the VolumeAttributesClass does not exist in any served version.
func GetVolumeAttributesClassDriver(ctx context.Context, kubeClient kubernetes.Interface, name string) (string, error) {
	vac, err := kubeClient.StorageV1().VolumeAttributesClasses().Get(ctx, name, metav1.GetOptions{})
	if err == nil {
		return vac.DriverName, nil
	}
	if !apierrors.IsNotFound(err) {
		return "", errors.Wrapf(err, "error getting VolumeAttributesClass %s", name)
	}

	// A NotFound from v1 can also mean v1 is not served, so try v1beta1 before giving up.
	betaVAC, betaErr := kubeClient.StorageV1beta1().VolumeAttributesClasses().Get(ctx, name, metav1.GetOptions{})
	if betaErr == nil {
		return betaVAC.DriverName, nil
	}
	if apierrors.IsNotFound(betaErr) {
		return "", err
	}
	return "", errors.Wrapf(betaErr, "error getting VolumeAttributesClass %s", name)
}

// GetStorageClassProvisioner returns the provisioner of the StorageClass a PVC uses.
// A nil storageClassName means the cluster default StorageClass. An empty name means no StorageClass,
// and an empty provisioner is returned. An empty provisioner is also returned when there is no default StorageClass.
func GetStorageClassProvisioner(ctx context.Context, kubeClient kubernetes.Interface, storageClassName *string) (string, error) {
	if storageClassName == nil {
		sc, err := getDefaultStorageClass(ctx, kubeClient)
		if err != nil {
			return "", err
		}
		if sc == nil {
			return "", nil
		}
		return sc.Provisioner, nil
	}

	if *storageClassName == "" {
		return "", nil
	}

	sc, err := kubeClient.StorageV1().StorageClasses().Get(ctx, *storageClassName, metav1.GetOptions{})
	if err != nil {
		return "", errors.Wrapf(err, "error getting StorageClass %s", *storageClassName)
	}
	return sc.Provisioner, nil
}

// getDefaultStorageClass returns the default StorageClass, choosing the same one as the
// DefaultStorageClass admission plugin when there are several: the newest, then by name.
func getDefaultStorageClass(ctx context.Context, kubeClient kubernetes.Interface) (*storagev1api.StorageClass, error) {
	scList, err := kubeClient.StorageV1().StorageClasses().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, errors.Wrap(err, "error listing StorageClasses")
	}

	var defaultSC *storagev1api.StorageClass
	for i := range scList.Items {
		sc := &scList.Items[i]
		if sc.Annotations[defaultStorageClassAnnotation] != "true" && sc.Annotations[betaDefaultStorageClassAnnotation] != "true" {
			continue
		}
		if defaultSC == nil ||
			sc.CreationTimestamp.After(defaultSC.CreationTimestamp.Time) ||
			(sc.CreationTimestamp.Equal(&defaultSC.CreationTimestamp) && sc.Name < defaultSC.Name) {
			defaultSC = sc
		}
	}
	return defaultSC, nil
}
