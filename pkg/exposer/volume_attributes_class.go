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

package exposer

import (
	"context"

	"github.com/sirupsen/logrus"
	"k8s.io/client-go/kubernetes"

	"github.com/velero-io/velero/pkg/util/kube"
)

// getIntermediatePVCVolumeAttributesClass returns vac when it can be used on an intermediate PVC with the
// given StorageClass, and nil when it is empty or would make provisioning fail: the VAC does not exist or
// belongs to a driver other than the StorageClass provisioner. A performance setting should not fail a
// backup or restore, so the PVC is then created without a VAC and the reason is logged at dropLevel.
// The driver check is skipped when the StorageClass cannot be resolved.
func getIntermediatePVCVolumeAttributesClass(ctx context.Context, kubeClient kubernetes.Interface, vac string, storageClassName *string,
	pvcKind string, dropLevel logrus.Level, log logrus.FieldLogger) *string {
	if vac == "" {
		return nil
	}
	log = log.WithField("volumeAttributesClass", vac)

	driver, err := kube.GetVolumeAttributesClassDriver(ctx, kubeClient, vac)
	if err != nil {
		logAtLevelf(log.WithError(err), dropLevel, "Failed to get the VolumeAttributesClass, creating the %s without it", pvcKind)
		return nil
	}

	provisioner, err := kube.GetStorageClassProvisioner(ctx, kubeClient, storageClassName)
	if err != nil {
		log.WithError(err).Infof("Failed to get the provisioner of the %s's StorageClass, skipping the driver check of the VolumeAttributesClass", pvcKind)
		return &vac
	}

	if provisioner != "" && provisioner != driver {
		logAtLevelf(log, dropLevel, "The VolumeAttributesClass belongs to driver %s, but the StorageClass provisioner is %s, creating the %s without it", driver, provisioner, pvcKind)
		return nil
	}

	return &vac
}

func logAtLevelf(log logrus.FieldLogger, level logrus.Level, format string, args ...any) {
	if level == logrus.InfoLevel {
		log.Infof(format, args...)
		return
	}
	log.Warnf(format, args...)
}
