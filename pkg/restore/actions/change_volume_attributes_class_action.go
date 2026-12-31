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

package actions

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/sirupsen/logrus"
	appsv1api "k8s.io/api/apps/v1"
	corev1api "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	storagev1client "k8s.io/client-go/kubernetes/typed/storage/v1"

	"github.com/velero-io/velero/pkg/plugin/framework/common"
	"github.com/velero-io/velero/pkg/plugin/velero"
)

// ChangeVolumeAttributesClassAction updates the VolumeAttributesClass name of a PVC, or of a
// StatefulSet's volumeClaimTemplates, if a mapping is found in the plugin's config map.
// A mapping to an empty value removes the VolumeAttributesClass.
type ChangeVolumeAttributesClassAction struct {
	logger          logrus.FieldLogger
	configMapClient corev1client.ConfigMapInterface
	vacClient       storagev1client.VolumeAttributesClassInterface
}

// NewChangeVolumeAttributesClassAction is the constructor for ChangeVolumeAttributesClassAction.
func NewChangeVolumeAttributesClassAction(
	logger logrus.FieldLogger,
	configMapClient corev1client.ConfigMapInterface,
	vacClient storagev1client.VolumeAttributesClassInterface,
) *ChangeVolumeAttributesClassAction {
	return &ChangeVolumeAttributesClassAction{
		logger:          logger,
		configMapClient: configMapClient,
		vacClient:       vacClient,
	}
}

// AppliesTo returns the resources that ChangeVolumeAttributesClassAction should be run for.
// PVs are not included on purpose: a restored PV reflects the attributes of the backing volume.
func (a *ChangeVolumeAttributesClassAction) AppliesTo() (velero.ResourceSelector, error) {
	return velero.ResourceSelector{
		IncludedResources: []string{"persistentvolumeclaims", "statefulsets"},
	}, nil
}

// Execute updates the item's VolumeAttributesClass name if a mapping is found
// in the config map for the plugin.
func (a *ChangeVolumeAttributesClassAction) Execute(input *velero.RestoreItemActionExecuteInput) (*velero.RestoreItemActionExecuteOutput, error) {
	a.logger.Info("Executing ChangeVolumeAttributesClassAction")
	defer a.logger.Info("Done executing ChangeVolumeAttributesClassAction")

	config, err := common.GetPluginConfig(common.PluginKindRestoreItemAction, "velero.io/change-volume-attributes-class", a.configMapClient)
	if err != nil {
		return nil, err
	}

	if config == nil || len(config.Data) == 0 {
		a.logger.Debug("No VolumeAttributesClass mappings found")
		return velero.NewRestoreItemActionExecuteOutput(input.Item), nil
	}

	obj, ok := input.Item.(*unstructured.Unstructured)
	if !ok {
		return nil, errors.Errorf("object was of unexpected type %T", input.Item)
	}

	log := a.logger.WithFields(map[string]any{
		"kind":      obj.GetKind(),
		"namespace": obj.GetNamespace(),
		"name":      obj.GetName(),
	})

	if obj.GetKind() == "StatefulSet" {
		sts := new(appsv1api.StatefulSet)
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.UnstructuredContent(), sts); err != nil {
			return nil, err
		}

		changed := false
		for i, pvc := range sts.Spec.VolumeClaimTemplates {
			mapped, newVAC, err := a.mapVolumeAttributesClass(log, pvc.Spec.VolumeAttributesClassName, config)
			if err != nil {
				return nil, err
			}
			if !mapped {
				continue
			}

			if newVAC == "" {
				log.Infof("Removing VolumeAttributesClass from volumeClaimTemplate %s", pvc.Name)
				sts.Spec.VolumeClaimTemplates[i].Spec.VolumeAttributesClassName = nil
			} else {
				log.Infof("Updating VolumeAttributesClass of volumeClaimTemplate %s to %s", pvc.Name, newVAC)
				sts.Spec.VolumeClaimTemplates[i].Spec.VolumeAttributesClassName = &newVAC
			}
			changed = true
		}

		if !changed {
			return velero.NewRestoreItemActionExecuteOutput(input.Item), nil
		}

		newObj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(sts)
		if err != nil {
			return nil, errors.Wrap(err, "convert obj to StatefulSet failed")
		}
		obj.Object = newObj
		return velero.NewRestoreItemActionExecuteOutput(obj), nil
	}

	vac, found, err := unstructured.NestedString(obj.UnstructuredContent(), "spec", "volumeAttributesClassName")
	if err != nil {
		return nil, errors.Wrap(err, "error getting item's spec.volumeAttributesClassName")
	}
	if !found {
		log.Debug("Item has no VolumeAttributesClass specified")
		return velero.NewRestoreItemActionExecuteOutput(input.Item), nil
	}

	mapped, newVAC, err := a.mapVolumeAttributesClass(log, &vac, config)
	if err != nil {
		return nil, err
	}
	if !mapped {
		return velero.NewRestoreItemActionExecuteOutput(input.Item), nil
	}

	if newVAC == "" {
		log.Info("Removing item's VolumeAttributesClass")
		unstructured.RemoveNestedField(obj.UnstructuredContent(), "spec", "volumeAttributesClassName")
	} else {
		log.Infof("Updating item's VolumeAttributesClass to %s", newVAC)
		if err := unstructured.SetNestedField(obj.UnstructuredContent(), newVAC, "spec", "volumeAttributesClassName"); err != nil {
			return nil, errors.Wrap(err, "unable to set item's spec.volumeAttributesClassName")
		}
	}

	return velero.NewRestoreItemActionExecuteOutput(obj), nil
}

// mapVolumeAttributesClass returns whether the VolumeAttributesClass has a mapping and the name to use.
// An empty new name means the VolumeAttributesClass should be removed. A non-empty new name must exist in the cluster.
func (a *ChangeVolumeAttributesClassAction) mapVolumeAttributesClass(log logrus.FieldLogger, vac *string, cm *corev1api.ConfigMap) (bool, string, error) {
	if vac == nil || *vac == "" {
		log.Debug("Item has no VolumeAttributesClass specified")
		return false, "", nil
	}

	newVAC, ok := cm.Data[*vac]
	if !ok {
		log.Debugf("No mapping found for VolumeAttributesClass %s", *vac)
		return false, "", nil
	}

	if newVAC == "" {
		return true, "", nil
	}

	if _, err := a.vacClient.Get(context.TODO(), newVAC, metav1.GetOptions{}); err != nil {
		return false, "", errors.Wrapf(err, "error getting VolumeAttributesClass %s from API", newVAC)
	}

	return true, newVAC, nil
}
