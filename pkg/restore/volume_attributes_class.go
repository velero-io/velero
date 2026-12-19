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

package restore

import (
	"github.com/cockroachdb/errors"
	"github.com/sirupsen/logrus"
	corev1api "k8s.io/api/core/v1"
	storagev1api "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/velero-io/velero/pkg/client"
	"github.com/velero-io/velero/pkg/discovery"
	"github.com/velero-io/velero/pkg/util/kube"
)

const changeVACActionName = "velero.io/change-volume-attributes-class"

var (
	vacGVR          = schema.GroupVersionResource{Group: "storage.k8s.io", Version: "v1", Resource: "volumeattributesclasses"}
	storageClassGVR = schema.GroupVersionResource{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"}
	pvGVR           = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumes"}
)

// vacChecker finds restored PVCs whose VolumeAttributesClass cannot work in the target cluster:
// the VAC does not exist, or it belongs to a different CSI driver than the PVC's volume.
// It reads through the uncached dynamic client so cluster-scoped informers are not started in
// the Velero server, and caches VAC and StorageClass lookups for the length of the restore.
type vacChecker struct {
	log             logrus.FieldLogger
	dynamicFactory  client.DynamicFactory
	discoveryHelper discovery.Helper

	served  *bool
	clients map[schema.GroupVersionResource]client.Dynamic
	// vacDrivers maps a VAC name to its driverName, or to nil when the VAC does not exist.
	vacDrivers map[string]*string
	// provisioners maps a StorageClass name to its provisioner, or to "" when it cannot be resolved.
	provisioners       map[string]string
	defaultProvisioner *string
}

func newVACChecker(log logrus.FieldLogger, dynamicFactory client.DynamicFactory, discoveryHelper discovery.Helper) *vacChecker {
	return &vacChecker{
		log:             log,
		dynamicFactory:  dynamicFactory,
		discoveryHelper: discoveryHelper,
		clients:         map[schema.GroupVersionResource]client.Dynamic{},
		vacDrivers:      map[string]*string{},
		provisioners:    map[string]string{},
	}
}

// check returns a warning for the PVC, or nil when there is nothing to report.
// volumeName and storageClassName describe the volume the PVC binds to or is provisioned from.
// Lookup failures other than a missing VAC are logged and skip the check.
func (c *vacChecker) check(pvc *corev1api.PersistentVolumeClaim, volumeName string, storageClassName *string) error {
	if pvc.Spec.VolumeAttributesClassName == nil || *pvc.Spec.VolumeAttributesClassName == "" {
		return nil
	}
	vacName := *pvc.Spec.VolumeAttributesClassName
	log := c.log.WithFields(logrus.Fields{
		"pvc":                   kube.NamespaceAndName(pvc),
		"volumeAttributesClass": vacName,
	})

	if !c.isServed() {
		log.Debug("VolumeAttributesClass v1 API is not served, skipping the VolumeAttributesClass check")
		return nil
	}

	vacDriver, err := c.getVACDriver(vacName)
	if err != nil {
		log.WithError(err).Warn("Unable to check the VolumeAttributesClass of the PVC")
		return nil
	}
	if vacDriver == nil {
		return errors.Errorf("PVC %s references VolumeAttributesClass %s, which does not exist in the cluster. Create it, or remap or clear it with the %s RestoreItemAction",
			kube.NamespaceAndName(pvc), vacName, changeVACActionName)
	}

	volumeDriver, err := c.getVolumeDriver(volumeName, storageClassName)
	if err != nil {
		log.WithError(err).Warn("Unable to resolve the CSI driver of the PVC, skipping the VolumeAttributesClass driver check")
		return nil
	}
	if volumeDriver == "" || volumeDriver == *vacDriver {
		return nil
	}

	return errors.Errorf("PVC %s references VolumeAttributesClass %s for driver %s, but its volume uses driver %s. Remap or clear it with the %s RestoreItemAction",
		kube.NamespaceAndName(pvc), vacName, *vacDriver, volumeDriver, changeVACActionName)
}

func (c *vacChecker) isServed() bool {
	if c.served == nil {
		_, _, err := c.discoveryHelper.ResourceFor(vacGVR)
		served := err == nil
		c.served = &served
	}
	return *c.served
}

func (c *vacChecker) client(gvr schema.GroupVersionResource, kind string) (client.Dynamic, error) {
	if cl, ok := c.clients[gvr]; ok {
		return cl, nil
	}
	cl, err := c.dynamicFactory.ClientForGroupVersionResource(gvr.GroupVersion(), metav1.APIResource{Name: gvr.Resource, Kind: kind}, "")
	if err != nil {
		return nil, errors.Wrapf(err, "error getting client for %s", gvr.String())
	}
	c.clients[gvr] = cl
	return cl, nil
}

func (c *vacChecker) getVACDriver(name string) (*string, error) {
	if driver, ok := c.vacDrivers[name]; ok {
		return driver, nil
	}

	cl, err := c.client(vacGVR, "VolumeAttributesClass")
	if err != nil {
		return nil, err
	}
	obj, err := cl.Get(name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		c.vacDrivers[name] = nil
		return nil, nil
	}
	if err != nil {
		return nil, errors.Wrapf(err, "error getting VolumeAttributesClass %s", name)
	}

	driver, _, err := unstructured.NestedString(obj.Object, "driverName")
	if err != nil {
		return nil, errors.Wrapf(err, "error getting driverName of VolumeAttributesClass %s", name)
	}
	c.vacDrivers[name] = &driver
	return &driver, nil
}

// getVolumeDriver returns the CSI driver of the volume. When volumeName is set, the PVC is pre-bound
// and the driver comes from the PV; an empty driver is returned for PVs that are not CSI.
// Otherwise it is the provisioner of the StorageClass, where a nil name means the default StorageClass.
func (c *vacChecker) getVolumeDriver(volumeName string, storageClassName *string) (string, error) {
	if volumeName != "" {
		cl, err := c.client(pvGVR, "PersistentVolume")
		if err != nil {
			return "", err
		}
		obj, err := cl.Get(volumeName, metav1.GetOptions{})
		if err != nil {
			return "", errors.Wrapf(err, "error getting PersistentVolume %s", volumeName)
		}
		driver, _, err := unstructured.NestedString(obj.Object, "spec", "csi", "driver")
		if err != nil {
			return "", errors.Wrapf(err, "error getting CSI driver of PersistentVolume %s", volumeName)
		}
		return driver, nil
	}

	if storageClassName == nil {
		return c.getDefaultProvisioner()
	}
	if *storageClassName == "" {
		return "", nil
	}
	return c.getProvisioner(*storageClassName)
}

func (c *vacChecker) getProvisioner(name string) (string, error) {
	if provisioner, ok := c.provisioners[name]; ok {
		return provisioner, nil
	}

	cl, err := c.client(storageClassGVR, "StorageClass")
	if err != nil {
		return "", err
	}
	obj, err := cl.Get(name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		c.provisioners[name] = ""
		return "", nil
	}
	if err != nil {
		return "", errors.Wrapf(err, "error getting StorageClass %s", name)
	}

	provisioner, _, err := unstructured.NestedString(obj.Object, "provisioner")
	if err != nil {
		return "", errors.Wrapf(err, "error getting provisioner of StorageClass %s", name)
	}
	c.provisioners[name] = provisioner
	return provisioner, nil
}

func (c *vacChecker) getDefaultProvisioner() (string, error) {
	if c.defaultProvisioner != nil {
		return *c.defaultProvisioner, nil
	}

	cl, err := c.client(storageClassGVR, "StorageClass")
	if err != nil {
		return "", err
	}
	list, err := cl.List(metav1.ListOptions{})
	if err != nil {
		return "", errors.Wrap(err, "error listing StorageClasses")
	}

	scs := make([]storagev1api.StorageClass, len(list.Items))
	for i := range list.Items {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(list.Items[i].Object, &scs[i]); err != nil {
			return "", errors.Wrapf(err, "error converting StorageClass %s", list.Items[i].GetName())
		}
	}

	provisioner := ""
	if sc := kube.PickDefaultStorageClass(scs); sc != nil {
		provisioner = sc.Provisioner
	}
	c.defaultProvisioner = &provisioner
	return provisioner, nil
}

// checkUnstructured runs check for the PVC Velero wrote. desired is the PVC as restored and bound is the
// PVC whose spec.volumeName and spec.storageClassName identify the volume, which is the in-cluster PVC
// when an existing one was updated.
func (c *vacChecker) checkUnstructured(desired, bound *unstructured.Unstructured) error {
	if c == nil {
		return nil
	}
	pvc := new(corev1api.PersistentVolumeClaim)
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(desired.UnstructuredContent(), pvc); err != nil {
		c.log.WithError(err).Warnf("Unable to convert PVC %s, skipping the VolumeAttributesClass check", kube.NamespaceAndName(desired))
		return nil
	}
	boundPVC := pvc
	if bound != nil {
		boundPVC = new(corev1api.PersistentVolumeClaim)
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(bound.UnstructuredContent(), boundPVC); err != nil {
			c.log.WithError(err).Warnf("Unable to convert PVC %s, skipping the VolumeAttributesClass check", kube.NamespaceAndName(bound))
			return nil
		}
	}
	return c.check(pvc, boundPVC.Spec.VolumeName, boundPVC.Spec.StorageClassName)
}

func volumeAttributesClassChanged(fromCluster, desired *unstructured.Unstructured) bool {
	current, _, _ := unstructured.NestedString(fromCluster.Object, "spec", "volumeAttributesClassName")
	wanted, _, _ := unstructured.NestedString(desired.Object, "spec", "volumeAttributesClassName")
	return current != wanted
}
