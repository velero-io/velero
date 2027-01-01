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

package types

import (
	corev1api "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/velero-io/velero/pkg/util/kube"
)

type LoadConcurrency struct {
	// GlobalConfig specifies the concurrency number to all nodes for which per-node config is not specified
	GlobalConfig int `json:"globalConfig,omitempty"`

	// PerNodeConfig specifies the concurrency number to nodes matched by rules
	PerNodeConfig []RuledConfigs `json:"perNodeConfig,omitempty"`

	// PrepareQueueLength specifies the max number of loads that are under expose
	PrepareQueueLength int `json:"prepareQueueLength,omitempty"`
}

type LoadAffinity struct {
	// NodeSelector specifies the label selector to match nodes
	NodeSelector metav1.LabelSelector `json:"nodeSelector"`
}

type RuledConfigs struct {
	// NodeSelector specifies the label selector to match nodes
	NodeSelector metav1.LabelSelector `json:"nodeSelector"`

	// Number specifies the number value associated to the matched nodes
	Number int `json:"number"`
}

type BackupPVC struct {
	// StorageClass is the name of storage class to be used by the backupPVC
	StorageClass string `json:"storageClass,omitempty"`

	// ReadOnly sets the backupPVC's access mode as read only
	ReadOnly bool `json:"readOnly,omitempty"`

	// SPCNoRelabeling sets Spec.SecurityContext.SELinux.Type to "spc_t" for the pod mounting the backupPVC
	// ignored if ReadOnly is false
	SPCNoRelabeling bool `json:"spcNoRelabeling,omitempty"`

	// ReadWriteOncePod sets the backupPVC's access mode to ReadWriteOncePod so the kubelet can use
	// mount-level SELinux labeling (-o context) instead of per-file relabeling, when the CSI driver
	// advertises SELinux mount support.
	// ignored if ReadOnly is true
	ReadWriteOncePod bool `json:"readWriteOncePod,omitempty"`

	// Annotations permits setting annotations for the backupPVC
	Annotations map[string]string `json:"annotations,omitempty"`

	// SecretNames is a list of secret names to copy from the source PVC namespace
	// to the Velero namespace before creating the backupPVC. The secrets are deleted
	// after the DataUpload completes. This is needed for CSI drivers that require
	// namespace-scoped secrets for volume provisioning (e.g., encrypted volumes).
	SecretNames []string `json:"secretNames,omitempty"`

	// ConfigMapNames is a list of configmap names to copy from the source PVC namespace
	// to the Velero namespace before creating the backupPVC. The configmaps are deleted
	// after the DataUpload completes. This is needed for CSI drivers that require
	// namespace-scoped configmaps for volume provisioning (e.g., tenant-specific
	// Vault connection overrides for encrypted volumes).
	ConfigMapNames []string `json:"configMapNames,omitempty"`

	// IntolerateSourceNode specifies whether the backupPVC is allowed to be attached to the
	// same node as the sourcePVC
	IntolerateSourceNode bool `json:"intolerateSourceNode,omitempty"`

	// VolumeAttributesClass is the name of an existing VolumeAttributesClass for the backupPVC.
	// If empty, the backupPVC uses the source volume's VolumeAttributesClass when it fits the backupPVC's storage class.
	VolumeAttributesClass string `json:"volumeAttributesClass,omitempty"`
}

type RestorePVC struct {
	// IgnoreDelayBinding indicates to ignore delay binding the restorePVC when it is in WaitForFirstConsumer mode
	IgnoreDelayBinding bool `json:"ignoreDelayBinding,omitempty"`

	// SecretNames is a list of secret names to copy from the target namespace to the
	// Velero namespace before creating the restorePVC. The secrets are deleted after the
	// DataDownload completes. This is needed for CSI drivers that require namespace-scoped
	// secrets for volume provisioning (e.g., encrypted volumes).
	SecretNames []string `json:"secretNames,omitempty"`

	// ConfigMapNames is a list of configmap names to copy from the target namespace to the
	// Velero namespace before creating the restorePVC. The configmaps are deleted after the
	// DataDownload completes. This is needed for CSI drivers that require namespace-scoped
	// configmaps for volume provisioning (e.g., tenant-specific Vault connection overrides).
	ConfigMapNames []string `json:"configMapNames,omitempty"`
}

type CachePVC struct {
	// StorageClass specifies the storage class for cache PVC
	StorageClass string `json:"storageClass,omitempty"`

	// ResidentThresholdInMB specifies the minimum size of the backup data to create cache PVC
	ResidentThresholdInMB int64 `json:"residentThresholdInMB,omitempty"`

	// VolumeAttributesClass is the name of an existing VolumeAttributesClass for the cache PVC.
	VolumeAttributesClass string `json:"volumeAttributesClass,omitempty"`
}

type CSISnapshotMetadataService struct {
	SAName string `json:"saName,omitempty"`
}

type NodeAgentConfigs struct {
	// LoadConcurrency is the config for data path load concurrency per node.
	LoadConcurrency *LoadConcurrency `json:"loadConcurrency,omitempty"`

	// LoadAffinity is the config for data path load affinity.
	LoadAffinity []*kube.LoadAffinity `json:"loadAffinity,omitempty"`

	// BackupPVCConfig is the config for backupPVC (intermediate PVC) of snapshot data movement
	BackupPVCConfig map[string]BackupPVC `json:"backupPVC,omitempty"`

	// RestoreVCConfig is the config for restorePVC (intermediate PVC) of generic restore
	RestorePVCConfig *RestorePVC `json:"restorePVC,omitempty"`

	// PodResources is the resource config for various types of pods launched by node-agent, i.e., data mover pods.
	PodResources *kube.PodResources `json:"podResources,omitempty"`

	// PriorityClassName is the priority class name for data mover pods created by the node agent
	PriorityClassName string `json:"priorityClassName,omitempty"`

	// PrivilegedFsBackup determines whether to create fs-backup pods as privileged pods
	PrivilegedFsBackup bool `json:"privilegedFsBackup,omitempty"`

	// CachePVCConfig is the config for cachePVC
	CachePVCConfig *CachePVC `json:"cachePVC,omitempty"`

	// PodAnnotations are annotations to be added to pods created by node-agent, i.e., data mover pods.
	PodAnnotations map[string]string `json:"podAnnotations,omitempty"`

	// PodLabels are labels to be added to pods created by node-agent, i.e., data mover pods.
	PodLabels map[string]string `json:"podLabels,omitempty"`

	// CSISnapshotMetadataServiceConfigs is the config for CSI snapshot metadata service
	CSISnapshotMetadataServiceConfigs *CSISnapshotMetadataService `json:"csiSnapshotMetadataServiceConfigs,omitempty"`

	// Tolerations are tolerations to be added to pods created by node-agent, i.e., data mover pods.
	// These are merged with (and deduplicated against) any node-agent DaemonSet tolerations
	// whose key is in util.ThirdPartyTolerations.
	Tolerations []corev1api.Toleration `json:"tolerations,omitempty"`
}
