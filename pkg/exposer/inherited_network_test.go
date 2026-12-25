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

package exposer

import (
	"testing"
	"time"

	snapshotFake "github.com/kubernetes-csi/external-snapshotter/client/v8/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1api "k8s.io/api/apps/v1"
	corev1api "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	velerotest "github.com/velero-io/velero/pkg/test"
	"github.com/velero-io/velero/pkg/util/kube"
)

// networkSettings holds the pod level name resolution settings that the hosting pods
// inherit from the node-agent pod template.
type networkSettings struct {
	hostAliases []corev1api.HostAlias
	dnsPolicy   corev1api.DNSPolicy
	dnsConfig   *corev1api.PodDNSConfig
}

var (
	linuxNetworkSettings = networkSettings{
		hostAliases: []corev1api.HostAlias{
			{
				IP:        "10.0.0.10",
				Hostnames: []string{"s3.example.com", "s3-alt.example.com"},
			},
			{
				IP:        "fd00::10",
				Hostnames: []string{"s3-v6.example.com"},
			},
		},
		dnsPolicy: corev1api.DNSNone,
		dnsConfig: &corev1api.PodDNSConfig{
			Nameservers: []string{"172.30.0.10"},
			Searches:    []string{"velero.svc.cluster.local"},
		},
	}

	windowsNetworkSettings = networkSettings{
		hostAliases: []corev1api.HostAlias{
			{
				IP:        "10.0.0.20",
				Hostnames: []string{"s3-windows.example.com"},
			},
		},
		dnsPolicy: corev1api.DNSClusterFirst,
	}
)

func nodeAgentDaemonSetWithNetwork(name string, settings networkSettings) *appsv1api.DaemonSet {
	return &appsv1api.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: velerov1api.DefaultNamespace,
		},
		Spec: appsv1api.DaemonSetSpec{
			Template: corev1api.PodTemplateSpec{
				Spec: corev1api.PodSpec{
					Containers: []corev1api.Container{
						{
							Name:  "node-agent",
							Image: "velero/velero:latest",
						},
					},
					HostAliases: settings.hostAliases,
					DNSPolicy:   settings.dnsPolicy,
					DNSConfig:   settings.dnsConfig,
				},
			},
		},
	}
}

func newKubeClientWithNodeAgents(t *testing.T, daemonSets ...*appsv1api.DaemonSet) *fake.Clientset {
	t.Helper()

	kubeClient := fake.NewSimpleClientset()
	for _, ds := range daemonSets {
		_, err := kubeClient.AppsV1().DaemonSets(velerov1api.DefaultNamespace).Create(t.Context(), ds, metav1.CreateOptions{})
		require.NoError(t, err)
	}

	return kubeClient
}

func assertNetworkSettings(t *testing.T, expected networkSettings, pod *corev1api.Pod) {
	t.Helper()

	require.NotNil(t, pod)
	assert.Equal(t, expected.hostAliases, pod.Spec.HostAliases)
	assert.Equal(t, expected.dnsPolicy, pod.Spec.DNSPolicy)
	assert.Equal(t, expected.dnsConfig, pod.Spec.DNSConfig)
}

type networkInheritanceCase struct {
	name       string
	daemonSets []*appsv1api.DaemonSet
	nodeOS     string
	expected   networkSettings
}

func networkInheritanceCases() []networkInheritanceCase {
	return []networkInheritanceCase{
		{
			name: "nothing is set when node-agent has no host aliases or DNS settings",
			daemonSets: []*appsv1api.DaemonSet{
				nodeAgentDaemonSetWithNetwork("node-agent", networkSettings{}),
			},
			nodeOS:   kube.NodeOSLinux,
			expected: networkSettings{},
		},
		{
			name: "host aliases and DNS settings are inherited from the linux node-agent",
			daemonSets: []*appsv1api.DaemonSet{
				nodeAgentDaemonSetWithNetwork("node-agent", linuxNetworkSettings),
				nodeAgentDaemonSetWithNetwork("node-agent-windows", windowsNetworkSettings),
			},
			nodeOS:   kube.NodeOSLinux,
			expected: linuxNetworkSettings,
		},
		{
			name: "host aliases and DNS settings are inherited from the windows node-agent",
			daemonSets: []*appsv1api.DaemonSet{
				nodeAgentDaemonSetWithNetwork("node-agent", linuxNetworkSettings),
				nodeAgentDaemonSetWithNetwork("node-agent-windows", windowsNetworkSettings),
			},
			nodeOS:   kube.NodeOSWindows,
			expected: windowsNetworkSettings,
		},
	}
}

func TestCreateBackupPodInheritsNetworkSettings(t *testing.T) {
	for _, tc := range networkInheritanceCases() {
		t.Run(tc.name, func(t *testing.T) {
			kubeClient := newKubeClientWithNodeAgents(t, tc.daemonSets...)

			exposer := &csiSnapshotExposer{
				kubeClient:        kubeClient,
				csiSnapshotClient: snapshotFake.NewSimpleClientset().SnapshotV1(),
				log:               velerotest.NewLogger(),
			}

			ownerObject := corev1api.ObjectReference{
				APIVersion: velerov1api.SchemeGroupVersion.String(),
				Kind:       "DataUpload",
				Name:       "test-dataupload",
				Namespace:  velerov1api.DefaultNamespace,
				UID:        "test-uid",
			}

			backupPVC := &corev1api.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-backup-pvc",
					Namespace: velerov1api.DefaultNamespace,
				},
			}

			pod, err := exposer.createBackupPod(
				t.Context(),
				ownerObject,
				backupPVC,
				time.Minute*5,
				nil, // labels
				nil, // annotations
				nil, // tolerations
				nil, // affinity
				corev1api.ResourceRequirements{},
				false, // backupPVCReadOnly
				false, // spcNoRelabeling
				tc.nodeOS,
				"", // priorityClassName
				nil,
				nil,
				nil,
				nil,
			)

			require.NoError(t, err)
			assertNetworkSettings(t, tc.expected, pod)
		})
	}
}

func TestCreateRestorePodInheritsNetworkSettings(t *testing.T) {
	for _, tc := range networkInheritanceCases() {
		t.Run(tc.name, func(t *testing.T) {
			kubeClient := newKubeClientWithNodeAgents(t, tc.daemonSets...)

			exposer := &genericRestoreExposer{
				kubeClient: kubeClient,
				log:        velerotest.NewLogger(),
			}

			ownerObject := corev1api.ObjectReference{
				APIVersion: velerov1api.SchemeGroupVersion.String(),
				Kind:       "DataDownload",
				Name:       "test-datadownload",
				Namespace:  velerov1api.DefaultNamespace,
				UID:        "test-uid",
			}

			targetPVC := &corev1api.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-target-pvc",
					Namespace: velerov1api.DefaultNamespace,
				},
			}

			pod, err := exposer.createRestorePod(
				t.Context(),
				ownerObject,
				targetPVC,
				time.Minute*5,
				nil, // labels
				nil, // annotations
				nil, // tolerations
				"",  // selectedNode
				corev1api.ResourceRequirements{},
				tc.nodeOS,
				nil, // affinity
				"",  // priorityClassName
				nil,
				"", // volumeSnapshotNamespace
				"", // volumeID
				nil,
				nil, // volumeTopology
			)

			require.NoError(t, err)
			assertNetworkSettings(t, tc.expected, pod)
		})
	}
}

func TestCreateHostingPodInheritsNetworkSettings(t *testing.T) {
	for _, tc := range networkInheritanceCases() {
		t.Run(tc.name, func(t *testing.T) {
			kubeClient := newKubeClientWithNodeAgents(t, tc.daemonSets...)

			exposer := &podVolumeExposer{
				kubeClient: kubeClient,
				log:        velerotest.NewLogger(),
			}

			ownerObject := corev1api.ObjectReference{
				APIVersion: velerov1api.SchemeGroupVersion.String(),
				Kind:       "PodVolumeBackup",
				Name:       "test-pvb",
				Namespace:  velerov1api.DefaultNamespace,
				UID:        "test-uid",
			}

			pod, err := exposer.createHostingPod(
				t.Context(),
				ownerObject,
				PodVolumeExposeTypeBackup,
				"/var/lib/kubelet/pods/fake-pod/volumes/fake-volume",
				time.Minute*5,
				nil, // labels
				nil, // annotations
				nil, // tolerations
				"fake-node",
				corev1api.ResourceRequirements{},
				tc.nodeOS,
				"",    // priorityClassName
				false, // privileged
				nil,   // cachePVC
			)

			require.NoError(t, err)
			assertNetworkSettings(t, tc.expected, pod)
		})
	}
}
