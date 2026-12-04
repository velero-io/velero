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

package csi

import (
	"context"
	"testing"
	"time"

	volumegroupsnapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumegroupsnapshot/v1"
	snapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1api "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"
	velerotest "github.com/velero-io/velero/pkg/test"
	"github.com/velero-io/velero/pkg/util"
)

// recordingClient captures the live state of an object right before it is
// deleted, so tests can assert on the complete object the release flow
// produced — including the status set after creation via Status().Update(),
// which a Create-time snapshot would never see, and which the object itself
// no longer exists to be queried after the real Delete below runs.
type recordingClient struct {
	crclient.Client
	deleted []crclient.Object
}

func (c *recordingClient) Delete(ctx context.Context, obj crclient.Object, opts ...crclient.DeleteOption) error {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		current := u.DeepCopy()
		if err := c.Client.Get(ctx, crclient.ObjectKeyFromObject(obj), current); err == nil {
			c.deleted = append(c.deleted, current)
		}
	}
	return c.Client.Delete(ctx, obj, opts...)
}

// deleteFailingClient fails Delete for the given object names.
type deleteFailingClient struct {
	crclient.Client
	deleteErrByName map[string]error
}

// releasingClient simulates the CSI snapshotter sidecar around a
// VolumeGroupSnapshotContent's lifecycle. On Create it performs the
// validation-promotion the sidecar's check-and-update path does after a
// successful GetVolumeGroupSnapshot: the spec's group handle is promoted
// into status with readyToUse=true. Without this, waitForVGSCReady would
// time out in every test, since no real sidecar is present to validate the
// content. When clearHandleOnDelete is set, Delete additionally clears
// Status.VolumeGroupSnapshotHandle the way clearGroupSnapshotContentStatus
// does right after a successful DeleteVolumeGroupSnapshot call — what
// waitForVGSCReleased waits on. Tests for failures that happen after
// validation leave it unset, simulating a driver whose backend delete never
// completes.
type releasingClient struct {
	crclient.Client
	clearHandleOnDelete bool
}

func (c *releasingClient) Create(ctx context.Context, obj crclient.Object, opts ...crclient.CreateOption) error {
	if err := c.Client.Create(ctx, obj, opts...); err != nil {
		return err
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok || u.GroupVersionKind().Kind != "VolumeGroupSnapshotContent" {
		return nil
	}
	content, err := GetVGSC(ctx, c.Client, obj.GetName())
	if err != nil || content.Spec.Source.GroupSnapshotHandles == nil {
		return nil //nolint:nilerr // best-effort test simulation: nothing to promote without a group handle.
	}
	ready := true
	content.Status = &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{
		VolumeGroupSnapshotHandle: &content.Spec.Source.GroupSnapshotHandles.VolumeGroupSnapshotHandle,
		ReadyToUse:                &ready,
	}
	_, _ = UpdateVGSCStatus(ctx, c.Client, content)
	return nil
}

func (c *releasingClient) Delete(ctx context.Context, obj crclient.Object, opts ...crclient.DeleteOption) error {
	if err := c.Client.Delete(ctx, obj, opts...); err != nil {
		return err
	}
	if !c.clearHandleOnDelete {
		return nil
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok || u.GroupVersionKind().Kind != "VolumeGroupSnapshotContent" {
		return nil
	}
	content, err := GetVGSC(ctx, c.Client, obj.GetName())
	if err != nil || content.Status == nil {
		return nil //nolint:nilerr // best-effort test simulation: nothing to simulate if the content can't be read back.
	}
	content.Status.VolumeGroupSnapshotHandle = nil
	_, _ = UpdateVGSCStatus(ctx, c.Client, content)
	return nil
}

// listCountingClient counts List calls for a given unstructured list kind,
// so a test can assert how many times a cluster-scoped list (like
// VolumeGroupSnapshotClasses) was actually re-fetched from the API server.
type listCountingClient struct {
	crclient.Client
	kind  string
	calls int
}

func (c *listCountingClient) List(ctx context.Context, list crclient.ObjectList, opts ...crclient.ListOption) error {
	if u, ok := list.(*unstructured.UnstructuredList); ok && u.GroupVersionKind().Kind == c.kind {
		c.calls++
	}
	return c.Client.List(ctx, list, opts...)
}

func (c *deleteFailingClient) Delete(ctx context.Context, obj crclient.Object, opts ...crclient.DeleteOption) error {
	if err, found := c.deleteErrByName[obj.GetName()]; found {
		return err
	}
	return c.Client.Delete(ctx, obj, opts...)
}

func listVGSMemberConfigMaps(t *testing.T, c crclient.Client, backupUID string) []corev1api.ConfigMap {
	t.Helper()
	list := &corev1api.ConfigMapList{}
	require.NoError(t, c.List(t.Context(), list, crclient.MatchingLabels(map[string]string{
		velerov1.BackupUIDLabel:                 backupUID,
		velerov1.VolumeGroupSnapshotMemberLabel: "true",
	})))
	return list.Items
}

func TestAccumulateVGSMembers(t *testing.T) {
	log := logrus.New()
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "velero", UID: "backup-uid"},
	}
	client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, backup)

	// An empty group handle is a no-op: no ConfigMap is created.
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "driver", "", "member-1", "content-0"))
	assert.Empty(t, listVGSMemberConfigMaps(t, client, string(backup.UID)))

	// Two distinct members of the same group each get their own ConfigMap.
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "member-1", "content-1"))
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "member-2", "content-2"))
	// A member without a reported snapshot handle still gets a ConfigMap,
	// keyed by its content name so it does not collide with other members.
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "", "content-3"))

	cms := listVGSMemberConfigMaps(t, client, string(backup.UID))
	require.Len(t, cms, 3)
	for _, cm := range cms {
		assert.Equal(t, "backup", cm.Labels[velerov1.BackupNameLabel])
		assert.Equal(t, "backup-uid", cm.Labels[velerov1.BackupUIDLabel])
		assert.Equal(t, "true", cm.Labels[velerov1.VolumeGroupSnapshotMemberLabel])
		assert.Contains(t, cm.Data["member"], `"groupSnapshotHandle":"group-1"`)
	}

	// Reprocessing the same tarball item (e.g. after a failed deletion
	// attempt is retried) is idempotent: the same ConfigMap name is derived
	// and AlreadyExists is treated as success, not an error.
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "member-1", "content-1"))
	assert.Len(t, listVGSMemberConfigMaps(t, client, string(backup.UID)), 3)
}

func TestReleaseBackupVolumeGroupSnapshots(t *testing.T) {
	origPollInterval := vgscReleasePollInterval
	vgscReleasePollInterval = time.Millisecond
	t.Cleanup(func() { vgscReleasePollInterval = origPollInterval })

	log := logrus.New()
	driver := "rbd.csi.ceph.com"
	class := &volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "vgs-class",
			Labels: map[string]string{velerov1.VolumeGroupSnapshotClassDefaultLabel: "true"},
		},
		Driver: driver,
		Parameters: map[string]string{
			"csi.storage.k8s.io/group-snapshotter-secret-name":      "group-secret",
			"csi.storage.k8s.io/group-snapshotter-secret-namespace": "group-secret-ns",
		},
	}
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "velero", UID: "backup-uid"},
	}
	client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, backup, class)

	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, driver, "group-1", "member-1", "content-1"))
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, driver, "group-1", "member-2", "content-2"))
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "other.driver", "group-2", "", "content-3"))

	// Releasing a backup with no member ConfigMaps is a no-op.
	otherBackup := &velerov1.Backup{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "velero", UID: "other-uid"}}
	require.NoError(t, ReleaseBackupVolumeGroupSnapshots(t.Context(), otherBackup, client, log))

	recorder := &recordingClient{Client: client}
	require.NoError(t, ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, &releasingClient{Client: recorder, clearHandleOnDelete: true}, log))

	// One temporary static VGSC per group was created, complete, with
	// deletionPolicy Delete, the group snapshotter deletion secrets, a
	// placeholder VolumeGroupSnapshotRef (the CRD requires name and
	// namespace to be set), the class recorded so the sidecar's validation
	// can authenticate, and the status promoted by the sidecar's validation
	// (simulated by releasingClient) before the content was deleted again
	// to trigger the release.
	var createdVGSCs []*volumegroupsnapshotv1.VolumeGroupSnapshotContent
	for _, obj := range recorder.deleted {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok || u.GroupVersionKind().Kind != "VolumeGroupSnapshotContent" {
			continue
		}
		vgsc := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
		require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(u.UnstructuredContent(), vgsc))
		createdVGSCs = append(createdVGSCs, vgsc)
	}
	require.Len(t, createdVGSCs, 2)

	byGroupHandle := map[string]*volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
	for _, vgsc := range createdVGSCs {
		require.NotNil(t, vgsc.Spec.Source.GroupSnapshotHandles)
		byGroupHandle[vgsc.Spec.Source.GroupSnapshotHandles.VolumeGroupSnapshotHandle] = vgsc
	}

	released1 := byGroupHandle["group-1"]
	require.NotNil(t, released1)
	assert.Equal(t, snapshotv1.VolumeSnapshotContentDelete, released1.Spec.DeletionPolicy)
	assert.Equal(t, driver, released1.Spec.Driver)
	assert.ElementsMatch(t, []string{"member-1", "member-2"}, released1.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles)
	assert.NotEmpty(t, released1.Spec.VolumeGroupSnapshotRef.Name)
	assert.Equal(t, "velero", released1.Spec.VolumeGroupSnapshotRef.Namespace)
	assert.Equal(t, "true", released1.Labels[velerov1.VolumeGroupSnapshotTempContentLabel])
	assert.Equal(t, "backup-uid", released1.Labels[velerov1.BackupUIDLabel])
	assert.Equal(t, "group-secret", released1.Annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-name"])
	assert.Equal(t, "group-secret-ns", released1.Annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-namespace"])
	require.NotNil(t, released1.Spec.VolumeGroupSnapshotClassName,
		"the class must be recorded so the sidecar's GetVolumeGroupSnapshot validation resolves credentials, which have no annotation-based fallback")
	assert.Equal(t, "vgs-class", *released1.Spec.VolumeGroupSnapshotClassName)
	require.NotNil(t, released1.Status)
	require.NotNil(t, released1.Status.VolumeGroupSnapshotHandle)
	assert.Equal(t, "group-1", *released1.Status.VolumeGroupSnapshotHandle)
	require.NotNil(t, released1.Status.ReadyToUse,
		"the release must have waited for the sidecar's validation to promote readyToUse before deleting the content")
	assert.True(t, *released1.Status.ReadyToUse)
	assert.Contains(t, released1.Finalizers, "groupsnapshot.storage.kubernetes.io/volumegroupsnapshotcontent-bound-protection",
		"the common controller never adds this finalizer to a content whose VolumeGroupSnapshotRef has no UID, so Velero must set it itself or Delete removes the object immediately instead of giving the sidecar a live object to process")

	// A group whose only member reported no snapshot handle still releases
	// through the group handle, with an empty (but present) member handle
	// list: volumeSnapshotHandles is a required field of groupSnapshotHandles.
	released2 := byGroupHandle["group-2"]
	require.NotNil(t, released2)
	require.NotNil(t, released2.Spec.Source.GroupSnapshotHandles)
	assert.Equal(t, []string{}, released2.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles)

	// Delete was requested for both temporary contents. They carry the
	// bound-protection finalizer Velero sets explicitly (the common
	// controller never adds it to a content whose ref has no UID), so —
	// exactly like a real cluster, where only the sidecar removing that
	// finalizer after a successful backend delete lets the object actually
	// disappear — the fake client correctly keeps them present with
	// DeletionTimestamp set rather than removing them outright.
	// releasingClient simulates the sidecar clearing
	// Status.VolumeGroupSnapshotHandle once the backend delete succeeds
	// (which is what waitForVGSCReleased above actually waited on), but not
	// the finalizer removal that would follow on the sidecar's next sync, so
	// the content stays present here. The member ConfigMaps that contributed
	// to a successful release step are cleaned up immediately regardless,
	// independent of the content's own lifecycle.
	vgscList, err := ListVGSC(t.Context(), client, nil)
	require.NoError(t, err)
	require.Len(t, vgscList.Items, 2)
	for _, vgsc := range vgscList.Items {
		assert.NotNil(t, vgsc.DeletionTimestamp, "content %s should be marked for deletion", vgsc.Name)
		assert.Nil(t, vgsc.Status.VolumeGroupSnapshotHandle, "release must have waited for the handle to clear before proceeding")
		assert.Contains(t, vgsc.Finalizers, "groupsnapshot.storage.kubernetes.io/volumegroupsnapshotcontent-bound-protection")
	}
	assert.Empty(t, listVGSMemberConfigMaps(t, client, string(backup.UID)))

	// A second release, with nothing left to release, is a no-op.
	require.NoError(t, ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, client, log))
}

func TestReleaseBackupVolumeGroupSnapshotsSharesVGSClassList(t *testing.T) {
	origPollInterval := vgscReleasePollInterval
	vgscReleasePollInterval = time.Millisecond
	t.Cleanup(func() { vgscReleasePollInterval = origPollInterval })

	log := logrus.New()
	rbdDriver := "rbd.csi.ceph.com"
	cephfsDriver := "cephfs.csi.ceph.com"
	rbdClass := &volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "rbd-class",
			Labels: map[string]string{velerov1.VolumeGroupSnapshotClassDefaultLabel: "true"},
		},
		Driver: rbdDriver,
		Parameters: map[string]string{
			"csi.storage.k8s.io/group-snapshotter-secret-name":      "rbd-secret",
			"csi.storage.k8s.io/group-snapshotter-secret-namespace": "rbd-secret-ns",
		},
	}
	cephfsClass := &volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "cephfs-class",
			Labels: map[string]string{velerov1.VolumeGroupSnapshotClassDefaultLabel: "true"},
		},
		Driver: cephfsDriver,
		Parameters: map[string]string{
			"csi.storage.k8s.io/group-snapshotter-secret-name":      "cephfs-secret",
			"csi.storage.k8s.io/group-snapshotter-secret-namespace": "cephfs-secret-ns",
		},
	}
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "velero", UID: "backup-uid"},
	}
	client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, backup, rbdClass, cephfsClass)

	// Three distinct VolumeGroupSnapshot groups in the same backup, two of
	// them on different drivers, so each needs its own deletion-secret
	// lookup result.
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, rbdDriver, "group-1", "member-1", "content-1"))
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, rbdDriver, "group-2", "member-2", "content-2"))
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, cephfsDriver, "group-3", "member-3", "content-3"))

	recorder := &recordingClient{Client: client}
	counter := &listCountingClient{Client: recorder, kind: "VolumeGroupSnapshotClassList"}
	require.NoError(t, ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, &releasingClient{Client: counter, clearHandleOnDelete: true}, log))

	// One List for three groups, not one List per group: the class list is
	// cluster-scoped and identical for every group released in this call.
	assert.Equal(t, 1, counter.calls)

	var createdVGSCs []*volumegroupsnapshotv1.VolumeGroupSnapshotContent
	for _, obj := range recorder.deleted {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok || u.GroupVersionKind().Kind != "VolumeGroupSnapshotContent" {
			continue
		}
		vgsc := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
		require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(u.UnstructuredContent(), vgsc))
		createdVGSCs = append(createdVGSCs, vgsc)
	}
	require.Len(t, createdVGSCs, 3)

	// Despite being resolved only once, the shared list still produces the
	// correct per-driver secret for each group.
	for _, vgsc := range createdVGSCs {
		switch vgsc.Spec.Driver {
		case rbdDriver:
			assert.Equal(t, "rbd-secret", vgsc.Annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-name"])
			assert.Equal(t, "rbd-secret-ns", vgsc.Annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-namespace"])
		case cephfsDriver:
			assert.Equal(t, "cephfs-secret", vgsc.Annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-name"])
			assert.Equal(t, "cephfs-secret-ns", vgsc.Annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-namespace"])
		default:
			t.Fatalf("unexpected driver %s", vgsc.Spec.Driver)
		}
	}
}

func TestReleaseBackupVolumeGroupSnapshotsKeepsMemberConfigMapsOnFailure(t *testing.T) {
	origPollInterval := vgscReleasePollInterval
	vgscReleasePollInterval = time.Millisecond
	t.Cleanup(func() { vgscReleasePollInterval = origPollInterval })

	log := logrus.New()
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "velero", UID: "backup-uid"},
	}
	client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, backup)
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "member-1", "content-1"))

	contentName := "velero-tmp-vgsc-" + releaseTempContentNameForTest(string(backup.UID), "group-1")
	failing := &deleteFailingClient{
		// The inner releasingClient simulates the sidecar's validation
		// promotion so the release reaches its delete step; the outer
		// wrapper then fails that delete.
		Client:          &releasingClient{Client: client},
		deleteErrByName: map[string]error{contentName: apierrors.NewBadRequest("delete failed")},
	}

	err := ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, failing, log)
	require.ErrorContains(t, err, "deleting temporary VolumeGroupSnapshotContent")

	// The member ConfigMap is kept so a retried deletion attempt has the
	// full member list again.
	require.Len(t, listVGSMemberConfigMaps(t, client, string(backup.UID)), 1)

	// A retry without the failure succeeds and removes the member ConfigMap.
	require.NoError(t, ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, &releasingClient{Client: client, clearHandleOnDelete: true}, log))
	assert.Empty(t, listVGSMemberConfigMaps(t, client, string(backup.UID)))
}

// TestReleaseBackupVolumeGroupSnapshotsFailsWhenNotConfirmedReleased guards
// the core fix: DeleteVGSC only requests removal, and the bound-protection
// finalizer keeps the object present until the sidecar's real
// DeleteVolumeGroupSnapshot call actually succeeds. Before this fix, a
// still-pending or permanently failed delete (e.g. a backend rejecting a bad
// handle list) looked identical to a successful one, and the member
// ConfigMaps — the only record that could retry it — were deleted right
// along with it.
func TestReleaseBackupVolumeGroupSnapshotsFailsWhenNotConfirmedReleased(t *testing.T) {
	origPollInterval := vgscReleasePollInterval
	vgscReleasePollInterval = time.Millisecond
	t.Cleanup(func() { vgscReleasePollInterval = origPollInterval })

	log := logrus.New()
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "velero", UID: "backup-uid"},
		Spec:       velerov1.BackupSpec{CSISnapshotTimeout: metav1.Duration{Duration: 20 * time.Millisecond}},
	}
	client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, backup)
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "member-1", "content-1"))

	// The sidecar's validation is simulated (the content becomes ready) but
	// its backend delete is not: the temporary content's DeletionTimestamp
	// gets set (the fake client honors the bound-protection finalizer), but
	// its Status.VolumeGroupSnapshotHandle is never cleared, exactly like a
	// driver that never completes, or outright rejects, the real
	// DeleteVolumeGroupSnapshot call.
	err := ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, &releasingClient{Client: client}, log)
	require.ErrorContains(t, err, "not confirmed released from the backend")

	// The member ConfigMap must be kept: it is the only record that lets a
	// retried deletion attempt release the group correctly.
	require.Len(t, listVGSMemberConfigMaps(t, client, string(backup.UID)), 1)

	// The temporary content itself is also left in place, still carrying its
	// unresolved handle, rather than being silently abandoned.
	contentName := "velero-tmp-vgsc-" + releaseTempContentNameForTest(string(backup.UID), "group-1")
	content, err := GetVGSC(t.Context(), client, contentName)
	require.NoError(t, err)
	assert.NotNil(t, content.DeletionTimestamp)
	require.NotNil(t, content.Status)
	assert.NotNil(t, content.Status.VolumeGroupSnapshotHandle, "the handle must still be set: nothing confirmed the backend delete")
}

// TestReleaseBackupVolumeGroupSnapshotsReportsBackendFailureEvent guards the
// diagnostic enrichment: a failed deleteCSIGroupSnapshotOperation only
// records a Kubernetes Event (reason GroupSnapshotDeleteError), never
// Status.Error the way the create/validate paths do, and since
// VolumeGroupSnapshotContent is cluster-scoped, client-go's event recorder
// files that event under the default namespace. The message asserted here
// ("Failed to delete group snapshot") is the sidecar's actual, fixed string
// for this failure — the underlying CSI/gRPC error detail is only logged by
// the sidecar itself and is never exposed through the Event, so this only
// confirms a delete was attempted and failed, not why.
func TestReleaseBackupVolumeGroupSnapshotsReportsBackendFailureEvent(t *testing.T) {
	origPollInterval := vgscReleasePollInterval
	vgscReleasePollInterval = time.Millisecond
	t.Cleanup(func() { vgscReleasePollInterval = origPollInterval })

	log := logrus.New()
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "velero", UID: "backup-uid"},
		Spec:       velerov1.BackupSpec{CSISnapshotTimeout: metav1.Duration{Duration: 20 * time.Millisecond}},
	}
	client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, backup)
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "member-1", "content-1"))

	contentName := "velero-tmp-vgsc-" + releaseTempContentNameForTest(string(backup.UID), "group-1")
	event := &corev1api.Event{
		ObjectMeta: metav1.ObjectMeta{Name: "vgsc-delete-failed", Namespace: metav1.NamespaceDefault},
		InvolvedObject: corev1api.ObjectReference{
			Kind: "VolumeGroupSnapshotContent",
			Name: contentName,
		},
		Type:          corev1api.EventTypeWarning,
		Reason:        "GroupSnapshotDeleteError",
		Message:       "Failed to delete group snapshot",
		LastTimestamp: metav1.Now(),
	}
	require.NoError(t, client.Create(t.Context(), event))

	err := ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, &releasingClient{Client: client}, log)
	require.ErrorContains(t, err, "Failed to delete group snapshot")
}

// notFoundValidatingClient simulates the sidecar's validation failing
// permanently because the group no longer exists on the backend — the state
// a retried deletion of an already-released group presents. The sidecar
// records the driver's NotFound error in Status.Error and never promotes a
// handle.
type notFoundValidatingClient struct {
	crclient.Client
}

func (c *notFoundValidatingClient) Create(ctx context.Context, obj crclient.Object, opts ...crclient.CreateOption) error {
	if err := c.Client.Create(ctx, obj, opts...); err != nil {
		return err
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok || u.GroupVersionKind().Kind != "VolumeGroupSnapshotContent" {
		return nil
	}
	content, err := GetVGSC(ctx, c.Client, obj.GetName())
	if err != nil {
		return nil //nolint:nilerr // best-effort test simulation.
	}
	notReady := false
	errMsg := `Failed to check and update group snapshot content: failed to list group snapshot for group snapshot content velero-tmp-vgsc: "rpc error: code = NotFound desc = failed to get volume group snapshot with id \"0001-0011\": group not found"`
	content.Status = &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{
		ReadyToUse: &notReady,
		Error:      &snapshotv1.VolumeSnapshotError{Message: &errMsg},
	}
	_, _ = UpdateVGSCStatus(ctx, c.Client, content)
	return nil
}

// TestReleaseBackupVolumeGroupSnapshotsSucceedsWhenGroupNotFound guards the
// explicit exit for the retry case: a deletion retried after a successful
// release re-accumulates the member ConfigMaps from the tarball and
// re-releases a group that no longer exists on the backend. The sidecar's
// validation can never promote a handle for it, so a readiness wait without
// the not-found exit would time out on every retry and the backup could
// never be deleted. The wait must instead treat the driver's recorded
// NotFound answer as already-released and let the delete complete as a
// no-op, the same outcome the plain temporary VolumeSnapshotContent flow
// gives already-deleted snapshots.
func TestReleaseBackupVolumeGroupSnapshotsSucceedsWhenGroupNotFound(t *testing.T) {
	origPollInterval := vgscReleasePollInterval
	vgscReleasePollInterval = time.Millisecond
	t.Cleanup(func() { vgscReleasePollInterval = origPollInterval })

	log := logrus.New()
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{Name: "backup", Namespace: "velero", UID: "backup-uid"},
		Spec:       velerov1.BackupSpec{CSISnapshotTimeout: metav1.Duration{Duration: 20 * time.Millisecond}},
	}
	client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, backup)
	require.NoError(t, AccumulateVGSMembers(t.Context(), client, log, backup, "rbd.csi.ceph.com", "group-1", "member-1", "content-1"))

	require.NoError(t, ReleaseBackupVolumeGroupSnapshots(t.Context(), backup, &notFoundValidatingClient{Client: client}, log))

	// The release completed like any successful one: the member ConfigMap is
	// cleaned up, and the temporary content had its delete issued (the fake
	// client honors the bound-protection finalizer, so it remains present
	// with DeletionTimestamp set).
	assert.Empty(t, listVGSMemberConfigMaps(t, client, string(backup.UID)))
	contentName := "velero-tmp-vgsc-" + releaseTempContentNameForTest(string(backup.UID), "group-1")
	content, err := GetVGSC(t.Context(), client, contentName)
	require.NoError(t, err)
	assert.NotNil(t, content.DeletionTimestamp, "the delete must have been issued once the not-found exit released the wait")
}

// TestWaitForVGSCReady covers the readiness wait directly: a ready content
// returns immediately, a content whose validation keeps failing surfaces the
// sidecar's recorded Status.Error in the timeout message, a content that
// disappears aborts the wait rather than polling until timeout, and — the
// retry-case exit — a validation error carrying the gRPC NotFound code is
// treated as already-released instead of waiting out the timeout.
func TestWaitForVGSCReady(t *testing.T) {
	origPollInterval := vgscReleasePollInterval
	vgscReleasePollInterval = time.Millisecond
	t.Cleanup(func() { vgscReleasePollInterval = origPollInterval })

	log := logrus.New()
	newContent := func(name string, status *volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus) *volumegroupsnapshotv1.VolumeGroupSnapshotContent {
		return &volumegroupsnapshotv1.VolumeGroupSnapshotContent{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
				DeletionPolicy: snapshotv1.VolumeSnapshotContentDelete,
				Driver:         "rbd.csi.ceph.com",
				Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
					GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
						VolumeGroupSnapshotHandle: "group-1",
						VolumeSnapshotHandles:     []string{"member-1"},
					},
				},
				VolumeGroupSnapshotRef: corev1api.ObjectReference{Name: "ref", Namespace: "velero"},
			},
			Status: status,
		}
	}

	t.Run("ready", func(t *testing.T) {
		ready := true
		handle := "group-1"
		content := newContent("ready-vgsc", &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{
			VolumeGroupSnapshotHandle: &handle,
			ReadyToUse:                &ready,
		})
		client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, content)
		assert.NoError(t, waitForVGSCReady(t.Context(), client, log, "ready-vgsc", 5*time.Second))
	})

	t.Run("never ready surfaces the validation error", func(t *testing.T) {
		notReady := false
		errMsg := "rpc error: code = Aborted desc = failed to convert snapshot: does not have a source-volume-id set"
		content := newContent("never-ready-vgsc", &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{
			ReadyToUse: &notReady,
			Error:      &snapshotv1.VolumeSnapshotError{Message: &errMsg},
		})
		client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, content)
		err := waitForVGSCReady(t.Context(), client, log, "never-ready-vgsc", 20*time.Millisecond)
		require.ErrorContains(t, err, "not readyToUse within")
		assert.Contains(t, err.Error(), errMsg, "the sidecar's recorded validation error must be surfaced for diagnosis")
	})

	t.Run("not found exits as already released", func(t *testing.T) {
		notReady := false
		errMsg := `failed to list group snapshot: "rpc error: code = NotFound desc = failed to get volume group snapshot with id \"x\": group not found"`
		content := newContent("not-found-vgsc", &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{
			ReadyToUse: &notReady,
			Error:      &snapshotv1.VolumeSnapshotError{Message: &errMsg},
		})
		client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, content)
		assert.NoError(t, waitForVGSCReady(t.Context(), client, log, "not-found-vgsc", 20*time.Millisecond),
			"a validation error carrying the gRPC NotFound code means the group is already released; the wait must exit successfully")
	})

	t.Run("credential errors do not exit", func(t *testing.T) {
		notReady := false
		errMsg := `rpc error: code = Internal desc = could not fetch volume group snapshot: failed to get credentials: provided secret is empty`
		content := newContent("cred-error-vgsc", &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{
			ReadyToUse: &notReady,
			Error:      &snapshotv1.VolumeSnapshotError{Message: &errMsg},
		})
		client := velerotest.NewFakeControllerRuntimeClientWithVGS(t, content)
		err := waitForVGSCReady(t.Context(), client, log, "cred-error-vgsc", 20*time.Millisecond)
		require.Error(t, err, "credential failures occur on live groups and must not be mistaken for a missing group")
	})

	t.Run("disappeared", func(t *testing.T) {
		client := velerotest.NewFakeControllerRuntimeClientWithVGS(t)
		err := waitForVGSCReady(t.Context(), client, log, "gone-vgsc", 20*time.Millisecond)
		require.ErrorContains(t, err, "disappeared before becoming ready")
	})
}

// releaseTempContentNameForTest mirrors the temporary content name suffix
// computed by releaseVolumeGroupSnapshot.
func releaseTempContentNameForTest(backupUID, groupSnapshotHandle string) string {
	return util.GenerateSha256FromTwoStrings(backupUID, groupSnapshotHandle)
}

// TestResolveVGSClassAmbiguousDefaultLabel guards the fix for the real gap
// this replaced: matchingVGSClass used to return the first class in the list
// matching the driver, with no tie-breaking, so a cluster with two classes
// for the same driver (e.g. different storage pools with different secrets)
// could silently resolve the wrong one. resolveVGSClass must instead treat
// an unresolvable ambiguity as "no class" rather than guessing.
func TestResolveVGSClassAmbiguousDefaultLabel(t *testing.T) {
	driver := "rbd.csi.ceph.com"
	classA := &volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "pool-a",
			Labels: map[string]string{velerov1.VolumeGroupSnapshotClassDefaultLabel: "true"},
		},
		Driver:     driver,
		Parameters: map[string]string{"csi.storage.k8s.io/group-snapshotter-secret-name": "pool-a-secret"},
	}
	classB := &volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "pool-b",
			Labels: map[string]string{velerov1.VolumeGroupSnapshotClassDefaultLabel: "true"},
		},
		Driver:     driver,
		Parameters: map[string]string{"csi.storage.k8s.io/group-snapshotter-secret-name": "pool-b-secret"},
	}
	vgsClasses := &volumegroupsnapshotv1.VolumeGroupSnapshotClassList{Items: []volumegroupsnapshotv1.VolumeGroupSnapshotClass{*classA, *classB}}

	class := resolveVGSClass(nil, vgsClasses, driver, logrus.StandardLogger())
	assert.Nil(t, class, "two equally-labeled classes for the same driver must not resolve to an arbitrary pick")

	annotations := groupSnapshotDeletionSecrets(class)
	assert.Empty(t, annotations, "no deletion-secret annotations should be set rather than guessing the wrong pool's secret")
}

// TestResolveVGSClassSingleUnlabeled guards the fallback that keeps the two
// ends of the flow symmetric with the plain-snapshot flow
// (GetVolumeSnapshotClassForStorageClass) and with creation-time
// determineVGSClass: a cluster with exactly one VolumeGroupSnapshotClass per
// driver resolves it without the default label, and the labeled default (or
// a single unlabeled class) is what both creation and deletion settle on.
func TestResolveVGSClassSingleUnlabeled(t *testing.T) {
	driver := "rbd.csi.ceph.com"
	onlyClass := volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{Name: "only-class"},
		Driver:     driver,
		Parameters: map[string]string{"csi.storage.k8s.io/group-snapshotter-secret-name": "only-secret"},
	}

	t.Run("single unlabeled class resolves", func(t *testing.T) {
		vgsClasses := &volumegroupsnapshotv1.VolumeGroupSnapshotClassList{Items: []volumegroupsnapshotv1.VolumeGroupSnapshotClass{onlyClass}}
		class := resolveVGSClass(nil, vgsClasses, driver, logrus.StandardLogger())
		require.NotNil(t, class, "exactly one class for the driver must resolve without the default label")
		assert.Equal(t, "only-class", class.Name)
		annotations := groupSnapshotDeletionSecrets(class)
		assert.Equal(t, "only-secret", annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-name"])
	})

	t.Run("labeled default beats the fallback", func(t *testing.T) {
		labeled := volumegroupsnapshotv1.VolumeGroupSnapshotClass{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "labeled-class",
				Labels: map[string]string{velerov1.VolumeGroupSnapshotClassDefaultLabel: "true"},
			},
			Driver:     driver,
			Parameters: map[string]string{"csi.storage.k8s.io/group-snapshotter-secret-name": "labeled-secret"},
		}
		vgsClasses := &volumegroupsnapshotv1.VolumeGroupSnapshotClassList{Items: []volumegroupsnapshotv1.VolumeGroupSnapshotClass{labeled, onlyClass}}
		class := resolveVGSClass(nil, vgsClasses, driver, logrus.StandardLogger())
		require.NotNil(t, class)
		assert.Equal(t, "labeled-class", class.Name, "the labeled default must win over the single-class fallback")
	})

	t.Run("multiple unlabeled classes do not resolve", func(t *testing.T) {
		second := onlyClass
		second.Name = "second-class"
		vgsClasses := &volumegroupsnapshotv1.VolumeGroupSnapshotClassList{Items: []volumegroupsnapshotv1.VolumeGroupSnapshotClass{onlyClass, second}}
		class := resolveVGSClass(nil, vgsClasses, driver, logrus.StandardLogger())
		assert.Nil(t, class, "multiple unlabeled classes must not resolve to an arbitrary pick")
	})
}

// TestResolveVGSClassBackupAnnotationOverride guards the override path:
// a backup-level class override must win even when a different class for
// the same driver is labeled as the default.
func TestResolveVGSClassBackupAnnotationOverride(t *testing.T) {
	driver := "rbd.csi.ceph.com"
	defaultClass := &volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "pool-default",
			Labels: map[string]string{velerov1.VolumeGroupSnapshotClassDefaultLabel: "true"},
		},
		Driver:     driver,
		Parameters: map[string]string{"csi.storage.k8s.io/group-snapshotter-secret-name": "default-secret"},
	}
	overrideClass := &volumegroupsnapshotv1.VolumeGroupSnapshotClass{
		ObjectMeta: metav1.ObjectMeta{Name: "pool-override"},
		Driver:     driver,
		Parameters: map[string]string{"csi.storage.k8s.io/group-snapshotter-secret-name": "override-secret"},
	}
	vgsClasses := &volumegroupsnapshotv1.VolumeGroupSnapshotClassList{Items: []volumegroupsnapshotv1.VolumeGroupSnapshotClass{*defaultClass, *overrideClass}}
	backup := &velerov1.Backup{
		ObjectMeta: metav1.ObjectMeta{
			Name: "backup", Namespace: "velero",
			Annotations: map[string]string{velerov1.VolumeGroupSnapshotClassAnnotationBackupPrefix + driver: "pool-override"},
		},
	}

	class := resolveVGSClass(backup, vgsClasses, driver, logrus.StandardLogger())
	require.NotNil(t, class)
	assert.Equal(t, "pool-override", class.Name)
}
