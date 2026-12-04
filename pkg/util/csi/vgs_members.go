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
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	volumegroupsnapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumegroupsnapshot/v1"
	snapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	corev1api "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubeerrs "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/apimachinery/pkg/util/wait"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/label"
	"github.com/velero-io/velero/pkg/util"
)

// vgscReleasePollInterval is how often waitForVGSCReleased re-checks the
// temporary content while waiting for the CSI snapshotter sidecar to
// actually release it. Injectable for tests.
var vgscReleasePollInterval = 2 * time.Second

// defaultVGSCReleaseTimeout bounds waitForVGSCReleased when the owning
// backup has no CSISnapshotTimeout set (e.g. a backup created before the
// field existed), matching the default used elsewhere for CSI snapshot
// operations.
const defaultVGSCReleaseTimeout = 10 * time.Minute

// vgsMember is the payload of one member ConfigMap: one member handle of one
// VolumeGroupSnapshot, recorded by the VolumeSnapshotContent delete item
// action while processing one tarball item.
type vgsMember struct {
	Driver              string `json:"driver"`
	GroupSnapshotHandle string `json:"groupSnapshotHandle"`
	SnapshotHandle      string `json:"snapshotHandle,omitempty"`
}

// AccumulateVGSMembers records one VolumeGroupSnapshot member's handle for a
// backup being deleted, as its own small ConfigMap in the backup's namespace,
// named deterministically from the backup UID and the member
// VolumeSnapshotContent's name and labeled with BackupUIDLabel and
// VolumeGroupSnapshotMemberLabel.
//
// The VolumeSnapshotContent delete item action processes each member of a
// VolumeGroupSnapshot from the backup tarball in isolation, so it cannot
// build the complete member list of a group on its own. The CSI CRDs mark
// groupSnapshotHandles immutable and required, so a temporary
// VolumeGroupSnapshotContent releasing the group must be created once,
// complete — it can never be completed by a later update. One ConfigMap per
// member, created and never mutated, provides the missing cross-item view
// without needing to merge into shared state: ReleaseBackupVolumeGroupSnapshots
// lists every member ConfigMap for the backup and groups them in memory. This
// mirrors how pkg/datamover's DataUploadDeleteAction records one snapshot-info
// ConfigMap per DataUpload for deleteMovedSnapshots to aggregate later,
// and needs no ConfigMap RBAC beyond create/get/list/delete.
//
// The write is idempotent: if the ConfigMap already exists — because the
// Backup deletion controller reprocesses the tarball on a new deletion
// attempt after an earlier one failed — the existing entry is left as is.
func AccumulateVGSMembers(
	ctx context.Context,
	c crclient.Client,
	log logrus.FieldLogger,
	backup *velerov1.Backup,
	driver, groupSnapshotHandle, snapshotHandle, memberContentName string,
) error {
	if groupSnapshotHandle == "" {
		return nil
	}

	cm := &corev1api.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: backup.Namespace,
			Name:      vgsMemberConfigMapName(string(backup.UID), memberContentName),
			Labels: map[string]string{
				velerov1.BackupNameLabel:                label.GetValidName(backup.Name),
				velerov1.BackupUIDLabel:                 string(backup.UID),
				velerov1.VolumeGroupSnapshotMemberLabel: "true",
			},
		},
	}

	member := vgsMember{
		Driver:              driver,
		GroupSnapshotHandle: groupSnapshotHandle,
		SnapshotHandle:      snapshotHandle,
	}
	raw, err := json.Marshal(member)
	if err != nil {
		return errors.Wrap(err, "marshaling VGS member entry")
	}
	cm.Data = map[string]string{"member": string(raw)}

	if err := c.Create(ctx, cm); err != nil {
		if apierrors.IsAlreadyExists(err) {
			log.Debugf("VGS member ConfigMap %s already exists, leaving it as recorded", cm.Name)
			return nil
		}
		return errors.Wrapf(err, "creating VGS member ConfigMap %s", cm.Name)
	}

	log.Debugf("Recorded member snapshot handle %s of group snapshot handle %s for backup %s",
		snapshotHandle, groupSnapshotHandle, backup.Name)
	return nil
}

// vgsMemberConfigMapName returns a deterministic name for a member's
// ConfigMap, derived from the backup UID and the member
// VolumeSnapshotContent's name, so a reprocessed tarball item creates the
// same ConfigMap rather than a duplicate.
func vgsMemberConfigMapName(backupUID, memberContentName string) string {
	return "velero-vgsm-" + util.GenerateSha256FromTwoStrings(backupUID, memberContentName)
}

// ReleaseBackupVolumeGroupSnapshots releases the backend group snapshots
// accumulated by the VolumeSnapshotContent delete item action. It lists the
// backup's VGS member ConfigMaps and groups them by group snapshot handle.
// For each group it creates one temporary static VolumeGroupSnapshotContent
// with the complete member handle list and deletionPolicy Delete, then
// deletes the content: this makes the CSI snapshotter sidecar call
// DeleteVolumeGroupSnapshot, which is the only operation the CSI spec allows
// for removing group member snapshots from the backend. The member
// ConfigMaps that contributed to a successfully released group are then
// deleted; this cleanup is best effort and does not fail the release, since a
// leftover member ConfigMap is inert — nothing reads it once Velero no
// longer has that backup's deletion to process.
//
// The function is idempotent: a group that fails to release keeps all of its
// member ConfigMaps, so a retried deletion attempt (a new DeleteBackupRequest
// for the same backup) has the full member list again, and a group that was
// already released is simply released again, which is a no-op for a CSI
// driver's idempotent DeleteVolumeGroupSnapshot.
func ReleaseBackupVolumeGroupSnapshots(
	ctx context.Context,
	backup *velerov1.Backup,
	client crclient.Client,
	log logrus.FieldLogger,
) error {
	if backup.UID == "" {
		return nil
	}

	cmList := &corev1api.ConfigMapList{}
	if err := client.List(ctx, cmList, crclient.InNamespace(backup.Namespace), crclient.MatchingLabels(map[string]string{
		velerov1.BackupUIDLabel:                 string(backup.UID),
		velerov1.VolumeGroupSnapshotMemberLabel: "true",
	})); err != nil {
		return errors.Wrapf(err, "listing VGS member ConfigMaps for backup %s", backup.Name)
	}
	if len(cmList.Items) == 0 {
		return nil
	}

	type group struct {
		driver          string
		snapshotHandles []string
		memberCMs       []*corev1api.ConfigMap
	}
	groups := map[string]*group{}
	for i := range cmList.Items {
		cm := &cmList.Items[i]
		member := vgsMember{}
		if err := json.Unmarshal([]byte(cm.Data["member"]), &member); err != nil {
			log.WithError(err).Warnf("Skipping unparsable VGS member ConfigMap %s", cm.Name)
			continue
		}
		g, ok := groups[member.GroupSnapshotHandle]
		if !ok {
			g = &group{driver: member.Driver}
			groups[member.GroupSnapshotHandle] = g
		}
		if member.SnapshotHandle != "" && !slices.Contains(g.snapshotHandles, member.SnapshotHandle) {
			g.snapshotHandles = append(g.snapshotHandles, member.SnapshotHandle)
		}
		g.memberCMs = append(g.memberCMs, cm)
	}

	// VolumeGroupSnapshotClasses are cluster-scoped and shared by every group
	// released below, so they are resolved once here instead of once per
	// group inside releaseVolumeGroupSnapshot: a backup with several distinct
	// VolumeGroupSnapshots would otherwise issue one identical List per
	// group. A list failure is non-fatal, matching the per-content fallback
	// this replaces: without it the released contents simply carry no
	// deletion-secret annotations.
	vgsClasses, err := ListVGSClasses(ctx, client)
	if err != nil {
		log.WithError(err).Warn("Failed to list VolumeGroupSnapshotClasses for group snapshot deletion secrets")
		vgsClasses = nil
	}

	var errs []error
	for groupSnapshotHandle, g := range groups {
		if err := releaseVolumeGroupSnapshot(ctx, client, log, backup, g.driver, groupSnapshotHandle, g.snapshotHandles, vgsClasses); err != nil {
			errs = append(errs, err)
			continue
		}
		for _, cm := range g.memberCMs {
			if err := client.Delete(ctx, cm); err != nil && !apierrors.IsNotFound(err) {
				log.WithError(err).Warnf("Failed to delete VGS member ConfigMap %s after release", cm.Name)
			}
		}
	}
	return kubeerrs.NewAggregate(errs)
}

// releaseVolumeGroupSnapshot creates one temporary static
// VolumeGroupSnapshotContent for groupSnapshotHandle with the complete
// snapshotHandles list and deletes it, triggering DeleteVolumeGroupSnapshot.
// vgsClasses is resolved once by the caller and shared across every group
// released in the same ReleaseBackupVolumeGroupSnapshots call.
func releaseVolumeGroupSnapshot(
	ctx context.Context,
	client crclient.Client,
	log logrus.FieldLogger,
	backup *velerov1.Backup,
	driver, groupSnapshotHandle string,
	snapshotHandles []string,
	vgsClasses *volumegroupsnapshotv1.VolumeGroupSnapshotClassList,
) error {
	suffix := util.GenerateSha256FromTwoStrings(string(backup.UID), groupSnapshotHandle)
	contentName := "velero-tmp-vgsc-" + suffix
	labels := map[string]string{
		velerov1.BackupNameLabel:                     label.GetValidName(backup.Name),
		velerov1.BackupUIDLabel:                      string(backup.UID),
		velerov1.VolumeGroupSnapshotTempContentLabel: "true",
	}
	// The reference points at a VolumeGroupSnapshot that does not exist; the
	// CRD requires name and namespace to be set, and the sidecar processes
	// pre-provisioned content deletion without a bound VolumeGroupSnapshot.
	ref := corev1api.ObjectReference{
		Name:      "velero-tmp-vgs-" + suffix[:8],
		Namespace: backup.Namespace,
	}

	if _, err := CreateStaticVGSCForHandles(
		ctx, client, log, contentName, driver, groupSnapshotHandle, snapshotHandles,
		snapshotv1.VolumeSnapshotContentDelete, labels, ref, backup, vgsClasses, true,
	); err != nil {
		return err
	}

	timeout := backup.Spec.CSISnapshotTimeout.Duration
	if timeout <= 0 {
		timeout = defaultVGSCReleaseTimeout
	}

	// The content is created with spec only: the sidecar's own
	// GetVolumeGroupSnapshot validation promotes the group handle into its
	// status, and its delete dispatch only issues the real
	// DeleteVolumeGroupSnapshot once that status handle exists. Wait for that
	// confirmation before deleting — deleting earlier would race the sidecar's
	// first sync, which would remove the finalizer without the backend delete
	// and leak the group snapshot. The wait also exits successfully when
	// validation reports the group as not found (see waitForVGSCReady): that
	// is the state a retried deletion of an already-released group presents,
	// and the delete that follows completes as a no-op, so the retry succeeds
	// instead of wedging on a validation that can never pass.
	if err := waitForVGSCReady(ctx, client, log, contentName, timeout); err != nil {
		return errors.Wrapf(err, "validating temporary VolumeGroupSnapshotContent %s for group snapshot %s", contentName, groupSnapshotHandle)
	}

	log.Infof("Deleting temporary VolumeGroupSnapshotContent %s to release group snapshot %s", contentName, groupSnapshotHandle)
	if err := DeleteVGSC(ctx, client, contentName); err != nil && !apierrors.IsNotFound(err) {
		return errors.Wrapf(err, "deleting temporary VolumeGroupSnapshotContent %s", contentName)
	}

	// Delete only requests removal: the bound-protection finalizer keeps the
	// object present (DeletionTimestamp set) until the sidecar's real
	// DeleteVolumeGroupSnapshot call actually succeeds, so a still-pending or
	// permanently failed delete looks identical to a successful one unless
	// this is checked explicitly. Without this, a bad member handle list (or
	// any other backend failure) would be reported as a successful release,
	// and the member ConfigMaps — the only record that could retry it — would
	// be deleted right along with it.
	if err := waitForVGSCReleased(ctx, client, log, contentName, timeout); err != nil {
		return errors.Wrapf(err, "releasing group snapshot %s", groupSnapshotHandle)
	}

	log.Infof("Confirmed release of group snapshot %s via VolumeGroupSnapshotContent %s", groupSnapshotHandle, contentName)
	return nil
}

// waitForVGSCReady polls name until the CSI snapshotter sidecar marks the
// content readyToUse. For the spec-only content the release path creates,
// that only happens once the sidecar's GetVolumeGroupSnapshot validation
// against the driver succeeds and it promotes the group handle into status —
// the same promotion the content's deletion depends on.
//
// A group that no longer exists on the backend — the state a retried
// deletion of an already-released group presents — can never validate, so
// the wait also exits successfully when the sidecar's recorded validation
// error carries the gRPC NotFound code: the release's goal is already met,
// and the delete that follows completes as a no-op through the sidecar's
// no-handle path. This is the plain temporary VolumeSnapshotContent flow's
// tolerance for already-deleted snapshots, expressed as an explicit exit
// instead of a silent race: the plain flow cannot distinguish a deleted
// snapshot from a live one whose validation was merely slow, while this
// wait can, because the driver's answer is recorded in Status.Error.
//
// Keying the exit on the gRPC status code rather than message text keeps
// validation failures on live groups failing loudly at the timeout instead
// of being mistaken for a missing group: missing credentials surface as
// Internal ("provided secret is empty"), ceph-csi's source-volume-id bug as
// Aborted, and a Kubernetes secret lookup error carries no gRPC code at all
// — none of them match. On timeout, the last recorded validation error is
// included in the returned error. A content that disappears before becoming
// ready aborts immediately: nothing else deletes it while it carries the
// bound-protection finalizer, so it cannot come back.
func waitForVGSCReady(ctx context.Context, client crclient.Client, log logrus.FieldLogger, name string, timeout time.Duration) error {
	pollErr := wait.PollUntilContextTimeout(ctx, vgscReleasePollInterval, timeout, true, func(ctx context.Context) (bool, error) {
		content, err := GetVGSC(ctx, client, name)
		switch {
		case apierrors.IsNotFound(err):
			return false, errors.Errorf("VolumeGroupSnapshotContent %s disappeared before becoming ready", name)
		case err != nil:
			log.WithError(err).Debugf("Retrying: failed to check readiness of VolumeGroupSnapshotContent %s", name)
			return false, nil
		case content.Status != nil && content.Status.ReadyToUse != nil && *content.Status.ReadyToUse:
			return true, nil
		case content.Status != nil && content.Status.Error != nil && content.Status.Error.Message != nil &&
			isGroupNotFoundValidation(*content.Status.Error.Message):
			log.Infof("Validation of VolumeGroupSnapshotContent %s reports the group as not found; treating it as already released", name)
			return true, nil
		default:
			return false, nil
		}
	})
	if pollErr == nil {
		return nil
	}
	if content, err := GetVGSC(ctx, client, name); err == nil &&
		content.Status != nil && content.Status.Error != nil && content.Status.Error.Message != nil {
		return errors.Wrapf(pollErr, "not readyToUse within %s (sidecar validation error: %s)", timeout, *content.Status.Error.Message)
	}
	return errors.Wrapf(pollErr, "not readyToUse within %s", timeout)
}

// isGroupNotFoundValidation reports whether msg, the sidecar's recorded
// validation error for a pre-provisioned group content, carries the gRPC
// NotFound status code — the driver's answer that the group does not exist.
// The gRPC error string formats the code as "rpc error: code = NotFound
// desc = ...", lowercased for the comparison. Matching the code rather than
// message wording keeps failures that merely read like "not found" — a
// missing secret ("secrets \"x\" not found") is a Kubernetes error with no
// gRPC code, and wrong credentials surface as Internal — from being
// mistaken for a missing group and skipping the release of a live one.
func isGroupNotFoundValidation(msg string) bool {
	return strings.Contains(strings.ToLower(msg), "code = notfound")
}

// waitForVGSCReleased polls name until its VolumeGroupSnapshotHandle status
// clears or the object itself is gone — either of which the CSI snapshotter
// sidecar only does once DeleteVolumeGroupSnapshot actually succeeds (see
// clearGroupSnapshotContentStatus in the sidecar source, called right before
// the finalizer is removed). A persistent error reading the content is
// tolerated and retried rather than failing immediately, since the timeout
// is the intended backstop for exactly this kind of transient condition.
func waitForVGSCReleased(ctx context.Context, client crclient.Client, log logrus.FieldLogger, name string, timeout time.Duration) error {
	pollErr := wait.PollUntilContextTimeout(ctx, vgscReleasePollInterval, timeout, true, func(ctx context.Context) (bool, error) {
		content, err := GetVGSC(ctx, client, name)
		switch {
		case apierrors.IsNotFound(err):
			return true, nil
		case err != nil:
			log.WithError(err).Debugf("Retrying: failed to check release status of VolumeGroupSnapshotContent %s", name)
			return false, nil
		case content.Status == nil || content.Status.VolumeGroupSnapshotHandle == nil:
			return true, nil
		default:
			return false, nil
		}
	})
	if pollErr == nil {
		return nil
	}
	if reason := describeVGSCReleaseFailure(ctx, client, name); reason != "" {
		return errors.Wrapf(pollErr, "not confirmed released from the backend within %s (%s)", timeout, reason)
	}
	return errors.Wrapf(pollErr, "not confirmed released from the backend within %s", timeout)
}

// describeVGSCReleaseFailure returns the reason and message of the most
// recent warning event recorded against name, or "" if none is found. A
// failed deleteCSIGroupSnapshotOperation only records a Kubernetes Event
// (reason GroupSnapshotDeleteError, with a fixed, generic message — the
// underlying CSI/gRPC error detail is only logged by the sidecar itself,
// never exposed through the Event or Status.Error) — unlike the
// create/validate paths, it never sets Status.Error. Since
// VolumeGroupSnapshotContent is cluster-scoped, client-go's event recorder
// files that event under the default namespace. This confirms a delete was
// actually attempted and failed, not why; best effort, so any error here is
// swallowed, since this only enriches an already-failing error with extra
// context.
func describeVGSCReleaseFailure(ctx context.Context, client crclient.Client, name string) string {
	events := &corev1api.EventList{}
	if err := client.List(ctx, events, crclient.InNamespace(metav1.NamespaceDefault)); err != nil {
		return ""
	}
	var latest *corev1api.Event
	for i := range events.Items {
		event := &events.Items[i]
		if event.InvolvedObject.Name != name || event.Type != corev1api.EventTypeWarning {
			continue
		}
		if latest == nil || event.LastTimestamp.After(latest.LastTimestamp.Time) {
			latest = event
		}
	}
	if latest == nil {
		return ""
	}
	return latest.Message
}
