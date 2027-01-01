# VolumeGroupSnapshot cleanup for data mover backups

_Note_: The preferred style for design documents is one sentence per line.

## Abstract
Data mover backups of VolumeGroupSnapshot (VGS) members leak their snapshots, both as Kubernetes objects and as snapshots on the storage backend.
This proposal deletes the group snapshot from the storage when a data mover backup is finished, following the CSI spec and KEP-3476.
Native CSI backups are not covered here.
Tracked in velero-io/velero#10688.

## Background
The CSI spec forbids calling `DeleteSnapshot` for a snapshot that the driver reported with a `group_snapshot_id`.
Members are deleted with `DeleteVolumeGroupSnapshot`, which takes the group handle and the complete list of member snapshot IDs.
external-snapshotter follows this:
- the CSI sidecar calls `DeleteSnapshot` for a VolumeSnapshotContent (VSC) only if its `deletionPolicy` is `Delete` and `status.volumeGroupSnapshotHandle` is not set;
- it calls `DeleteVolumeGroupSnapshot` only for a VolumeGroupSnapshotContent (VGSC) with `deletionPolicy: Delete`, with the member list from the VGSC.

The policy of a member VSC therefore never deletes a member from the storage.
Only the group decides.
`Retain` on a member VSC only makes sure that the sidecar never calls `DeleteSnapshot` for it, also for drivers that do not report the group ID.

For each member, the data mover exposer creates its own backup VolumeSnapshot in the Velero namespace, bound to a static backup VSC with the member's snapshot handle.
The original member VolumeSnapshot and VSC stay, because deleting a member is blocked while its VGS exists.

Velero currently leaks:
- the backup VolumeSnapshot and VSC of each member, because `CleanUp` skips VolumeSnapshots that belong to a group;
- the group snapshot on the storage, because at backup end the VGSC is set to `Retain` before the VGS is deleted;
- the original member VSCs, because they are set to `Retain`, and the cleanup only finds them by a backup label that the VolumeSnapshot backup action sets, which does not run for data mover backups.

## Goals
- No snapshot API objects of a group remain in the cluster after a data mover backup finishes.
- No snapshot of a group remains on the storage after a data mover backup finishes.

## Non Goals
- Native CSI backups.
- Deleting the group snapshot before the backup finishes.
- Support for CSI drivers that violate the spec.

## High-Level Design
1. The exposer creates the backup VSC of a member with `Retain`, so the sidecar never calls `DeleteSnapshot` for it.
   `CleanUp` deletes the backup VolumeSnapshot and the `Retain` backup VSC, which only removes the API objects.
2. When the backup finishes, the VGSC is set to `Delete` before the VGS is deleted.
   The sidecar then calls `DeleteVolumeGroupSnapshot` with the complete member list from the VGSC status.
3. The original member VSCs are set to `Retain` before the VGS is deleted and deleted after it.
   They are also found through the member VolumeSnapshots, and labeled, so retries still find them.

## Detailed Design

### Exposer
`createBackupVSC` uses `Retain` if the original member VSC has `status.volumeGroupSnapshotHandle`, otherwise `Delete` as before.
`CleanUp` deletes the backup VolumeSnapshot directly, also for group members, because the data mover owns it.
It then deletes the backup VSC if its policy is `Retain`.
A non-member backup VSC uses `Delete` and is removed by the sidecar with its VolumeSnapshot, as before.

### Cleanup at backup end
`CleanupBackupVolumeGroupSnapshots` sets the VGSC to `Delete` if `backup.Spec.SnapshotMoveData` is set, and to `Retain` otherwise, before it deletes the VGSC and the VGS.
Deleting the VGS makes the snapshot controller delete the member VolumeSnapshots and the VGSC, and the sidecar calls `DeleteVolumeGroupSnapshot`.

Member VSCs are found by backup UID label, by the `boundVolumeSnapshotContentName` of the labeled member VolumeSnapshots, and by `status.volumeGroupSnapshotHandle`.
They are set to `Retain` and labeled before the VGS is deleted.
For data mover backups they are deleted after the VGS, if no error occurred, so a retry can still find them.
All steps are idempotent, because the cleanup is retried through `VolumeGroupSnapshotCleanupCompletedAnnotation`.

### Timing
The group snapshot is deleted when the backup finishes, not when the last member upload finishes.
The VGS must stay until every member upload has started, because deleting it deletes the member VolumeSnapshots that the DataUploads read.
Tracking the uploads per group would delete it a bit earlier, at the cost of more state and more ways to fail.

## Alternatives Considered
- **Move the group to the Velero namespace, like a single snapshot.**
  The original VGS can only be deleted after all member uploads have started, and two VGSCs for the same group make the snapshot controller pick an arbitrary one when it looks up the group of a member.
- **Set the member VSCs to `Delete`.**
  Spec-compliant for drivers that report the group ID, because the sidecar then skips `DeleteSnapshot`.
  For drivers that do not report it, the sidecar would call `DeleteSnapshot` for members, which the CSI spec forbids and strict drivers reject.

## Security Considerations
None.

## Compatibility
Group snapshots of data mover backups that finished before this change are not deleted and must be cleaned up manually.
Native CSI backups are unchanged.

## Implementation
1. Exposer: `Retain` backup VSC for members and delete the backup objects in `CleanUp`.
2. Cleanup at backup end for data mover backups.
3. E2E test with csi-driver-host-path.
