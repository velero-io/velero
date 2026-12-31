# Block Data Mover: Incremental Backups on Storage That Requires the Base Snapshot for Delta

## Abstract

This design adds incremental backup support to the Velero block data mover for storage that requires the base snapshot for delta: storage types, such as Ceph RBD, that need the base (parent) volume snapshot to still exist when changed blocks are computed.
Velero decides when to retain a snapshot inside the CSI snapshot exposer, and the DataUpload carries the snapshot handle in `spec.csiSnapshot` from the moment it is created.
It keeps one snapshot per volume: the exposer asks for the parent's deletion when the next backup of the volume completes, and backup deletion asks for the deletion of the snapshot of every block data mover DataUpload of the backup.
Both go through a temporary VolumeSnapshotContent that the CSI snapshotter sidecar deletes; Velero issues the request and does not wait for the driver.
Retention no longer depends on the `deletionPolicy` of the user's VolumeSnapshotClass.
It targets Velero 1.19.1, as agreed in the 2026-10-27 community meeting (#10743, #10744).

## Background

The CSI Changed Block Tracking (CBT) API lets a driver compute the delta between two volume snapshots.
The block data mover builds incremental backups from that metadata, see the [block data mover design][2], section "Volume Snapshot Retention".
Storage types fall into two kinds, named here after the `requireBaseSnapshotForDelta` field of the snapshot metadata API:

- **Base snapshot not required** (`requireBaseSnapshotForDelta: false`): the driver computes changes from its own change-tracking state, so the base snapshot can be deleted as soon as the backup completes, e.g. vSphere.
- **Base snapshot required** (`requireBaseSnapshotForDelta: true`): the driver computes changes by diffing against the base snapshot its changeId refers to ([1], "ChangeId"). That snapshot must still exist in the storage when `GetMetadataDelta` is called, e.g. Ceph RBD.

On storage that requires the base snapshot, deleting the backup snapshot after each backup forces every later "incremental" back to a full read of the allocated blocks, and incremental restores degrade to full restores.

A driver declares which case it is through `SnapshotMetadataService.spec.requireBaseSnapshotForDelta` ([kubernetes-csi/external-snapshot-metadata#258](https://github.com/kubernetes-csi/external-snapshot-metadata/issues/258), [ceph/ceph-csi#6680](https://github.com/ceph/ceph-csi/issues/6680)).
The field is released in external-snapshot-metadata v1.2.0 (#10722).
When a driver sets it, Velero follows it and needs no user configuration.
The `requireBaseSnapshotForDelta` setting of this design carries the same name and states the same fact by hand, per storage class in the node-agent configuration.
It is the manual configuration for drivers that do not set the field yet and for clusters whose `SnapshotMetadataService` CRD does not have it.

Release status in three facts:

- Velero 1.19.0 deletes every data mover snapshot at cleanup, whatever the VolumeSnapshotClass says (#10753); storage that requires the base snapshot is a known issue, every backup is a full read.
  A `Retain` VolumeSnapshotClass is not recommended for data movers, and when one is used the storage snapshot is still deleted; only the VolumeSnapshotContent object is left in the cluster ([documented](https://velero.io/docs/v1.19/csi-snapshot-data-movement/#volumesnapshotclass)).
- Velero 1.19.1 adds this design: retention of one base snapshot per volume where the driver or the user asks for it, released by the next completed backup.
- Only main between 2026-09-09 and 2026-10-29 kept backup snapshots through `deletionPolicy` inheritance (#10307), and nothing deleted them: every backup of such a build leaked one storage snapshot per volume, the file system data mover included (#10693, #10723).
  No release shipped that behavior.

## Goals

- Retain the base snapshot for the block data mover when the driver's `SnapshotMetadataService` declares `requireBaseSnapshotForDelta`, with no user configuration.
- Let users opt into base snapshot retention through configuration Velero owns when the driver declares nothing, independent of the VolumeSnapshotClass `deletionPolicy`.
- Own the retained snapshot's lifecycle: a volume keeps one retained snapshot at rest, released when the next backup of the volume completes, and a backup's snapshot is deleted when the backup is deleted ([rolling base](#rolling-base)).
- Record the snapshot handle in the backup, so it survives Velero restarts and backup sync to another cluster, and an operator can always find the handle of a snapshot Velero did not delete.
- Retain no snapshot for failed, canceled or interrupted data movements.
- Never fail a completed data movement, and never block a backup deletion, for a retention step.
- Retain nothing for storage that does not require the base snapshot: a driver that declares nothing and a user who does not opt in keep today's backup behavior.

## Non Goals

- Honoring a `Retain` VolumeSnapshotClass.
- Retention for volumes backed up through a VolumeGroupSnapshot.
The sidecar never issues `DeleteSnapshot` for a group member, so retention needs group-level handling; neither the driver's declaration nor the manual setting retains for them, and on storage that requires the base snapshot their backups stay full reads.
Tracked in #10915; on Ceph RBD the snapshot metadata calls also fail for group members today ([ceph-csi issue 6763](https://github.com/ceph/ceph-csi/issues/6763)).
- The restore-side baseline snapshot, cleaned up separately in #10699.
- Concurrent backups of one volume are unsupported and out of scope.
- Deleting the Velero namespace while retained snapshots exist.
An uninstall deletes the backups first, which deletes their snapshots; a namespace teardown that skips that step leaves the storage snapshots behind with their records gone.
- Keeping N local snapshots for fast restore (#7002 / #6240).
- Changes to the repository-side incremental chain: repo snapshots, parent selection and fallback to full backup keep working as specified in [1].
- Accounting for snapshots the driver did not delete.
A VolumeSnapshotContent left in deletion is the only trace, and manual cleanup starts from it ([manual cleanup](#manual-cleanup)).

## High-Level Design

Retention is decided per volume by the CSI snapshot exposer in the node-agent ([configuration](#configuration)).
When the driver's `SnapshotMetadataService` sets `spec.requireBaseSnapshotForDelta`, that value decides.
Otherwise the node-agent `backupPVC` configuration decides: a `requireBaseSnapshotForDelta` setting per storage class, off by default.
Retention applies to the block data mover only.
The exposer is the only component with retention logic: the backup controller, the backup-deletion controller and the DataUpload controller stay neutral to data movers.

The backup VolumeSnapshotContent is created with `deletionPolicy: Delete`, as on current main.
The exposer's existing `RetainVSC` call is not this retention: it keeps the storage snapshot alive only while ownership passes from the user's content to the backup content, and the backup content keeps `Delete` ([retaining the snapshot](#retaining-the-snapshot)).
Retention here means switching that *backup* content to `Retain` so the storage snapshot outlives the backup's cleanup.
The backup action that creates the DataUpload writes the snapshot handle, the deletion secret and the managed-by value into `DataUpload.spec.csiSnapshot`, next to the driver that is already there.
When the data movement completes, the DataUpload controller calls the exposer, and the exposer switches the content to `Retain`, best effort, so the snapshot survives the cleanup that follows.
That cleanup deletes the backup VolumeSnapshot and, best effort, the backup VolumeSnapshotContent object, so on the normal path no API object outlives the backup.
The only objects that outlive a backup are the DataUpload in the tarball and, after a release or a backup deletion the driver has not finished, a temporary VolumeSnapshotContent in deletion.

The DataUpload in the backup tarball is the only record a deletion reads.
Nothing reads or writes other DataUploads in the cluster, and retention writes nothing to a DataUpload after its creation.

Data movements that do not complete never retain: only the completion path calls the exposer's retention step ([unfinished data movements](#unfinished-data-movements)).

A retained snapshot is released by the next completed backup of the same volume that retained its own snapshot, which knows the base handle its delta was computed against ([releasing the base at completion](#releasing-the-base-at-completion)).
A backup's snapshot is deleted when the backup is deleted, in a delete item action that runs first in the backup-deletion controller's order ([deletion on backup deletion](#deletion-on-backup-deletion)).
Both issue the deletion through one primitive, a temporary VolumeSnapshotContent named after the handle, and return without waiting for the driver ([deleting a storage snapshot through a temporary content](#deleting-a-storage-snapshot-through-a-temporary-content)).

```mermaid
flowchart TD
    B["backup action creates the DataUpload<br/>with the snapshot handle in spec.csiSnapshot"] --> DP[data path completes]
    DP --> OC["DataUpload controller calls<br/>the exposer's OnCompleted"]
    OC --> DEC{"exposer: base snapshot required?<br/>(driver declaration, else backupPVC configuration)"}
    DEC -->|no| X["nothing retained: cleanup deletes<br/>the snapshot as today"]
    DEC -->|yes| RT{"best effort: patch backup VSC Retain"}
    RT -->|failed| NR["log; cleanup as today;<br/>next backup is a full read"]
    RT -->|ok| REL["issue deletion of the parent handle<br/>through a temporary VSC; log; return"]
    REL --> C["Exposer.CleanUp, plus best-effort<br/>delete of the backup VSC object"]
    C --> T[DataUpload in backup tarball carries the handle]
    T --> D[velero backup delete]
    D --> DA["DataUpload delete item action: issue deletion of the handle<br/>of every block data mover DataUpload; let the backup go"]
    DA --> P[delete repository data, DataUploads, tarball]
```

## Detailed Design

### Configuration

The CSI snapshot exposer decides whether a volume's base snapshot is retained.
It reads two sources when the data movement completes, in this order:

1. **The driver's declaration.**
   The exposer reads the `SnapshotMetadataService` named after the volume's CSI driver.
   When `spec.requireBaseSnapshotForDelta` is set, `true` or `false`, Velero honors it.
   A manual `true` under a driver's `false` is ignored, with a warning in the node-agent log that names both values.
   A manual `false` is the default, so it reads as no setting and needs no warning.
2. **The node-agent configuration.**
   When the field is not set, the `requireBaseSnapshotForDelta` setting below decides, and without it nothing is retained.

The field counts as not set when the driver does not set it, when the cluster's `SnapshotMetadataService` CRD has no such field, and when the driver has no `SnapshotMetadataService` or the CRD is not installed.
A failed read is logged as a warning and treated as not set, so a backup never fails for it.
One line in the node-agent log names the value and what decided it: the driver's declaration, the configuration, or the default when neither is set.

The manual configuration reuses the `backupPVC` section of the node-agent configuration, which already holds the per storage class settings of a data movement backup ([BackupPVC configuration](https://velero.io/docs/main/data-movement-backup-pvc-configuration/)).
The entry of a storage class gains one boolean, `requireBaseSnapshotForDelta`:

```json
{
    "backupPVC": {
        "rook-ceph-block": {
            "requireBaseSnapshotForDelta": true
        }
    }
}
```

The key is the storage class of the source volume, as for the other `backupPVC` settings.
The parent design [1] sketches the option as `RetainSnapshot`; this design names it `requireBaseSnapshotForDelta`, after the `SnapshotMetadataService` field, so the manual setting and the driver's declaration are one concept.
A storage class expresses the requirement at its own granularity: requiring the base snapshot is a property of the storage, so all volumes of that class opt in together.

The setting defaults to `false`, which is today's behavior: the snapshot is deleted when the backup completes.
The node-agent loads its configuration at start, so a change applies after the node-agent restarts, as for the other `backupPVC` settings.
Both sources are only read for volumes backed up by the block data mover; the file system data mover ignores the setting.
The DataUpload of a VolumeGroupSnapshot member carries no snapshot handle (Non Goals), so neither source retains for it, and a log line says so.

The exposer makes the decision itself.
Nothing about it is written to the DataUpload, and the volume policy does not change.

```mermaid
flowchart TD
    V[data movement completed] --> DM{data mover?}
    DM -->|not velero-block| NO1["no base-snapshot retention: backup VSC stays Delete,<br/>snapshot deleted at cleanup as today"]
    DM -->|velero-block| H{"snapshot handle on the DataUpload?"}
    H -->|"no: VolumeGroupSnapshot member"| NO1
    H -->|yes| DD{"driver's SnapshotMetadataService sets<br/>spec.requireBaseSnapshotForDelta?"}
    DD -->|true| YES["retain: best-effort Retain"]
    DD -->|false| NO2["no base-snapshot retention, 1.19.0 behavior;<br/>decision logged"]
    DD -->|"not set"| PM{"backupPVC entry of the storage class sets<br/>requireBaseSnapshotForDelta: true?"}
    PM -->|no entry, or false| NO2
    PM -->|true| YES
```

### Retaining the snapshot

**The snapshot's details on the DataUpload.**
`CSISnapshotSpec`, the type of `DataUpload.spec.csiSnapshot`, gains three optional fields next to the driver it already has:

```go
type CSISnapshotSpec struct {
    // existing fields: VolumeSnapshotNamespace, VolumeSnapshot, StorageClass,
    // SnapshotClass, Driver, CleanUp

    // SnapshotHandle is the CSI handle of the snapshot to be backed up
    // +optional
    SnapshotHandle string `json:"snapshotHandle,omitempty"`

    // SnapshotterSecretRef is the secret the CSI driver uses for operations on the snapshot
    // +optional
    SnapshotterSecretRef *corev1api.SecretReference `json:"snapshotterSecretRef,omitempty"`

    // ManagedByLabelValue is the value of the snapshot.storage.kubernetes.io/managed-by
    // label of the VolumeSnapshotContent, when set
    // +optional
    ManagedByLabelValue string `json:"managedByLabelValue,omitempty"`
}
```

The CSI PVC backup action fills them when it creates the DataUpload.
It already waits for the VolumeSnapshotContent's handle before that point and copies the driver from the same content.
The handle is the content's `status.snapshotHandle`.
The deletion secret is not a field: it lives in the content's `snapshot.storage.kubernetes.io/deletion-secret-name` and `-namespace` annotations.
The backup action leaves the three fields empty when the snapshot is a VolumeGroupSnapshot member (Non Goals).
The fields are additive, so the DataUpload CRD change is backward compatible; DataDownload shares the type and leaves them empty.
Every field has a reader in the release and in the backup deletion: the handle names the snapshot, the secret and the managed-by value go onto the temporary content.
The driver selects the sidecar and the installed-driver check.
The handle is on the DataUpload before the snapshot can be retained, so a retained snapshot is always recorded, and no component writes a retention result to the DataUpload.

**The exposer's step at completion.**
`SnapshotExposer` (pkg/exposer/snapshot.go) gains one method, `OnCompleted`.
The DataUpload controller calls it in `OnDataUploadCompleted` (pkg/controller/data_upload_controller.go), before the existing `CleanUp` call.
The call is neutral to data movers.
The DataUpload controller passes the DataUpload's `spec.csiSnapshot`, its data mover, the `backupPVC` configuration and the data path result's `ParentSnapshotHandle`, as it passes the expose parameters today.
The method returns nothing, so it cannot fail the DataUpload.

```go
type SnapshotExposer interface {
    // existing methods: Expose, GetExposed, PeekExposed, DiagnoseExpose, CleanUp

    // OnCompleted runs the steps the exposer needs after the data movement of
    // an exposed snapshot completed. It is called before CleanUp.
    OnCompleted(context.Context, corev1api.ObjectReference, any)
}
```

The CSI exposer's `OnCompleted`:

1. Returns when the data mover is not the block data mover, or when the DataUpload carries no snapshot handle.
2. Makes the [configuration](#configuration) decision, and returns when the base snapshot is not required.
3. Patches the backup content's `deletionPolicy` to `Retain`, one attempt.
   If the patch fails, it logs a warning and returns; the content stays `Delete` and the snapshot is deleted at cleanup as today.
4. Issues the deletion of the parent snapshot ([releasing the base at completion](#releasing-the-base-at-completion)).

`Exposer.CleanUp` keeps its signature and runs for every outcome as today.
It gains one best-effort step, the delete of the backup content object by name; a content object that lingers is logged.
The explicit delete is needed because a VolumeSnapshot deletion cascades to its content only when the content's policy is `Delete`, and deleting a `Retain` content removes only the API object.
The status update that marks the DataUpload `Completed` follows the cleanup, unchanged.

Nothing in `OnCompleted` can fail the backup.
A handle the API server pruned (a 1.19.1 binary against a DataUpload CRD that was not updated with it) reads as no handle: step 1 returns, and the next backup is a full read.
The startup schema check of #9260 (`--crd-schema-check`) lists the missing field at server start.

```mermaid
flowchart TD
    CR["backup action creates the DataUpload:<br/>handle, secret, managed-by in spec.csiSnapshot"] --> DP[data path completes]
    DP --> OC{"OnCompleted: block data mover,<br/>handle present, base snapshot required?"}
    OC -->|no| CU0[Exposer.CleanUp as today: snapshot deleted]
    OC -->|yes| RT{"patch VSC Retain<br/>(one attempt)"}
    RT -->|failed| SK["log warning;<br/>content stays Delete"]
    SK --> CU0
    RT -->|ok| REL[issue deletion of the parent handle]
    REL --> CU["Exposer.CleanUp as today;<br/>best-effort delete of the backup VSC object"]
    CU --> ST[status update: Completed, as today]
    CU0 --> ST
    RT -. crash after Retain, before cleanup .-> W2["snapshot retained, handle on the DataUpload: correct;<br/>backup VS and VSC objects left"]
```

### Unfinished data movements

Retention is applied only when a data movement finishes.
Only `OnDataUploadCompleted` calls the exposer's `OnCompleted`, and only `OnCompleted` patches `Retain`.
A cancel, failure or timeout therefore leaves a content that still reads `Delete`, and the cleanup that path runs deletes the snapshot as today.
No path can produce a retained, unrecorded snapshot: the handle is on the DataUpload from its creation.

Two windows remain at completion, both acceptable:

- A crash after the `Retain` patch and before the cleanup leaves the snapshot retained, which is correct, and the exposer's objects behind.
  The backup pod and the backup PVC carry an ownerReference to the DataUpload (pkg/exposer/csi_snapshot.go) and are garbage-collected with it when the backup is deleted.
  The backup VolumeSnapshot carries no ownerReference by design, and the VolumeSnapshotContent is cluster-scoped, so both are left for an operator.
  When the node-agent restarts, it resumes the DataUpload and runs `OnCompleted` again, which repeats the `Retain` patch and the parent release.
  A parent release that still does not happen is left to the parent backup's deletion.
- The `Completed` status update declines, as today, when another final phase is already set.
  The snapshot is then retained and its parent released, while the DataUpload is not `Completed`.
  The next backup of the volume can be a full read, and the retained snapshot is deleted when its backup is deleted.

A DataUpload deleted through the API keeps its snapshot: its handle lives on in the backup tarball, and the backup deletion finds it there.

### Deleting a storage snapshot through a temporary content

Both the release and the backup deletion delete a storage snapshot the same way.
The caller creates a statically provisioned VolumeSnapshotContent named `vsc-<hash>` of the driver and the snapshot handle, with `deletionPolicy: Delete`, the handle in `spec.source.snapshotHandle`, no `volumeSnapshotClassName`, the `snapshot.storage.kubernetes.io/volumesnapshotcontent-bound-protection` finalizer, the DataUpload's `managed-by` label value and the DataUpload's deletion secret in the `snapshot.storage.kubernetes.io/deletion-secret-name` and `-namespace` annotations.
It seeds the handle into `status.snapshotHandle` through the status subresource, then deletes the content and returns.
The CSI snapshotter sidecar issues `DeleteSnapshot` to the driver and removes the content when the driver answers.
The name is deterministic so a second request for the same handle, a release and a backup deletion that meet, or a retry, gets `AlreadyExists` and reuses the content.

The finalizer and the status seed are what make the sidecar act: it calls `DeleteSnapshot` only for a content whose status carries the handle, and drops a content without one silently, with no CSI call.
The same pattern already serves legacy CSI backup deletion (`internal/delete/actions/csi/volumesnapshotcontent_action.go`, [clean artifacts in CSI flow](Implemented/clean_artifacts_in_csi_flow.md)) without those two guards; aligning it is a separate change, outside this design.

Velero issues the deletion and does not wait for the driver to confirm it.
Velero deletes every CSI snapshot this way today, in backup deletion and at the end of a data movement, whether the snapshot was retained or not.
Making Velero wait for and verify snapshot deletions is a change to those existing paths and is out of scope of this design.
A content that stays in deletion means the driver has not deleted the snapshot yet; the sidecar keeps retrying on its own backoff ([manual cleanup](#manual-cleanup)).
A snapshot that is already gone is success: the CSI spec's `DeleteSnapshot` section states "If a snapshot corresponding to the specified `snapshot_id` does not exist or the artifacts associated with the snapshot do not exist anymore, the Plugin MUST reply `0 OK`." ([spec.md, DeleteSnapshot](https://github.com/container-storage-interface/spec/blob/master/spec.md#deletesnapshot)), and ceph-csi and csi-driver-host-path comply.

### Releasing the base at completion

After the `Retain` patch, the exposer issues the deletion of the base this backup's delta was computed against.
The release needs the parent's snapshot handle, and the change ID is not always one.
On the generic CSI path `GetCBTInfo` (pkg/util/csi/cbt.go) takes the change ID from the VolumeSnapshotContent's handle; when the VolumeSnapshot carries the vSphere CNS annotations, the change ID is the CNS change ID.
Sent to `DeleteSnapshot`, a change ID that is not a handle answers `0 OK` and deletes nothing, so snapshots would pile up with no warning.

The handle is therefore carried explicitly.
The exposer passes the DataUpload's `spec.csiSnapshot.snapshotHandle` to the data-mover pod.
The block uploader writes it to the repository snapshot as a new tag, `cbt-snapshot-handle`, next to the `cbt-change-id` tag it writes today (pkg/uploader/block/snapshot.go).
The tag is specific to the block data mover: it goes through the tags the uploader already passes when it creates the snapshot, and the unified repository interface does not change.

The uploader detects the parent from the repository snapshot, whether the parent is provided or auto-detected, so returning the parent's details after a backup is generic uploader behavior.
`Provider.RunBackup` (pkg/uploader/provider/provider.go) returns them for both data movers.
The file system uploader returns the parent repository snapshot ID, the only detail it records.
The block uploader returns the parent repository snapshot ID, the parent source snapshot ID and the parent source snapshot handle.
On the next backup the block uploader reads the tag of the parent repository snapshot inside the data-mover pod; the node-agent does not have it, so the data path result reports it.
`BackupResult` (pkg/datapath/types.go) gains `ParentSnapshotHandle`, taken from those details and carried to the node-agent in the pod's termination message as `snapshotID` and `fallbackFull` are.
The DataUpload controller hands it to `OnCompleted` without reading it.
The uploader reports it whenever the parent repository snapshot has the tag, on either kind of storage and full-read fallback included; it does not decide whether the parent is deleted.
A parent taken before this release has no tag, so nothing is released for it; it was not retained either.

```go
type BackupResult struct {
    SnapshotID       string      `json:"snapshotID"`
    EmptySnapshot    bool        `json:"emptySnapshot"`
    Source           AccessPoint `json:"source,omitempty"`
    TotalBytes       int64       `json:"totalBytes,omitempty"`
    IncrementalBytes *int64      `json:"incrementalBytes,omitempty"`
    SourceSize       int64       `json:"sourceSize,omitempty"`
    FallbackFull     bool        `json:"fallbackFull,omitempty"`
    // ParentSnapshotHandle is the parent repository snapshot's
    // cbt-snapshot-handle tag, the CSI handle of the base snapshot; present
    // whenever the parent has the tag, empty otherwise.
    ParentSnapshotHandle string  `json:"parentSnapshotHandle,omitempty"`
}
```

The exposer decides: it issues the deletion only when `ParentSnapshotHandle` is present and this backup retained its own snapshot, that is the `Retain` patch succeeded.
That is the `requireBaseSnapshotForDelta` decision.
A backup on storage that does not require the base, a backup with neither the driver's declaration nor the manual setting, or one that failed the `Retain` switch issues nothing, and the parent snapshot stays until its backup is deleted.
Driver, deletion secret and managed-by value come from the current DataUpload's `spec.csiSnapshot`; the base is on the same storage.
The exposer runs the temporary-content deletion of [deleting a storage snapshot through a temporary content](#deleting-a-storage-snapshot-through-a-temporary-content) with the parent handle and returns.
It logs at info when the request was issued and at warning, with the handle and the driver, when it could not be issued because of an API error.
Nothing is written to the DataUpload, and nothing waits on the driver.
A release that was not issued, or that the driver does not finish, is left to the parent backup's deletion, whose tarball still carries the handle.

A failed or canceled backup never reaches this step, so its parent stays the chain's base for the retry, which is the cleanup-phase ordering Ramen uses ([rolling base](#rolling-base)).

```mermaid
flowchart TD
    OC[OnCompleted: base snapshot required] --> RT{Retain patch succeeded?}
    RT -->|no| N0["nothing issued;<br/>parent stays until its backup is deleted"]
    RT -->|yes| Q{ParentSnapshotHandle present?}
    Q -->|no| N1["nothing to release: first backup,<br/>or a parent without the tag"]
    Q -->|yes| S["temporary vsc-hash for the parent handle:<br/>create, seed status, delete, return"]
    S -->|issued| OK["log info; sidecar deletes the snapshot;<br/>one snapshot per volume at rest"]
    S -->|API error| TO["log warning with handle and driver;<br/>parent backup's deletion covers it"]
    OC -. crash before release .-> TO
```

### Deletion on backup deletion

Backup deletion is the authoritative removal: the newest snapshot of a chain is never released by a later backup if its backup is deleted first, if retention is turned off, or if the volume is gone, and a release can have been missed.
The existing DataUpload delete item action (`pkg/datamover/dataupload_delete_action.go`), which applies to `datauploads.velero.io` items in the tarball and writes the snapshot-info ConfigMap of the repository data, gains one step.
It issues the deletion for the snapshot handle of every block data mover DataUpload of the backup and lets the backup go.
The step sits behind that action's owner check and before the ConfigMap is written, so one action gives one order and one error path for the DeleteBackupRequest.
It does not depend on the DataUpload's phase.
The owner check stays as it is: a DataUpload whose `velero.io/backup-name` label is missing or names another backup is skipped with a warning.
Without it, deleting a backup that captured the Velero namespace would issue the deletion for the retained snapshots of other, live backups, and the next backup of each of those volumes would be a full read.
The backup-deletion controller runs delete item actions first, before the repository data, the local DataUploads and the tarball (pkg/controller/backup_deletion_controller.go).

For each DataUpload item of the backup whose data mover is the block data mover and whose `spec.csiSnapshot` carries a snapshot handle, the DataUpload delete item action:

1. Checks that the DataUpload's driver is a CSIDriver the cluster runs.
   An unknown driver is skipped with a warning log: a content for a driver the cluster does not run would never be reconciled and would linger.
2. Runs the temporary-content deletion of [deleting a storage snapshot through a temporary content](#deleting-a-storage-snapshot-through-a-temporary-content) and continues with the next item.

It never waits on the driver, and a driver failure never fails or blocks the backup deletion: the sidecar keeps retrying, and the content is the trace.
The DataUpload delete item action does not know whether a snapshot was retained, and it does not need to.
A snapshot that was released, or never retained, is already gone, and `DeleteSnapshot` replies `0 OK` for it.
So attempting every handle costs one temporary content per volume per deleted backup and nothing on the storage.
The DataUpload delete item action returns an error only when the request could not be issued at all because of an API error.
That is a failed read of the CSIDriver, other than not found, or a temporary content that could not be created or deleted.
That error fails the request as any delete item action error does: the backup-deletion controller marks the DeleteBackupRequest `Processed` with it before it touches the repository data or the tarball.
The user's retry re-reads the handle; otherwise the handle would be lost with the tarball.

This change also fixes the `velero.io/backup-name` label of the ConfigMap.
The DataUpload delete item action writes the label value through `label.GetValidName`.
The backup-deletion controller already lists these ConfigMaps by that value.
A label value is at most 63 characters.
With the raw backup name, the create fails for a longer name, and the backup cannot be deleted.
The new step shares that error path, so the fix is in this change.
A create that finds the ConfigMap already there is success, so a retried deletion request passes.

When the tarball is gone from backup storage, the backup-deletion controller skips the delete item actions and no handle is read; the cluster DataUploads are not a source of truth.
A backup whose tarball is gone leaves its retained snapshot, if any, to [manual cleanup](#manual-cleanup).

```mermaid
flowchart TD
    D[velero backup delete] --> TB{tarball readable?}
    TB -->|not found| OFF["delete item actions skipped;<br/>snapshot left to manual cleanup"]
    TB -->|yes| ACT["DataUpload delete item action per block data mover item with a handle"]
    ACT --> DRV{driver installed?}
    DRV -->|no| WARN["skip with warning log;<br/>handle stays in the tarball"]
    DRV -->|yes| DEL["temporary vsc-hash: create, seed, delete, return<br/>(gone snapshot: DeleteSnapshot replies OK)"]
    DEL -->|issued| OK[next item]
    DEL -->|API error| FAIL["request Processed with error;<br/>tarball kept, user retries"]
    OK --> REST[repository data, local DataUploads, tarball, Backup object]
    WARN --> REST
    OFF --> REST
```

### Manual cleanup

An operator can always find the handle of a snapshot Velero did not delete.
While the backup exists, the DataUpload in the tarball carries the handle, the driver and the deletion secret in `spec.csiSnapshot`.
The cluster DataUpload carries the same for as long as that object exists.
After a release or a backup deletion the driver did not finish, the temporary content left in deletion carries the handle in `spec.source.snapshotHandle` and the driver in `spec.driver`.
The steps are: delete the snapshot on the storage, then remove the content's finalizer so the object goes away.

### Rolling base

The block data mover always uses the most recent backup as the parent, so only the latest retained snapshot of a volume serves as the base for the next backup.
A retained snapshot stops being needed as soon as a newer backup of the same volume completes: the newer backup's delta is in the repository, and restores read from the repository, never from a storage snapshot.
Keeping it costs space and IO for nothing, so the design keeps one retained snapshot per volume at rest when releases succeed, and two at peak during a backup.
The Ceph team's statement of the need is the same: only the two snapshots `GetMetadataDelta` reads must exist, take the current one, diff against the previous, make the current the previous, delete the oldest.
Ramen's incremental sync rotates two RBD snapshots the same way on the same primitive, go-ceph `DiffIterateByID`, which ceph-csi's `GetMetadataDelta` uses ([Incremental-Sync.md](https://github.com/RamenDR/ramen/blob/main/docs/design/Incremental-Sync.md), [snapshot_method.go](https://github.com/RamenDR/ceph-volsync-plugin/blob/main/internal/mover/ceph/snapshot_method.go)).

Release runs only after completion, never during the data movement, so a retry of a failed movement still finds its base.
A missed release keeps the older snapshot until its backup is deleted; the backup deletion issues the request for every handle regardless.
The `requireBaseSnapshotForDelta` contract is unchanged: the base must exist at the next delta, and only the retention horizon moves from backup lifetime to the next completed backup.

Deleting the backup that holds the chain's only snapshot makes the next backup of that volume a full read, and the chain restarts from that backup's snapshot.
Deleting an older backup whose snapshot was released changes nothing on the storage; deleting one whose release was missed deletes that snapshot then.
A restore reads its data from the repository, so no deletion or release can break a restore of an existing backup.
Turning retention off leaves the chain's current snapshot with its backup until that backup is deleted; the first backup after the change is still incremental and releases nothing, and the ones after it are full reads.
A backup in flight whose base is deleted under it falls back to a full read ([1], "Fallback to Full Backup") and retains its own snapshot, so the chain restarts from it.
An in-place incremental restore computes its delta between the restore's own baseline snapshot and the backup's snapshot, so on storage that requires the base snapshot it is incremental only while the backup's snapshot exists.
Under the rolling base that is the newest backup of the volume.
Restoring an older backup in place falls back to a full restore, as the restore path already does when the delta call fails; nothing is retained for the restore itself.

Worked through for a chain `b1 → b2 → b3` of one volume with snapshots `s1`, `s2`, `s3`, every release succeeded: at rest only `s3` exists, `s1` was released when `b2` completed and `s2` when `b3` completed.

| delete | effect on the storage | next backup `b4` |
|---|---|---|
| `b1` (first) | nothing: `s1` is gone, the request returns `0 OK`; `b2`, `b3` restore as before | parent `b3`, base `s3`: incremental |
| `b2` (middle) | nothing: `s2` is gone | parent `b3`, base `s3`: incremental |
| `b3` (latest) | `s3` deleted; the chain holds no snapshot | parent `b2`, base gone: full read, `s4` starts the chain |
| `b2` and `b3` | `s3` deleted | parent `b1`, base gone: full read |
| all | `s3` deleted | full backup |

Had `b2`'s release of `s1` been missed, `s1` would stay until `b1` is deleted, and that deletion would remove it; the chain is unaffected.

```mermaid
flowchart LR
    B1["b1 completes: retains s1<br/>chain holds s1"] --> B2["b2 completes against base s1:<br/>retains s2<br/>chain holds s1 + s2 at peak"]
    B2 --> R1["b2's exposer step issues deletion of s1<br/>chain holds s2"]
    B2 -. release missed .-> K1["s1 stays until b1 is deleted;<br/>chain still continues from s2"]
    R1 --> B3["b3 completes against base s2:<br/>retains s3"]
    B3 --> R2["b3's exposer step issues deletion of s2<br/>chain holds s3"]
    R2 --> D3["delete b3: delete item action issues deletion of s3<br/>chain holds nothing"]
    D3 --> B4["b4: full read, retains s4, chain restarts"]
    R2 --> D12["delete b1 or b2: DeleteSnapshot replies OK,<br/>storage unchanged"]
```

### Keys, fields and events this design adds

Everything below is new API surface; nothing else is renamed or removed.
The design adds no events.

| kind | key | on | meaning |
|---|---|---|---|
| spec fields | `spec.csiSnapshot.snapshotHandle`, `snapshotterSecretRef`, `managedByLabelValue` | DataUpload | the snapshot's handle and what its deletion needs; written by the backup action at creation, read by the exposer and by the DataUpload delete item action ([retaining the snapshot](#retaining-the-snapshot)) |
| configuration | `backupPVC.<storage class>.requireBaseSnapshotForDelta` | node-agent configuration | the manual setting, read by the exposer when the driver declares nothing ([configuration](#configuration)) |
| interface method | `SnapshotExposer.OnCompleted` | pkg/exposer | the exposer's step at completion, called by the DataUpload controller before `CleanUp` |
| repository snapshot tag | `cbt-snapshot-handle` | block data mover repository snapshot | the CSI handle of the backup's snapshot, written by the block uploader ([releasing the base at completion](#releasing-the-base-at-completion)) |
| result field | `BackupResult.parentSnapshotHandle` | data-mover pod termination message | the parent's `cbt-snapshot-handle` tag, present whenever the parent has it |
| VolumeSnapshotContent | `vsc-<hash>` of driver and handle | cluster | temporary content for one deletion, shared by release and backup deletion ([deleting a storage snapshot through a temporary content](#deleting-a-storage-snapshot-through-a-temporary-content)) |

## Alternatives Considered

**Honor the VolumeSnapshotClass `deletionPolicy` (main between 2026-09-09 and 2026-10-29, #10307).**
Rejected: the class is not Velero-owned configuration, it applies to every data mover including the file system one, and nothing deletes the snapshots, so every backup leaks one per volume (#10693, #10723).
The community decided against it on 2026-10-27 and rolled it back in #10753.

**Let the manual setting override the driver's declaration.**
Rejected: the driver is the authority on how it computes a delta.
A manual `false` over a driver's `true` would turn every incremental into a full read, and a manual `true` over a driver's `false` would retain a snapshot nothing needs.
The setting stays for the drivers and clusters where the field is not set.

**Decide in the backup action from a volume policy parameter, and carry the decision on the DataUpload.**
A `requireBaseSnapshotForDelta` parameter on the `snapshot` action would be read where the DataUpload is created and written to `spec.dataMoverConfig`.
Rejected: it puts block data mover logic into the backup workflow and the DataUpload controller, which are neutral to data movers.
Only the exposer is data mover aware, and it can read the driver's declaration itself.
The volume policy ConfigMap is not guaranteed to be readable from the node-agent, so the manual setting lives in the node-agent configuration the exposer already receives.

**A retention record in the DataUpload status, written with `Completed`.**
Rejected: its fields repeat `spec.csiSnapshot`, and the DataUpload controller would have to write block data mover state.
With the handle in the spec from creation, a retained snapshot is recorded without any status write.

**A marker on the DataUpload, so backup deletion issues a deletion only for retained snapshots.**
Rejected: the marker is a write by the DataUpload controller for a decision only the exposer makes.
A request for a snapshot that is gone replies `0 OK` and costs one temporary content.

**Never delete; leave cleanup to the storage side.**
Rejected: storage-side retention policies are opaque to Velero, so a snapshot deleted under a backup's feet would silently degrade incrementals to fulls.

**Snapshot lifetime equals backup lifetime.**
Keeping every retained snapshot until its backup is deleted needs no release path.
Rejected for storage cost and IO: hourly backups kept 30 days hold 720 RBD snapshots per volume, each pinning blocks and slowing writes, for bases that are useless after the next incremental because Velero's chain is single-parent.
The Ceph team's position is that only the two snapshots `GetMetadataDelta` reads need to exist ([rolling base](#rolling-base)).

**Delete the superseded base eagerly during the backup.**
Deleting the base as soon as the new delta has been read would reach one snapshot per volume with no peak of two.
Rejected: a data movement that fails after that delete has no base for its retry, so the retry is a full read.

**A dedicated retained-snapshot controller with a ConfigMap record family, retry accounting and an orphan record.**
Every deletion would go to a controller keyed by a sharded ConfigMap family that counts `DeleteSnapshot` failures per record and moves records it gives up on into an orphan ConfigMap.
Rejected: it adds a controller, a hand-off protocol and a second state store for a patch release, where a temporary content left in deletion is already the retry and the trace.

**Run the `Completed` status update before the exposer's step.**
The step would then run only for a DataUpload that won `Completed`, which closes the window where another final phase is already set ([unfinished data movements](#unfinished-data-movements)).
Rejected: it moves the status update ahead of the cleanup for every DataUpload, or makes the DataUpload controller choose an order per data mover.
The window costs one full read, and the backup's deletion removes the snapshot.

**A dedicated CR or ConfigMap as the durable record, instead of the DataUpload.**
Rejected: the DataUpload already travels in the backup tarball, so it gives restart survival and backup sync with no new object, where a separate object would need its own lifecycle, deletion and sync story.

## Security Considerations

**What the DataUpload exposes.**
`spec.csiSnapshot` stores references (a snapshot handle, a driver name and a secret reference), never secret data; it is the same information a VolumeSnapshotContent already holds in the cluster.
It travels in the backup tarball, so anyone who can read a backup can see its snapshot handles, driver and secret names — the same sensitivity level as the rest of the backup metadata.

**The deletion secret.**
The deletion secret itself stays in the cluster where the backup was taken.
If the backup is synced to another cluster and deleted there, the secret must exist in that cluster too, or the sidecar cannot delete the snapshot and the temporary content stays in deletion until it does.
A driver whose class references no deletion secret is unaffected; rook-provisioned Ceph RBD classes do reference a snapshotter secret.

**Backup storage can drive a delete.**
The handle and the driver read by the delete item action come from the backup tarball, so anyone able to write the backup storage can make Velero issue `DeleteSnapshot` for an arbitrary handle of a driver the cluster runs.
Two things bound that.
The DataUpload's driver must be a CSIDriver the cluster runs, or the delete item action skips the DataUpload; the `managed-by` label and the deletion secret come from the same DataUpload, so the call goes to the sidecar and the credentials it names.
The release path reads the current DataUpload's own spec and the data path result, never the tarball.

**RBAC.**
The node-agent gets `cbt.storage.k8s.io` SnapshotMetadataServices for the driver's declaration; without that verb the read fails, a warning is logged for each block data mover volume, and the manual setting decides.
The node-agent patches the backup VolumeSnapshotContent's `deletionPolicy`, and creates and deletes VolumeSnapshotContents and patches their status for the release.
The velero server's delete item action creates and deletes VolumeSnapshotContents and patches their status, and gets `storage.k8s.io` CSIDrivers for the driver check.
The user documentation lists these verbs; an install that restricts Velero's RBAC must grant them, or the retention path fails with Forbidden while every other path keeps working.

## Compatibility

- Storage that does not require the base snapshot, and volumes where neither the driver nor the node-agent configuration sets `requireBaseSnapshotForDelta`, keep the post-#10753 1.19.0 backup behavior: nothing is retained.
  Their DataUploads carry the new `spec.csiSnapshot` fields, and deleting a block data mover backup issues one `DeleteSnapshot` request per volume, which the driver answers `0 OK` for a snapshot that is gone.
- A driver that sets `spec.requireBaseSnapshotForDelta: true` gets retention after the upgrade to 1.19.1 with no user action: one retained snapshot per volume at rest.
- On a `SnapshotMetadataService` CRD that does not have the field, the API server drops it, so it reads as not set and the node-agent configuration is the way to opt in.
- The `spec.csiSnapshot` fields are additive and optional; older Velero versions ignore them, and a DataUpload without a handle has nothing to retain or delete.
  A binary running against an older CRD is flagged at startup by the #9260 schema check and completes its DataUploads without retention ([retaining the snapshot](#retaining-the-snapshot)).
- The `requireBaseSnapshotForDelta` setting is additive in the `backupPVC` configuration; an entry without it behaves as today.
- The `cbt-snapshot-handle` tag and `BackupResult.parentSnapshotHandle` are additive; a repository snapshot without the tag, or an older data-mover image that omits the result field, means the exposer releases nothing.
- Downgrading from 1.19.1 to 1.19.0 is supported but lossy: the 1.19.0 binary knows nothing of retention, so deleting a backup there leaves the storage snapshot, which is the #10693 condition this design fixes.
  Before rolling back, delete the backups that have retained snapshots, or accept that their snapshots need manual cleanup.
- A `Retain` VolumeSnapshotClass no longer keeps data mover snapshots, matching 1.19.0; the user docs state this for both data movers.
- The file system data mover is unaffected: nothing is retained for it, and its backup deletion issues no snapshot deletion.
- Backup deletion issues one `DeleteSnapshot` request per block data mover DataUpload that carries a handle, through a temporary content, and does not wait on it; a request that could not be issued fails the deletion for a retry, a driver failure does not.
- Backups taken by 1.19.0 carry no handle and are unaffected; retention starts with 1.19.1.
- The parent design [2] states that, on storage that requires the base snapshot, a parent snapshot "can NOT be deleted as long as there are incremental backups based on it".
  This design supersedes that sentence: once a backup's delta is uploaded, the repository chain no longer depends on the storage snapshot.

## Implementation

Delivered in separate pull requests, tracked by #10743 and #10744:

1. the `spec.csiSnapshot` fields and the backup action that fills them;
2. the `cbt-snapshot-handle` tag, the parent details `Provider.RunBackup` returns, and `BackupResult.parentSnapshotHandle`;
3. `SnapshotExposer.OnCompleted` in the CSI exposer: the read of the driver's `spec.requireBaseSnapshotForDelta` (pkg/cbtservice), the `backupPVC` setting, the `Retain` patch and the release, with the temporary-content helper in pkg/util/csi;
4. the deletion step in the existing DataUpload delete item action;
5. the kind e2e, its CI jobs and the user documentation.

Tests:

- unit: the driver's declaration decides when set and the manual setting when not, for a field that is `true`, `false`, unset, dropped by the CRD, and for a missing object, a missing CRD and a failed read.
  `OnCompleted` does nothing for the file system data mover and for a DataUpload without a handle.
  A `Retain` failure leaves the backup `Completed` and releases nothing.
  The release issues only with `parentSnapshotHandle` present and the backup's own snapshot retained, and a parent whose change ID is not a handle is released by its tag.
  The delete item action issues for every block data mover DataUpload of the backup that carries a handle, skips a DataUpload owned by another backup and an unknown driver, and returns an error only on an API error.
- kind e2e (#10694), with the snapshot metadata service installed so backups are incremental, asserting on csi-driver-host-path's `/csi-data-dir/<handle>.snap` files.
  It checks one snapshot per volume at rest and two during a backup, the base released on completion and not on a failed or canceled backup, the latest backup's deletion followed by a full read, and an older backup's deletion leaving the storage unchanged.
- live validation on Ceph RBD: the same four behaviors on `rbd snap ls`, plus a node-agent killed before the release, after which the parent backup's deletion removes the parent snapshot.

The "Volume Snapshot Retention" section of [1] is updated to point to this design.

Velero issue numbers (`#NNNN`) refer to https://github.com/velero-io/velero/issues/NNNN.

[1]: Implemented/block-data-mover/block-data-mover.md
[2]: Implemented/block-data-mover/block-data-mover.md#volume-snapshot-retention
