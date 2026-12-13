# VolumeAttributesClass Support

## Abstract
Kubernetes VolumeAttributesClass (VAC) lets a PVC declare mutable, driver-specific volume attributes such as IOPS and throughput, and change them later without moving data.
Velero already carries `spec.volumeAttributesClassName` along with the PVC, but the data mover restore path drops it from the intermediate PVC, and there is no way to remap VAC names on restore.
This proposal makes PVCs that use a VAC restore correctly on every volume restore path, adds VAC name mapping on restore, and warns when a restored PVC references a VAC that cannot be applied.
It also makes the data mover's backupPVC keep the source volume's VAC, and lets users set a different VAC on the backupPVC and cache PVC through the node-agent configuration.
VACs themselves are treated the same way as StorageClasses: they are part of the cluster infrastructure and must exist in the target cluster before the restore.

Tracking issue: [#10852](https://github.com/velero-io/velero/issues/10852)

## Background
A VolumeAttributesClass is a cluster-scoped object in `storage.k8s.io`.
It was introduced as alpha in Kubernetes 1.29, went beta in 1.31 (disabled by default), and became GA and enabled by default in 1.34 as `storage.k8s.io/v1`.

```yaml
apiVersion: storage.k8s.io/v1
kind: VolumeAttributesClass
metadata:
  name: gold
driverName: ebs.csi.aws.com
parameters:
  iops: "10000"
  throughput: "500"
```

A PVC references it by name through `spec.volumeAttributesClassName`.
The StorageClass still decides what kind of volume gets provisioned.
The VAC decides the mutable attributes of that volume, and the user can change it at any time.

The relevant controller behavior, which this design relies on, is:

- **Provisioning.** external-provisioner looks up the VAC and passes its parameters as `MutableParameters` in `CreateVolume`. If the VAC does not exist, provisioning is retried and the PVC stays Pending. If the VAC's `driverName` does not match the provisioner, provisioning fails. If the CSI driver does not report the `MODIFY_VOLUME` capability, PVCs that reference a VAC cannot be provisioned at all ([external-provisioner controller.go](https://github.com/kubernetes-csi/external-provisioner/blob/7edeeae7086aaf07c4a0aea15fde1dc0bb9baac8/pkg/controller/controller.go#L475-L481), [L817-L827](https://github.com/kubernetes-csi/external-provisioner/blob/7edeeae7086aaf07c4a0aea15fde1dc0bb9baac8/pkg/controller/controller.go#L817-L827)).
- **Binding.** When a PVC asks for a specific, unclaimed PV, the PV controller refuses to bind them if their VAC names differ ([pv_controller.go checkVolumeSatisfyClaim](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/controller/volume/persistentvolume/pv_controller.go)). When the PV is already pre-bound to the PVC through `claimRef`, which is what Velero does, this check is skipped and the PVC's `status.currentVolumeAttributesClassName` is copied from the PV.
- **Modification.** external-resizer compares `pvc.spec.volumeAttributesClassName` with `pvc.status.currentVolumeAttributesClassName`, and when they differ it calls `ControllerModifyVolume` and then updates both the PVC status and `pv.spec.volumeAttributesClassName` ([external-resizer modify_volume.go](https://github.com/kubernetes-csi/external-resizer/blob/master/pkg/modifycontroller/modify_volume.go)).

Storage vendors are starting to ship VAC support in their CSI drivers, and users expect a restored workload to come back with the same performance profile it was backed up with.

## Goals
- Restore PVCs that reference a VAC correctly on every volume restore path, so the volume is provisioned with the right attributes and binds to the restored PVC without an extra modification.
- Allow VAC names to be remapped on restore, the same way StorageClass names can be.
- Record a restore warning, when the PVC is restored, if it references a VAC that does not exist or that belongs to a different CSI driver than its volume.
- Give the data mover's backupPVC the same VAC as the source volume by default, and allow users to configure a different VAC for the backupPVC and cache PVC, the same way they can configure a StorageClass for them today.

## Non Goals
- Backing up or restoring VAC objects along with the PVCs that use them. Like StorageClasses, VACs are cluster infrastructure that is prepared in the target cluster before the restore. A VAC is still backed up and restored like any other cluster-scoped resource when the backup includes it.
- Creating VACs from Velero. Every VAC named in the node-agent configuration must already exist.
- Guaranteeing that a volume restored by a native (non-CSI) VolumeSnapshotter plugin actually has the attributes described by its VAC. Those plugins create volumes outside of CSI, and Velero cannot influence how they do it.
- Adding VAC as a condition in volume policies.
- Supporting the alpha `v1alpha1` API.
- Waiting for, or reporting, the result of a volume modification. Provisioning with a VAC and modifying a volume to a new VAC happen asynchronously in external-provisioner and external-resizer, and the result shows up on the PVC after the restore.

## High-Level Design
VACs get the same treatment as StorageClasses.
Velero does not pull them into a backup or a restore on behalf of a PVC, and the target cluster must have the VACs that the restored PVCs reference.
`volumeattributesclasses.storage.k8s.io` is added to the default restore priorities right after `storageclasses`, so when a backup does contain VACs, they are created before the PVs and PVCs that use them.

On restore, a new built-in RestoreItemAction, `velero.io/change-volume-attributes-class`, remaps VAC names on PVCs and StatefulSet volume claim templates using a labeled ConfigMap, following the same pattern as `velero.io/change-storage-class`.

For the data mover, the restore exposer puts the right VAC on the restorePVC, so the volume is provisioned with the right attributes and binds to the target PVC cleanly.
The backup exposer gives the backupPVC the source volume's VAC, and the node-agent ConfigMap gets an optional `volumeAttributesClass` field for the backupPVC and the cache PVC, next to the existing `storageClass` field.

Right before a PVC is created or updated, the restore checks its VAC and records a warning if the VAC is missing or belongs to a different driver than the volume.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'fontFamily': 'arial, sans-serif', 'fontSize': '14px', 'primaryColor': '#EEF3F8', 'primaryBorderColor': '#7A8CA3', 'primaryTextColor': '#1F2933', 'lineColor': '#6B7785', 'clusterBkg': '#FAFBFC', 'clusterBorder': '#C5CDD6', 'edgeLabelBackground': '#FFFFFF'}}}%%
flowchart LR
    VAC[VACs prepared in the target cluster]
    subgraph Restore
        B[PVC from backup] --> C[change-volume-attributes-class RIA remaps the name]
        C --> W[VAC checked, warning if missing or wrong driver]
        W --> N[PVC created]
        N -->|data mover| D[restorePVC carries the VAC]
        D --> R[PV rebound to the target PVC]
    end
    VAC -.-> W

    classDef existing fill:#EEF3F8,stroke:#7A8CA3,color:#1F2933
    classDef new fill:#E3F2EA,stroke:#3E8E63,color:#14301F
    class VAC,B,N,R existing
    class C,D,W new
```

Green boxes are new in this proposal, and grey boxes are existing behavior.

## Detailed Design

### 1. VACs as infrastructure
There is no change on the backup side.
The PVC BackupItemAction keeps returning only the PV as a related item (`pkg/util/actionhelpers/pvc_helper.go:30`), which is also how StorageClasses are handled today.
A VAC ends up in a backup only when the backup includes cluster-scoped resources and does not exclude it, for example a full-cluster backup.

`volumeattributesclasses.storage.k8s.io` is inserted into `defaultRestorePriorities.HighPriorities` in `pkg/cmd/server/config/config.go`, directly after `storageclasses`.
This only matters when the backup contains VACs, and it keeps provisioning from waiting on a VAC that is restored later in the same restore.
Users with a custom `--restore-resource-priorities` keep their list as is.
In that case a VAC from the backup is created after the PVCs, and provisioning still converges because external-provisioner retries until the VAC exists.

The restore documentation (`restore-reference.md`) will state that the VACs referenced by the restored PVCs must exist in the target cluster, the same as their StorageClasses, or be remapped or cleared with the action in section 2.
If a VAC is missing, a PVC restored through CSI snapshots or FSB stays Pending while external-provisioner retries, which is existing Kubernetes behavior.
The data mover path is described in section 3.3, and every path gets the restore warning in section 3.4.

#### Existing PVCs
If the PVC already exists in the target cluster, the default `existingResourcePolicy` of `none` leaves it alone, so its VAC does not change.
With `update`, Velero patches the existing PVC to match the backup (`pkg/restore/restore.go:2049-2055`), and that patch includes `spec.volumeAttributesClassName`.
A different VAC in the backup therefore starts a live modification of the existing volume.
This is consistent with what `update` means, but it changes the performance of a volume whose data is not being restored, so the documentation will call it out.
The modification runs asynchronously in external-resizer and may succeed or fail after the restore has finished, so Velero does not wait for it or report its result.
The documentation will tell users to check the restored PVC: `status.currentVolumeAttributesClassName` shows the VAC that was applied, and `status.modifyVolumeStatus` together with the `ModifyVolumeError` condition shows a modification that is still pending, in progress, or infeasible.
If the backup or a remap clears the VAC on an existing PVC whose `status.currentVolumeAttributesClassName` is set, the API server rejects the patch, because removing a VAC that has been applied is forbidden ([PVC update validation](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/core/validation/validation.go#L2531-L2537)).
Velero reports it as a patch warning like any other rejected update.
These cases get unit tests for `none`, `update` with a different VAC, and `update` that clears the VAC.

### 2. Remapping VACs on restore
A new built-in RestoreItemAction `ChangeVolumeAttributesClassAction` is added in `pkg/restore/actions/change_volume_attributes_class_action.go` and registered as `velero.io/change-volume-attributes-class`.
It applies to `persistentvolumeclaims` and `statefulsets` and is configured through a ConfigMap in the Velero namespace:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: change-volume-attributes-class-config
  namespace: velero
  labels:
    velero.io/plugin-config: ""
    velero.io/change-volume-attributes-class: RestoreItemAction
data:
  # <old VAC name>: <new VAC name>
  gold: platinum
  # an empty value removes the VAC from the restored PVC
  legacy-iops: ""
```

Behavior:

- For PVCs, `spec.volumeAttributesClassName` is rewritten when a mapping exists.
- For StatefulSets, each entry in `spec.volumeClaimTemplates` is rewritten, so PVCs created by a later scale up use the new VAC.
- A non-empty target VAC must exist in the cluster, otherwise the item fails to restore with a clear error, matching the change-storage-class behavior.
- An empty target value clears the field. This is the escape hatch for restoring into a cluster whose CSI driver does not support `MODIFY_VOLUME`, where any PVC that references a VAC would fail to provision.

PVs are intentionally not rewritten.
A PV that is restored as is, for example from a native snapshot, reflects the attributes of the actual backing volume.
If the PVC is remapped to `platinum` and the PV still says `gold`, the PVC binds with `status.currentVolumeAttributesClassName=gold`, and external-resizer then calls `ControllerModifyVolume` to move the real volume to `platinum`.
Rewriting the PV instead would make Kubernetes believe the volume already has the new attributes when it does not.

VAC remapping usually goes together with a StorageClass remap to a different driver.
The two actions are independent, and the documentation will call out that both mappings are needed in that case, since a VAC is tied to a single `driverName`.

The action looks up the target VAC through the discovery helper and dynamic client, so it works on clusters that only serve `v1beta1`.
Its `AppliesTo` only lists PVCs and StatefulSets, which are always served.

The data mover exposer reads the target PVC from the cluster after the restore has created it (`pkg/exposer/generic_restore.go:176`), so the restorePVC in section 3 always sees the remapped name.

### 3. Data mover restore

#### 3.1 Current behavior
`createRestorePVC` in `pkg/exposer/generic_restore.go` builds the restorePVC from the target PVC's access modes, StorageClass, volume mode, and resources, but not its VAC.
In the common case where the target PVC does not exist yet, the flow today is:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'fontFamily': 'arial, sans-serif', 'fontSize': '14px', 'actorBkg': '#EEF3F8', 'actorBorder': '#7A8CA3', 'actorTextColor': '#1F2933', 'actorLineColor': '#C5CDD6', 'signalColor': '#4A5563', 'signalTextColor': '#1F2933', 'noteBkgColor': '#FFF4E0', 'noteBorderColor': '#D9A54A', 'noteTextColor': '#3D2C0A', 'sequenceNumberColor': '#FFFFFF'}}}%%
sequenceDiagram
    participant DD as DataDownload
    participant K as Kubernetes
    participant R as external-resizer
    DD->>K: create restorePVC (no VAC)
    K-->>DD: volume provisioned with driver defaults
    DD->>DD: write data
    DD->>K: rebind PV to target PVC (spec VAC=gold)
    K-->>K: bind via pre-set claimRef, status.currentVAC = nil
    R->>K: spec gold != current nil, ControllerModifyVolume(gold)
    Note over K,R: extra modification after the restore
```

So the restored volume is created with default attributes, the data is written at default performance, and the real attributes are applied by a second `ControllerModifyVolume` call after the restore.
This has real costs.
Some backends, AWS EBS for example, limit how often a single volume can be modified, so a modification spent by the restore can cause the user's next change to be rejected.
When the driver or external-resizer does not handle modification, the PVC is left with `spec` and `status` permanently out of sync and the volume keeps running with default attributes.

#### 3.2 Putting the right VAC on the restorePVC
The fix depends on whether the restorePVC gets a new volume or reuses an existing one.

- **New volume** (`targetPV` is nil, the common case): the restorePVC gets `targetPVC.Spec.VolumeAttributesClassName`. external-provisioner creates the volume with the VAC's mutable parameters and sets the same VAC on the new PV. When the PV is rebound to the target PVC through its pre-set `claimRef`, the PVC's `status.currentVolumeAttributesClassName` is copied from the PV and already matches the PVC spec, so no modification follows.
- **Existing volume** (`targetPV` is set, the in-place restore path): the restorePVC gets `targetPV.Spec.VolumeAttributesClassName`, the VAC the volume actually has. If it used the target PVC's VAC instead and the two differed, external-resizer would start modifying the volume through the short-lived restorePVC. The restorePVC can then be deleted, or its PV replaced in the volume mode change path, before the modification finishes, and the modification status would be lost. Using the PV's VAC means the restorePVC never triggers a modification. If the final PVC wants a different VAC, external-resizer modifies the volume once after the rebind, which is the correct and only modification.

The volume mode change path already copies the VAC to the rebind PV through `RebindPV` in `pkg/util/kube/pvc_pv.go`.
Unit and E2E tests cover both in-place rebind modes, with the same and with different VACs on the PVC and PV.

For the same reason there is no user setting for the restorePVC's VAC.
Any VAC other than the one above would make the backend apply one set of attributes during the data write and then change them again once the PV is rebound to the target PVC, possibly before the first change has finished.

#### 3.3 Checks in the exposer
Even though the VAC is a prerequisite, a misconfigured VAC should not turn a working data restore into a failed one.
Before using the VAC, the exposer checks it:

- If the VAC does not exist, a warning is logged and the restorePVC is created without it. Otherwise the restorePVC would stay Pending until the DataDownload times out. external-resizer applies the VAC to the final PVC once it is created, which is today's behavior.
- If the restorePVC's StorageClass can be resolved and its provisioner does not match the VAC's `driverName`, provisioning would fail outright. The restorePVC is created without the VAC so the data can still be restored. The final PVC keeps the VAC, because Velero does not rewrite the user's PVC spec, the same as it does not for a StorageClass that does not match. After the rebind, external-resizer looks up the VAC and sends its parameters to the volume's driver without checking `driverName`. Most drivers reject parameters they do not know and the modification stays failed, but a driver that shares parameter names may apply them. The restore warning in section 3.4 reports the mismatch, and remapping the VAC with `velero.io/change-volume-attributes-class` is the fix.

Failing the DataDownload in these cases was rejected because the user would lose the data restore over a performance setting.

These checks only catch problems that are visible before provisioning.
If the driver itself rejects the VAC's parameters during `CreateVolume`, external-provisioner keeps retrying, the restorePVC stays Pending, and the DataDownload fails when it times out, with the provisioning error in the restorePVC's events and the DataDownload message.
Velero cannot detect this ahead of time, and remapping or clearing the VAC is the fix.

#### 3.4 Restore warning
The checks above protect the data mover, but users also need to know when a restored PVC references a VAC that cannot work.
Both conditions can be checked before the PVC exists, so the check runs in `restoreItem` in `pkg/restore/restore.go`, right before a PVC is created or, with `existingResourcePolicy=update`, patched.
It runs after the RestoreItemActions and resource modifiers (`pkg/restore/restore.go:1838`), so it sees the final VAC name, and `restoreItem` can add restore warnings directly, which a RestoreItemAction cannot.
For each PVC that references a VAC, it records a restore warning naming the PVC when:

- the VAC does not exist in the cluster, or
- the VAC's `driverName` differs from the PVC's CSI driver. When the PVC is pre-bound to a PV that this restore created, for example from a native snapshot, the driver is `pv.spec.csi.driver`, and the check is skipped for PVs that are not CSI. Otherwise it is the provisioner of the PVC's StorageClass, or of the default StorageClass when none is set. The check is skipped when the StorageClass cannot be resolved.

The PVC is still created as is, for the same reasons as in section 3.3.
The warning points to the VAC prerequisite and to `velero.io/change-volume-attributes-class` as the fix.
The check is skipped when the cluster does not serve the VAC API.

This does not report the outcome of provisioning or modification, which happens asynchronously after the PVC is created (see Non Goals and the documentation note in section 1).

This section needs no new configuration and no API changes.

### 4. Data mover backupPVC and cache PVC
The backupPVC is created from the snapshot of the source volume, and by default it gets the VAC the source volume currently has (`pv.spec.volumeAttributesClassName` of the source PV).
Today it gets no VAC, so the backend provisions it with the driver's default attributes.
On some backends a different set of attributes means a different storage tier or pool, and creating the backupPVC there makes the storage copy or move data just to serve a short-lived, read-only volume.
Keeping the source VAC avoids that.

Users can already pick a StorageClass for the backupPVC (per source StorageClass) and for the cache PVC in the node-agent ConfigMap.
Two optional fields let them pick a VAC the same way, for example a high-throughput class to shorten backups when the backend can apply it cheaply.
The VAC must already exist, and Velero never creates one.

```go
// pkg/types/node_agent.go
type BackupPVC struct {
    // ...existing fields

    // VolumeAttributesClass is the name of an existing VolumeAttributesClass for the backupPVC.
    // If empty, the backupPVC uses the source volume's VolumeAttributesClass when it fits the backupPVC's storage class.
    VolumeAttributesClass string `json:"volumeAttributesClass,omitempty"`
}

type CachePVC struct {
    // ...existing fields

    // VolumeAttributesClass is the name of an existing VolumeAttributesClass for the cache PVC.
    VolumeAttributesClass string `json:"volumeAttributesClass,omitempty"`
}
```

Example node-agent ConfigMap:

```json
{
    "backupPVC": {
        "gp3-csi": {
            "storageClass": "gp3-csi",
            "readOnly": true,
            "volumeAttributesClass": "backup-high-throughput"
        }
    },
    "cachePVC": {
        "storageClass": "gp3-csi",
        "volumeAttributesClass": "cache-fast",
        "residentThresholdInMB": 1024
    }
}
```

The backupPVC's VAC is chosen in this order:

1. `backupPVC.volumeAttributesClass` from the node-agent ConfigMap, if set.
2. Otherwise the source volume's VAC, if it has one.
3. Otherwise no VAC, which is today's behavior.

The source volume's VAC is passed through a new `SourceVolumeAttributesClass` field in `CSISnapshotExposeParam`, filled in by `pkg/controller/data_upload_controller.go`, which already reads the source PVC and PV when it builds the parameters.
The configured value is read from `BackupPVCConfig` in `pkg/exposer/csi_snapshot.go`, next to the existing `storageClass` lookup, and the result is passed to `createBackupPVC`.

The cache PVC holds the repository cache during data mover and PodVolume restores and has no source volume, so it only uses the configured value.
That value is added to `CacheConfigs` in `pkg/exposer/cache_volume.go`, filled in from the node-agent config by `pkg/controller/data_download_controller.go` and `pkg/controller/pod_volume_restore_controller.go`, and passed to `createCachePVC`, which is called from `pkg/exposer/generic_restore.go` and `pkg/exposer/pod_volume.go`.

The exposer runs the same checks as in section 3.3 before using the chosen VAC.
If the VAC does not exist, or its `driverName` does not match the provisioner of the PVC's StorageClass, the PVC is created without a VAC.
For a configured VAC a warning is logged.
For an inherited VAC this is expected whenever `backupPVC.storageClass` points to a different driver, so it is logged at info level.
A performance setting should not fail a backup or a restore.
The documentation will note that the CSI driver must support `MODIFY_VOLUME` for a configured VAC, because external-provisioner refuses to provision a PVC that references a VAC otherwise, and Velero cannot detect that ahead of time.
An inherited VAC already works with the source volume's driver.

Inheriting the source VAC changes the backupPVC for existing users whose volumes use a VAC.
It is a change toward matching the source volume, and the release notes will call it out together with the way to override it.

There is no new `restorePVC` field, for the reason given in section 3.2.

## Alternatives Considered

### Back up and restore referenced VACs with their PVCs
The first revision of this proposal had the PVC BackupItemAction and RestoreItemAction pull referenced VACs into backups and restores as additional items.
It was dropped during review to keep VACs consistent with StorageClasses.
It also needed special handling that this version avoids: creating cluster-scoped objects in namespace-filtered restores, converting `v1beta1` VACs for clusters that only serve `v1`, and dealing with VACs that already exist with different parameters.
VAC parameters are backend specific, so a VAC copied from the source cluster is often wrong for the target cluster anyway.

### Rely on resource modifiers instead of a new remap action
Resource modifiers can already patch `spec.volumeAttributesClassName` with a JSON patch and a conditional match.
They are more general but much harder to write for a simple name mapping, and users already know the change-storage-class ConfigMap pattern.
The documentation will mention resource modifiers for advanced cases.

### Never give the backupPVC the source VAC
An earlier revision left the backupPVC without a VAC unless one was configured, on the grounds that a read-only copy does not need the workload's attributes.
It was changed during review.
A VAC carries many settings, and not all of them are about performance, so dropping all of them is too blunt.
On backends where attributes map to storage tiers, provisioning the backupPVC with different attributes can make the storage move data, which is expensive for a temporary volume.
Users who want different attributes can still configure them.

### Check the VAC in the restore finalizer
An earlier revision ran the section 3.4 check in the restore finalizer.
It was moved to PVC creation during review, because the conditions it checks are known before the PVC exists, and the finalizer could not see the asynchronous provisioning or modification result anyway.

### Rewrite PVs in the remap action
Rejected for the reason described in section 2: it would hide the difference between the requested attributes and what the backing volume actually has.

## Security Considerations
No new credentials or data paths are introduced.
The restore check in section 3.4 only reads VACs, PVs, and StorageClasses, which the Velero server can already read.
The VAC and StorageClass lookups in sections 3.3 and 4 run in the node-agent, which uses the Velero ServiceAccount (`pkg/install/daemonset.go`).
Installations that run node-agent with a reduced custom role need `get` on `volumeattributesclasses.storage.k8s.io`.
Without it, the check fails closed: the VAC is omitted and a warning is logged.

## Compatibility
- **Kubernetes 1.34 and later:** full support through `storage.k8s.io/v1`.
- **Kubernetes 1.31 to 1.33:** works when the `VolumeAttributesClass` feature gate and the `storage.k8s.io/v1beta1` API are enabled in Kubernetes, and the CSI driver's external-provisioner and external-resizer run with `--feature-gates=VolumeAttributesClass=true`. The sidecar gate is off by default while the feature is beta ([external-resizer v1.12.0](https://github.com/kubernetes-csi/external-resizer/blob/v1.12.0/pkg/features/features.go#L51)), and without it the volume is provisioned and modified without the VAC's parameters. The remap action, the exposer checks, and the restore check read VACs through the discovery helper and dynamic client, so they do not require `v1`.
- **Clusters without VAC enabled:** the API server drops `spec.volumeAttributesClassName` from PVCs on create, and the VAC checks are skipped. Restores behave as they do today.
- **CSI drivers without `MODIFY_VOLUME`:** PVCs that reference a VAC cannot be provisioned. This is independent of Velero. Users should map the VAC to an empty value with the new restore action.
- **Velero upgrade:** the backup format does not change, so existing backups restore the same way, with the improvements above. For data mover backups of volumes that use a VAC, the backupPVC now gets the source volume's VAC (section 4).
- **Backport to 1.19.x:** `release-1.19` already builds against `k8s.io/api v0.36.1`, so no dependency changes are needed. Nothing in this proposal adds CRD API fields. The only new configuration is the remap ConfigMap and two optional node-agent ConfigMap fields, so all of it can be backported.

## Implementation
The work is split into independent PRs so it can be reviewed and backported in pieces:

1. Data mover restorePVC carries the right VAC for new and existing volumes, with the exposer checks (sections 3.2 and 3.3).
2. `velero.io/change-volume-attributes-class` RestoreItemAction (section 2).
3. Restore warning for missing and mismatched VACs when the PVC is restored (section 3.4).
4. Default restore priority for VACs (section 1).
5. backupPVC inherits the source VAC, plus node-agent `backupPVC.volumeAttributesClass` and `cachePVC.volumeAttributesClass` (section 4).
6. Documentation updates in `restore-reference.md` and the data mover docs, including how to check the PVC for the modification result, plus E2E coverage.

Unit tests cover the remap action for PVCs, StatefulSets, cleared values, and missing targets, restorePVC construction for new and existing volumes, backupPVC VAC selection (configured, inherited, inherited with a different driver, none) and cache PVC construction, the exposer fallbacks, the restore warning for created and updated PVCs with pre-bound PVs, StorageClasses, and the default StorageClass, and the `existingResourcePolicy` cases in section 1.
E2E tests pre-create the VAC in the target cluster and run CSI snapshot, data mover, and FSB backup and restore of a workload whose PVC uses it, using csi-driver-host-path with `--enable-controller-modify-volume`, which implements `ControllerModifyVolume` and accepts mutable parameters.
Each restore checks that `pvc.spec.volumeAttributesClassName` and `pvc.status.currentVolumeAttributesClassName` match and that no `ModifyVolume` event is emitted on the restored PVC.
One more E2E case restores with a VAC mapping and checks that the PVC uses the new VAC.

Shubham Pampattiwar will drive the design and implementation, targeting v1.20 with a backport to 1.19.x.

## Open Issues
- Should `BackupVolumeInfo` record the VAC name so that `velero backup describe --details` shows it? It is cheap to add, but it changes the volume info format.
- Should users be able to turn off the inherited backupPVC VAC without naming another one? That would need `backupPVC.volumeAttributesClass` to become a `*string` where an empty string means no VAC. It is left out until there is a need for it.
