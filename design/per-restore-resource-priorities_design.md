# Per-restore resource priority insertions

## Abstract

This proposal adds an optional `spec.resourcePriorityInsertions` field to the Restore CRD.
Each entry inserts resource types right before or right after one anchor type of the server's `--restore-resource-priorities` list, for that one restore.
The server list itself does not change: no server type moves or drops out.
It addresses the first part of [#4045](https://github.com/velero-io/velero/issues/4045).

## Background

Velero restores resource types in one server-wide order, set by `velero server --restore-resource-priorities` (defaults in `pkg/cmd/server/config/config.go`, `defaultRestorePriorities`).
The list has a high part and a low part, separated by `-`.
`getOrderedResources` in `pkg/restore/restore.go` returns the high list, then every other type in the backup sorted alphabetically, then the low list.
`getOrderedResourceCollection` resolves each entry through discovery and skips a type that was already processed, so the first occurrence of a type wins.
CRDs are always restored first in a separate pass, and discovery is refreshed after it.
Ordering is by type: Velero restores all items of one type before it moves to the next type (apart from additional items returned by plugins).

A Restore cannot change this order today.
[#4045](https://github.com/velero-io/velero/issues/4045) asks for that.
Its motivating case is Antrea: its controller Pod is restored before its Tier custom resources, so the running controller creates its default Tiers first and its admission webhook rejects the restored Tiers as overlapping.
A simpler form of the same failure is a `ValidatingWebhookConfiguration` with `failurePolicy: Fail` for a custom resource type `widgets.demo.example.com`: `validatingwebhookconfigurations.admissionregistration.k8s.io` sorts before `widgets.demo.example.com`, so the webhook exists before any Widget and every Widget create is rejected.
[#8100](https://github.com/velero-io/velero/issues/8100) asks for ResourceQuotas before Pods, so that a restore does not create more Pods than the quota allows.

In each case the need is to insert a type that the server list does not name at a chosen point, not to reorder the default entries.
The default order is delicate.
In [#9885](https://github.com/velero-io/velero/issues/9885) a user replaced the server list with one that left out `datauploads.velero.io`, so DataUploads were restored after the PVCs and data mover PVC restore failed.
A per-restore field that can replace or reorder the list would give every restore author the same risk.
This design therefore only inserts types next to entries of the server list and leaves the server entries where they are.

[#10665](https://github.com/velero-io/velero/pull/10665) already fixed slice aliasing in `getOrderedResources` and `types.Priorities`, so building per-restore lists from the server value is safe.

## Goals

- Let one Restore insert resource types right before or right after a type in the server list.
- Keep the server list intact: no server type moves or drops out, and an inserted type cannot break the orders Velero's pod workflows need.
- Show which order a restore used, in the Restore status, `velero restore describe` and the restore log.

## Non Goals

- Moving or removing a type that is in the server list, and replacing the whole list (see Alternatives Considered).
- Per-object ordering, the second part of #4045 (for example, deferring only one controller's Pods while other Pods keep their place).
The open design PR [#10662](https://github.com/velero-io/velero/pull/10662) (restore-side ownerReference relinking) runs after objects are created and does not change the order, so the two designs are independent.
- Dependency-aware automatic ordering.
- Changes to the server flag, its syntax or its defaults.

## High-Level Design

A Restore gets an optional list, `spec.resourcePriorityInsertions`.
Each entry has three parts:

- `anchor`: a resource type in the server list.
- `position`: `before` or `after` the anchor.
- `resources`: the types to insert there, in the order they should be restored.

The Antrea case from #4045 inserts the Antrea custom resource types before `pods`:

```yaml
apiVersion: velero.io/v1
kind: Restore
metadata:
  name: antrea-restore
  namespace: velero
spec:
  backupName: antrea-backup
  resourcePriorityInsertions:
  - anchor: pods
    position: before
    resources:
    - tiers.crd.antrea.io
    - clustergroups.crd.antrea.io
    - clusternetworkpolicies.crd.antrea.io
```

The rules:

1. The anchor must be a type in the server list (except `customresourcedefinitions`), otherwise validation fails.
2. An inserted type must not already be in the server list, so server types never move.
3. Several entries on one anchor apply in the order they are written.

Rules 1 and 2 together mean that an inserted type cannot be an anchor, so there are no chains and no cycles.
Because server types never move, every order between two server types holds as it is today.
Validation only has to check the few orders that involve types the default list does not name.

The restore controller validates the entries, builds the effective high and low lists, records them in `status.effectiveResourcePriorities`, and passes them to the restorer.
`getOrderedResources` does not change.
`velero restore create` gets `--insert-resources-before` and `--insert-resources-after` flags.

## Detailed Design

### API

In `pkg/apis/velero/v1/restore_types.go`, add a field to `RestoreSpec` after `SkipDefaultResourceModifier`:

```go
type RestoreSpec struct {
	// existing fields

	// ResourcePriorityInsertions inserts resource types into the server's
	// --restore-resource-priorities list for this restore only. Each entry
	// places its resources right before or right after an anchor type from the
	// server list. Types in the server list cannot be inserted, so they never move.
	// When empty, the server order is used unchanged.
	// +optional
	// +nullable
	// +kubebuilder:validation:MaxItems=50
	ResourcePriorityInsertions []ResourcePriorityInsertion `json:"resourcePriorityInsertions,omitempty"`
}

// ResourcePriorityInsertion places resource types next to one type of the server list.
// Types are written as they are stored in the backup: <plural>.<group>, for example
// deployments.apps, or the bare plural for core types, for example pods.
type ResourcePriorityInsertion struct {
	// Anchor is a resource type in the server's --restore-resource-priorities list.
	// +kubebuilder:validation:MaxLength=317
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Anchor string `json:"anchor"`

	// Position is where the resources go: right before or right after the anchor.
	// +kubebuilder:validation:Enum=before;after
	Position InsertionPosition `json:"position"`

	// Resources are the types to insert, in restore order.
	// None of them may be in the server list.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=100
	// +kubebuilder:validation:items:MaxLength=317
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Resources []string `json:"resources"`
}

// InsertionPosition is before or after.
type InsertionPosition string

const (
	InsertionPositionBefore InsertionPosition = "before"
	InsertionPositionAfter  InsertionPosition = "after"
)
```

The values are lowercase, like the other enums in `RestoreSpec` (`existingResourcePolicy: none|update`).

Add a field to `RestoreStatus` after `HookStatus`:

```go
type RestoreStatus struct {
	// existing fields

	// EffectiveResourcePriorities is the order this restore used: the server's
	// --restore-resource-priorities with spec.resourcePriorityInsertions applied.
	// Types in neither list are restored alphabetically between the two lists.
	// It is set only when spec.resourcePriorityInsertions has at least one entry.
	// +optional
	// +nullable
	EffectiveResourcePriorities *EffectiveResourcePriorities `json:"effectiveResourcePriorities,omitempty"`
}

// EffectiveResourcePriorities is the resource order a restore used.
type EffectiveResourcePriorities struct {
	// +optional
	// +nullable
	HighPriorities []string `json:"highPriorities,omitempty"`
	// +optional
	// +nullable
	LowPriorities []string `json:"lowPriorities,omitempty"`
}
```

The status type has no schema markers on purpose.
It copies the server list verbatim, and the server flag is not validated, so a pattern on status could make the API server reject the controller's status patch.
`controller-gen` v0.16.5 (the version in `hack/build-image/Dockerfile`) supports the `items:` markers.

### Insertion algorithm

Inputs are the server's high and low lists, `SH` and `SL`, parsed from `--restore-resource-priorities` as today, and the validated entries.

1. If `spec.resourcePriorityInsertions` is empty, nothing changes, and the restorer uses the server list through today's code path.
2. For each server entry `s`, `before(s)` is the resources of every entry with anchor `s` and position `before`, in the order the entries and their resources are written.
`after(s)` is built in the same way.
Anchors are matched to server entries by canonical name (next section).
3. The effective high list `EH` is, for each `s` in `SH` in order: `before(s)`, then `s`, then `after(s)`.
The effective low list `EL` is built from `SL` in the same way.
Inserted types are written as their canonical names, so that they match the names stored in the backup.
Server entries are written as they are, as today.
4. `getOrderedResources` runs unchanged on `types.Priorities{HighPriorities: EH, LowPriorities: EL}`.

The function is pure, uses no discovery, returns new slices, and never writes to the server value or to the Restore object.
Removing the inserted types from `EH` and `EL` gives back `SH` and `SL` exactly, and a unit test checks this.

An inserted type joins the part its anchor is in: next to a high entry it is in the high list, next to a low entry it is in the low list.
To restore a type after all the alphabetical types, anchor it to an entry of the server's low list.
With the default list, that is position `before` with anchor `clusterbootstraps.run.tanzu.vmware.com` (the first low entry), or position `after` with anchor `packageinstalls.packaging.carvel.dev` (the last).

### Names and matching

Two names refer to the same type when their canonical names are equal.
Most entries are already canonical (`<plural>.<group>`, or the bare plural for core types).
The default server list also uses a few other spellings, which a user who writes the backup's own name would otherwise never match:

| Spelling in the default server list | Canonical name |
|---|---|
| `customresourcedefinitions` | `customresourcedefinitions.apiextensions.k8s.io` |
| `storageclasses` | `storageclasses.storage.k8s.io` |
| `volumesnapshotclass.snapshot.storage.k8s.io` | `volumesnapshotclasses.snapshot.storage.k8s.io` |
| `clusterroles`, `roles`, `clusterrolebindings`, `rolebindings` | the same name plus `.rbac.authorization.k8s.io` |
| `priorityclasses` | `priorityclasses.scheduling.k8s.io` |

So `clusterroles.rbac.authorization.k8s.io` is a valid anchor, and it cannot be inserted, because it is in the server list as `clusterroles`.
A unit test asserts that every entry of `defaultRestorePriorities` is either canonical or in this table, so a later change to the defaults cannot silently break matching.

Other spellings (short names such as `deploy`, singulars such as `deployment.apps`) are not normalized, because that needs discovery and custom resource types only exist after the CRD pass.
Two safety nets cover them.

First, validation rejects the aliases of the types in the required order table (see Validation), because the order check compares canonical names.
An inserted `deploy` would pass that check, and discovery would still resolve it to `deployments.apps` at restore time.
The aliases are held in `GuardedPriorityAliases`, a `map[string]string` from each alias to its canonical name: the short names that API discovery reports (Kubernetes v1.36), the singular, the plural without its group, and the singular with its group.

| Canonical name | Rejected aliases |
|---|---|
| `pods` | `po`, `pod` |
| `replicasets.apps` | `rs`, `replicaset`, `replicasets`, `replicaset.apps` |
| `deployments.apps` | `deploy`, `deployment`, `deployments`, `deployment.apps` |
| `daemonsets.apps` | `ds`, `daemonset`, `daemonsets`, `daemonset.apps` |
| `statefulsets.apps` | `sts`, `statefulset`, `statefulsets`, `statefulset.apps` |
| `jobs.batch` | `job`, `jobs`, `job.batch` (Kubernetes defines no short name for Jobs) |

Second, at restore time an inserted entry that discovery resolves to a server type is skipped with a restore warning (see Restore execution), so a spelling such as `cm` cannot move `configmaps`.

### Validation

Validation runs in `restoreReconciler.validateAndComplete` (`pkg/controller/restore_controller.go`), next to the `ExistingVolumeDataPolicy` check, only when the list has at least one entry.
A nil field and an empty list are the same: no validation, no status, no insertion and no describe block.
It uses no discovery and no backup contents.
Each problem appends one message, prefixed `Invalid resourcePriorityInsertions: `, to `restore.Status.ValidationErrors`, and the restore goes to `FailedValidation` as today.
The reconciler gets the server list through a new `NewRestoreReconciler` parameter, from the same `s.config.RestoreResourcePriorities` value that the restorer already gets.
At the start, `validateAndComplete` clears `status.effectiveResourcePriorities`, because the Restore CRD has no status subresource and a client could set status when it creates the object.

Checks:

1. Each anchor and resource matches the CRD pattern, each position is `before` or `after`, and each entry has at least one resource.
The controller repeats these schema checks, and the CLI runs the same function before it creates the Restore.
2. The anchor is in the server list, compared by canonical name (rule 1).
`customresourcedefinitions` is not a valid anchor, because CRDs are always restored first in their own pass.
3. No resource is in the server list, compared by canonical name (rule 2).
`customresourcedefinitions` cannot be inserted either.
4. No resource appears twice across all entries, compared by canonical name.
5. No anchor or resource is an alias in `GuardedPriorityAliases`.
The message gives the canonical name, for example `use "deployments.apps" instead of "deploy"`.
6. Required order: for each pair in the table below, it is an error if the server order restores the first type before the second and the effective order restores the second type first.
Positions are compared as today's ordering does: an index in the high list, then the alphabetical middle (by name, as `sort.Strings` does), then an index in the low list.
A pair that the server order already breaks is skipped, so a custom server flag never fails a restore that did not cause the problem.

| Must be restored first | Before | Reason (from the comments on `defaultRestorePriorities`) |
|---|---|---|
| `pods` | `daemonsets.apps`, `statefulsets.apps`, `jobs.batch` | pod volume restores run before controllers adopt the pods |
| `replicasets.apps` | `deployments.apps` | ReplicaSets are adopted by Deployments |

These are the only orders Velero's own workflows need that involve types outside the default server list.
The others (VolumeSnapshotContents before VolumeSnapshots, VolumeSnapshots, DataUploads and PVs before PVCs, PVCs before Pods, Pods before ReplicaSets) are between types of the default list, which an insertion cannot move.

Example message:

```
Invalid resourcePriorityInsertions: this order restores deployments.apps before replicasets.apps, but Velero needs replicasets.apps first (ReplicaSets are adopted by Deployments). Insert deployments.apps after replicasets.apps, or do not insert it.
```

On success, the controller sets `status.effectiveResourcePriorities` to `EH` and `EL`.
The existing patch that moves the restore to `InProgress` persists it.

Not validation errors:

- Inserted types that discovery cannot resolve, or that are not in the backup, are logged and skipped as today.
This keeps one Restore spec reusable across backups and lets it name custom resource types whose CRDs come from the backup.
- Types excluded by `includedResources`, `excludedResources`, namespace filters or the resource filter policy are skipped as today.
The order never includes anything, and `datauploads.velero.io` stays in `resourceMustHave`.

### Restore execution

- `pkg/restore.Request` gets `ResourcePriorities *types.Priorities`.
`runValidatedRestore` sets it, only when the list has an entry, from the same pure function the validation used.
- `kubernetesRestorer.RestoreWithResolvers` uses `*req.ResourcePriorities` when it is non-nil, and `kr.resourcePriorities` otherwise.
The restorer never reads the user-writable status.
- `restoreContext.execute` logs the order right after "Starting restore of backup".
A restore with the field logs both lines below, and a restore without it logs only the `source=server` line:

```
level=info msg="Restore resource priorities (source=spec): <effective high list>,-,<effective low list>"
level=info msg="Restore resource priorities (source=server): <server high list>,-,<server low list>"
```

The value is built with `types.Priorities.String()`, so it is valid `--restore-resource-priorities` syntax.
Users can find it with `velero restore logs <name> | grep 'Restore resource priorities'`, which is also how they can see the server list.
- At the start of the main pass (after the CRD pass, so custom types resolve), `getOrderedResourceCollection` resolves the server entries through discovery.
Inserted entries are those in `*req.ResourcePriorities` whose string is not in `kr.resourcePriorities`; validation guarantees that no inserted type is in the server list, so the two never share a string.
An inserted entry that resolves to one of them, or to a type already restored under another entry, is skipped with a Velero restore warning, for example:

```
resourcePriorityInsertions entry "cm" was skipped: it resolves to configmaps, which is in the server list; use the name stored in the backup
```

Restores without the field get no new warnings.
- `getOrderedResources` and the CRD pass do not change.

### Worked examples

All rows use the default server list (23 high entries, 5 low entries).
VWC is `validatingwebhookconfigurations.admissionregistration.k8s.io`, and MWC is the mutating one.
Entries are written as `anchor position [resources]`.

| # | Case | Entries | Effective order | Result |
|---|---|---|---|---|
| 1 | Unset | none | `SH`, `SL` | Today's code path |
| 2 | Antrea (#4045) | `pods before [tiers.crd.antrea.io, clustergroups.crd.antrea.io, clusternetworkpolicies.crd.antrea.io]` | `... limitranges, priorityclasses, tiers.crd.antrea.io, clustergroups.crd.antrea.io, clusternetworkpolicies.crd.antrea.io, pods, replicasets.apps ...` | Valid |
| 3 | Fail-closed webhook, webhook last | `packageinstalls.packaging.carvel.dev after [VWC]` | `SH`, then `SL` followed by VWC | Valid |
| 4 | Fail-closed webhook, Widgets earlier | `services after [widgets.demo.example.com]` | `SH` followed by `widgets.demo.example.com`, then `SL` | Valid |
| 5 | ResourceQuota (#8100) | `namespaces after [resourcequotas]` | `customresourcedefinitions, namespaces, resourcequotas, storageclasses ...` | Valid |
| 6 | Several entries on one anchor | `pods before [a.example.io]`, `pods after [c.example.io]`, `pods before [b.example.io]` | `... priorityclasses, a.example.io, b.example.io, pods, c.example.io, replicasets.apps ...` | Valid |
| 7 | DaemonSets right after Pods | `pods after [daemonsets.apps]` | `... pods, daemonsets.apps, replicasets.apps ...` | Valid |
| 8 | Deployments before Pods | `pods before [deployments.apps]` | | `FailedValidation`: Deployments would come before ReplicaSets |
| 9 | Anchor not in the server list | `deployments.apps after [x.example.io]` | | `FailedValidation`; the same for an inserted type used as an anchor, and for `customresourcedefinitions` |
| 10 | Insert a server type | `services after [datauploads.velero.io]` | | `FailedValidation`; the same for `clusterroles.rbac.authorization.k8s.io`, through the name table |
| 11 | Guarded alias | `pods before [deploy]` | | `FailedValidation`: use `deployments.apps` |
| 12 | Backup name of a default type as anchor | `clusterroles.rbac.authorization.k8s.io before [x.example.io]` | `... persistentvolumeclaims, x.example.io, clusterroles ...` | Valid, through the name table |
| 13 | Unguarded short name | `namespaces after [cm]` | `... namespaces, cm, storageclasses ...` | Valid, but `cm` is skipped at restore time with a warning, because it resolves to `configmaps`; ConfigMaps keep their place |

Restore order for sample backups (first time each type is restored; Namespaces are created when the first item in them is restored, so they are left out; CRDs go first in their own pass):

| Row | Backup contains | Today | With the entries |
|---|---|---|---|
| 2 | Antrea CRDs and CRs (Tiers, ClusterGroups, ClusterNetworkPolicies), ClusterRoles, ClusterRoleBindings, ServiceAccounts, Secrets, ConfigMaps, Services, Endpoints, EndpointSlices, Pods, ReplicaSets, Deployments, DaemonSets, ControllerRevisions, MWC, VWC | clusterroles, serviceaccounts, clusterrolebindings, secrets, configmaps, pods, replicasets.apps, endpoints, services, clustergroups, clusternetworkpolicies, controllerrevisions.apps, daemonsets.apps, deployments.apps, endpointslices, MWC, tiers, VWC | clusterroles, serviceaccounts, clusterrolebindings, secrets, configmaps, **tiers, clustergroups, clusternetworkpolicies**, pods, replicasets.apps, endpoints, services, controllerrevisions.apps, daemonsets.apps, deployments.apps, endpointslices, MWC, VWC |
| 3 | CRD for Widgets, 3 Widgets, a fail-closed VWC for them, a Deployment with its ReplicaSet and Pods, Secrets, ConfigMaps, Services, Endpoints, EndpointSlices | secrets, configmaps, pods, replicasets.apps, endpoints, services, deployments.apps, endpointslices, VWC, widgets | secrets, configmaps, pods, replicasets.apps, endpoints, services, deployments.apps, endpointslices, widgets, **VWC** |
| 4 | Same as row 3 | same as row 3 | secrets, configmaps, pods, replicasets.apps, endpoints, services, **widgets**, deployments.apps, endpointslices, VWC |
| 5 | A ResourceQuota with `pods: 10`, a Deployment with 15 replicas, its ReplicaSet and 10 Pods, ConfigMaps | configmaps, pods, replicasets.apps, deployments.apps, resourcequotas | **resourcequotas**, configmaps, pods, replicasets.apps, deployments.apps |

Row 2 matches the order #4045 asks for: the defaults, then the Tiers, then the other Antrea CRs, then the controller Pods, ReplicaSets and Deployments, then the webhook configurations.
Today the controller Pod and the mutating webhook come before the Tiers.
The cost of insertion is that only the listed types move, so every Antrea type that must exist before the controller starts has to be named.

### CLI

`velero restore create` gets two repeatable flags (`pkg/cmd/cli/restore/create.go`), next to `--skip-default-resource-modifier`:

```
--insert-resources-before ANCHOR=TYPE[,TYPE...]
--insert-resources-after ANCHOR=TYPE[,TYPE...]
```

Each use adds one entry, and uses of the same flag keep their order.
The order between the two flags does not matter, because entries with different positions never interleave.

Help text for `--insert-resources-before` (the other flag says "right after"):

```
Restore the listed resource types right before ANCHOR, for this restore only.
ANCHOR must be a type in the server's --restore-resource-priorities list, and
the listed types must not be in it. Use the names stored in the backup, for
example deployments.apps. Can be given more than once.
```

Examples:

```shell
velero restore create antrea-restore --from-backup antrea-backup \
  --insert-resources-before 'pods=tiers.crd.antrea.io,clustergroups.crd.antrea.io,clusternetworkpolicies.crd.antrea.io'

velero restore create widgets-restore --from-backup widgets-backup \
  --insert-resources-after 'packageinstalls.packaging.carvel.dev=validatingwebhookconfigurations.admissionregistration.k8s.io'

velero restore create --from-backup app-backup --insert-resources-after 'namespaces=resourcequotas'
```

`Validate()` runs the validation checks that do not need the server list (1, 4 and 5) before anything is created.
After `Create`, the CLI checks that the returned Restore still has `spec.resourcePriorityInsertions`.
If the field is gone, the cluster's Restore CRD is older than the CLI and pruned it, and the CLI prints: `warning: the Restore CRD on this cluster does not support resourcePriorityInsertions; the server order will be used. Upgrade the Velero CRDs.`

`pkg/builder/restore_builder.go` gets `ResourcePriorityInsertion(anchor string, position velerov1api.InsertionPosition, resources ...string)`.
Schedules have no restore template, so nothing changes for schedules.

### Describe output

`velero restore describe` prints a block after the resource policy block (`pkg/cmd/util/output/restore_describer.go`), only when the list has an entry:

```
Resource Priority Insertions:
  before pods:     tiers.crd.antrea.io,clustergroups.crd.antrea.io,clusternetworkpolicies.crd.antrea.io
  Effective High:  customresourcedefinitions,namespaces,storageclasses,volumesnapshotclass.snapshot.storage.k8s.io,volumesnapshotcontents.snapshot.storage.k8s.io,volumesnapshots.snapshot.storage.k8s.io,datauploads.velero.io,persistentvolumes,persistentvolumeclaims,clusterroles,roles,serviceaccounts,clusterrolebindings,rolebindings,secrets,configmaps,limitranges,priorityclasses,tiers.crd.antrea.io*,clustergroups.crd.antrea.io*,clusternetworkpolicies.crd.antrea.io*,pods,replicasets.apps,clusterclasses.cluster.x-k8s.io,endpoints,services
  Effective Low:   clusterbootstraps.run.tanzu.vmware.com,clusters.cluster.x-k8s.io,clusterresourcesets.addons.cluster.x-k8s.io,apps.kappctrl.k14s.io,packageinstalls.packaging.carvel.dev
  (* inserted by this restore. Other types in the backup are restored alphabetically between High and Low. CRDs are always restored first.)
```

- One line per entry, as written.
- Effective comes from `status.effectiveResourcePriorities`.
An entry is marked when its canonical name is an inserted type.
- If the list has an entry but the status is empty after the restore left `New` and did not fail validation, describe prints `Effective:  <not recorded; the Velero server may not support spec.resourcePriorityInsertions>`.
- Skipped-entry warnings appear in the existing Warnings section.
- Restores without the field print nothing new.

The structured describer (`restore_structured_describer.go`) adds `specInfo["resourcePriorityInsertions"]` with the entries, and a top-level `effectiveResourcePriorities` with `highPriorities`, `lowPriorities` and `insertedByRestore`.

### Documentation

- `site/content/docs/main/restore-reference.md`: a new "Insert types for one restore" subsection under "Restore order", with the three rules, the naming rule, the required order table, the Antrea, webhook and ResourceQuota recipes, and how to see the effective order.
It states that the server flag replaces the list, while the per-restore field only inserts.
- `site/content/docs/main/api-types/restore.md`: the new spec field in the sample Restore.
- A changelog entry in `changelogs/unreleased/`.

## Alternatives Considered

**Combine a partial list with the server list.**
This was the first revision of this design.
A restore gave its own high and low lists, `"..."` marked where the server list went, and a server type that the restore named moved to where it was named.
It was dropped after review: the requirement is to insert types, not to move default ones.
Inserting next to one entry such as `pods` meant restating every server entry after it, and the Antrea case had to move `pods` and the controller types to the low list instead.
Because any server type could move, it also needed a larger required order table and more rules to explain.

**Replace the server list.**
The spec list would be used instead of the server list, as sketched in #4045 in 2024.
This is the #9885 failure, available to every restore author.
It also ties a stored Restore to the defaults of the Velero version it was written for: when a later version adds a default, as happened with `datauploads.velero.io`, a replacement list silently leaves it out.
Insertion covers the cases in #4045 and #8100 without it.

**Relative placement per type.**
Each type would get its own entry with positions such as `First`, `Last`, `BeforeUnlisted` and `AfterUnlisted`, and anchors could be other inserted types.
It is more expressive, but it needs anchor chains, a cycle check and more rules than the three above.

**A ConfigMap reference,** like `resourceModifier` and `resourcePolicy`.
It needs an extra lookup, RBAC and parsing for what is usually a short list.
It could be added later if users want to share one set of insertions across many restores.

**Discovery-based matching during validation.**
It would accept every spelling, but custom resource types only exist after the CRD pass, so validation would move into the restorer after the status is written.
The name table, the alias check and the restore-time skip cover the common cases without that.

## Security Considerations

The field only reorders types that the restore already restores.
It cannot include a type, a namespace or an item that the restore filters exclude, and it needs no new RBAC.
Server types never move, and the required order check stops an inserted controller type from breaking Velero's pod workflows.
The status field is written by the controller and never read by the restorer, so a forged status cannot change the order.
List lengths are limited by the schema, and validation is linear in the number of entries and the server list length.

## Compatibility

- The field is optional and additive.
A restore without it runs through today's code path; the only new output is one Info line (`source=server`) in the restore log.
- The server flag, its syntax and its defaults do not change.
- Old CRD with a new CLI: the velero CLI creates Restores through a controller-runtime client, so an old CRD prunes the field silently.
The CLI detects this after `Create` and warns.
`kubectl`, which validates fields strictly by default, rejects the unknown field instead.
- New CRD with an old server: the server ignores the field, the restore uses the server order, and describe shows `Effective: <not recorded>`.
- Downgrade: stored Restores keep the field, and an older server ignores it.
- The backup format does not change.

## Implementation

The author (abd-ulbasit) will implement this for v1.20, in one implementation PR after this design is approved.
The design doc moves to `design/Implemented/` in that PR.

1. `pkg/apis/velero/v1/restore_types.go`: the spec field, the status field and the new types.
Regenerate `zz_generated.deepcopy.go` and `config/crd/v1/bases/velero.io_restores.yaml` with controller-gen v0.16.5 (`hack/update-3generated-crd-code.sh`).
A unit test asserts that the embedded Restore CRD has `spec.resourcePriorityInsertions`.
2. `pkg/util/velero/restore/priorities.go` (new; the controller and the CLI already import this package): the name table, `GuardedPriorityAliases`, the required order pairs, `ValidatePriorityInsertions(server *types.Priorities, insertions []velerov1api.ResourcePriorityInsertion) []string` (with a nil server list it runs only checks 1, 4 and 5, for the CLI) and `ApplyPriorityInsertions(server types.Priorities, insertions []velerov1api.ResourcePriorityInsertion) types.Priorities`.
3. `pkg/controller/restore_controller.go`: a `resourcePriorities types.Priorities` field and `NewRestoreReconciler` parameter, validation in `validateAndComplete`, and `Request.ResourcePriorities` in `runValidatedRestore`.
`pkg/cmd/server/server.go` passes `s.config.RestoreResourcePriorities`, and the other `NewRestoreReconciler` callers (mostly tests) are updated.
4. `pkg/restore/request.go` and `pkg/restore/restore.go`: `Request.ResourcePriorities`, its use in `RestoreWithResolvers`, the log line in `execute`, and the skip with warning in `getOrderedResourceCollection`.
5. `pkg/cmd/cli/restore/create.go` and `pkg/builder/restore_builder.go`: the flags, their validation, the pruned-field warning and the builder setter.
6. `pkg/cmd/util/output/restore_describer.go` and `restore_structured_describer.go`: the describe block and structured keys.
7. Docs and changelog as listed above.

### Test plan

- `pkg/util/velero/restore/priorities_test.go`: `ApplyPriorityInsertions` cases for every valid row of the worked examples, a property test (removing the inserted types gives the server lists, inserted types appear in the order written, inputs are not modified), and `ValidatePriorityInsertions` cases for every failing row, a duplicate across entries, a server list that already breaks a pair, and every alias in `GuardedPriorityAliases`.
It also checks that the canonical names in `GuardedPriorityAliases` are exactly the types in the required order table.
- `pkg/cmd/server/config/config_test.go`: every `defaultRestorePriorities` entry is canonical or in the name table.
- `pkg/controller/restore_controller_test.go`: `TestValidateAndCompleteWithResourcePriorityInsertions`, following `TestValidateAndCompleteWithResourceModifierSpecified`.
Cases: valid entries set the status, each invalid input fails validation with its message, an empty list is treated as unset, and a client-written status is cleared.
- `pkg/restore/restore_test.go`: extend `TestRestoreResourcePriorities` with cases that set `Request.ResourcePriorities`, a skipped-entry warning case (`cm`; `test.ConfigMaps` in `pkg/test/resources.go` has the short name `cm`), and a case that runs a restore with the field and then one without it on the same restorer to show nothing leaks into later restores.
`Test_getOrderedResources` does not change.
- `pkg/cmd/cli/restore/create_test.go`: each flag once and repeated, an entry without `=`, an invalid name, and no flag.
- `pkg/cmd/util/output/restore_describer_test.go` and `restore_structured_describer_test.go`: the block with the field set, with the status missing, and no block without the field.
- Optional e2e test, if maintainers want one: the fail-closed webhook scenario from row 3, which fails today and completes with the field set.

## Open Issues

1. The name of the position field.
This design uses `position` with the values `before` and `after`.
Other options are another field name such as `placement` or `relation`, or making the position the key, as in the sketch in review (`before: pods` or `after: pods`), with validation that exactly one of the two is set.
The CLI flag names would follow the choice.
2. Placing a type after all the alphabetical types needs an anchor in the server's low list.
A custom server list without a low part has none.
This design keeps anchors to plain server entries; a way to anchor on the start or end of the alphabetical part could be added later if users need it.
3. Should the required order check fail the restore, or only warn when the backup contains the type?
This design fails it, so a restore never runs with Deployments before their ReplicaSets.
4. Should `status.effectiveResourcePriorities` be recorded on every restore?
That would let users see the server list in describe, at the cost of 1 to 2 KB per Restore.
This design records it only when the field is set, and the log line shows the server list for every restore.
