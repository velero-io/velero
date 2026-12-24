# Per-restore resource priority insertions

## Abstract

This proposal adds an optional `spec.resourcePriorities.insertions` field to the Restore CRD.
Each entry inserts resource types right before or right after one anchor type of the server's `--restore-resource-priorities` list, for that one restore.
The server list itself does not change: no server type moves or drops out.
It addresses the first part of [#4045](https://github.com/velero-io/velero/issues/4045).
The design also adds seven workload controller types to the default server list, so that an insertion cannot move them.

## Background

Velero restores resource types in one server-wide order, set by `velero server --restore-resource-priorities` (defaults in `pkg/cmd/server/config/config.go`, `defaultRestorePriorities`).
The list has a high part and a low part, separated by `-`.
`getOrderedResources` in `pkg/restore/restore.go` returns the high list, then every other type in the backup sorted alphabetically, then the low list.
`getOrderedResourceCollection` resolves each entry through discovery and skips a type that was already processed, so the first occurrence of a type wins.
CRDs are always restored first in a separate pass, and discovery is refreshed after it when the pass created or updated a CRD.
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
- Keep the server list intact: no server type moves or drops out, and with the default list an inserted type cannot break the orders Velero's pod workflows need.
- Show which order a restore used, in the restore log.

## Non Goals

- Moving or removing a type that is in the server list, and replacing the whole list (see Alternatives Considered).
- Per-object ordering, the second part of #4045 (for example, deferring only one controller's Pods while other Pods keep their place).
The open design PR [#10662](https://github.com/velero-io/velero/pull/10662) (restore-side ownerReference relinking) runs after objects are created and does not change the order, so the two designs are independent.
- Dependency-aware automatic ordering.
- Changes to the server flag or its syntax.

## High-Level Design

A Restore gets an optional list, `spec.resourcePriorities.insertions`.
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
  resourcePriorities:
    insertions:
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
3. At most one entry has a given anchor and position.
To insert several types at one spot, list them in that entry, in restore order.
One anchor can have both a `before` and an `after` entry.

Rules 1 and 2 together mean that an inserted type cannot be an anchor, so there are no chains and no cycles.
Because server types never move, every order between two server types holds as it is today.
This design adds the workload controller types, such as `deployments.apps` and `statefulsets.apps`, to the default list (see Default list change).
With the default list they are server types, so rule 2 means they can never be inserted or moved, and no insertion can restore one of them before the Pods or ReplicaSets it adopts.

The restore controller validates the entries, builds the effective high and low lists, and passes them to the restorer.
`getOrderedResources` does not change.
`velero restore create` gets `--resource-priorities-insert-before` and `--resource-priorities-insert-after` flags.

## Detailed Design

### Default list change

In `pkg/cmd/server/config/config.go`, append seven entries to the high list of `defaultRestorePriorities`, right after `services` (the last high entry), in this order:

```
controllerrevisions.apps
cronjobs.batch
daemonsets.apps
deployments.apps
jobs.batch
replicationcontrollers
statefulsets.apps
```

The high list goes from 23 to 30 entries.
The low list does not change.

- Today these types are restored in the alphabetical middle.
Listed in alphabetical order, they keep exactly the order they have among themselves today.
- After `services`, every relation of the current high list still holds: Pods and ReplicaSets come before the controllers, and Endpoints before Services.
- `controllerrevisions.apps` is included because today ControllerRevisions come before DaemonSets and StatefulSets only because `controllerrevisions.apps` sorts first.
If only DaemonSets and StatefulSets were listed, ControllerRevisions would be restored after them, and those controllers create their own revisions when they start.
- `cronjobs.batch` is included so that CronJobs keep their place before Jobs.
- `replicationcontrollers` is the remaining built-in controller that adopts Pods by selector.

With these entries the workload controllers are server types, so an insertion cannot move them (rule 2), and validation needs no check of their order.

The line proposed for the comment block above `defaultRestorePriorities`, after the Services line:

```
  - Workload controllers go after Pods and ReplicaSets so they adopt the restored objects.
    They keep the alphabetical order they had before they were listed, so ControllerRevisions
    come before DaemonSets and StatefulSets, and CronJobs before Jobs.
```

This change ships as its own small PR before the insertion implementation (see Implementation).
Its effect on existing restores is described under Compatibility.

### API

In `pkg/apis/velero/v1/restore_types.go`, add a field at the end of `RestoreSpec`, after `UploaderConfig`:

```go
type RestoreSpec struct {
	// existing fields

	// ResourcePriorities changes the server's --restore-resource-priorities
	// order for this restore only. When nil, the server order is used unchanged.
	// +optional
	// +nullable
	ResourcePriorities *RestoreResourcePriorities `json:"resourcePriorities,omitempty"`
}

// RestoreResourcePriorities holds the per-restore changes to the server's
// --restore-resource-priorities list.
type RestoreResourcePriorities struct {
	// Insertions inserts resource types into the server list for this restore
	// only. Each entry places its resources right before or right after an
	// anchor type from the server list. Types in the server list cannot be
	// inserted, so they never move. No two entries may have the same anchor and
	// position: list all the types for one spot in one entry. When empty, the
	// server order is used unchanged.
	// +optional
	// +nullable
	// +kubebuilder:validation:MaxItems=50
	Insertions []ResourcePriorityInsertion `json:"insertions,omitempty"`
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

`resourcePriorities` is an object so that other fields can be added under it later, for example one that reorders server types, as suggested in review.
Reordering server types stays a non-goal of this design.

The values are lowercase, like the other enums in `RestoreSpec` (`existingResourcePolicy: none|update`).
`controller-gen` v0.16.5 (the version in `hack/build-image/Dockerfile`) supports the `items:` markers.

### Insertion algorithm

Inputs are the server's high and low lists, `SH` and `SL`, parsed from `--restore-resource-priorities` as today, and the validated entries.

1. If `spec.resourcePriorities` is nil or its `insertions` list is empty, nothing changes, and the restorer uses the server list through today's code path.
2. For each server entry `s`, `before(s)` is the resources of the entry with anchor `s` and position `before`, in the order they are written, or nothing if there is no such entry.
Validation allows at most one such entry (check 5).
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
The whole low list is restored after the alphabetical middle, so anchoring a type to any low entry places it after all the alphabetical types.
With the default list, position `before` with anchor `clusterbootstraps.run.tanzu.vmware.com` (the first low entry) restores the type ahead of the five low entries.
Position `after` with anchor `packageinstalls.packaging.carvel.dev` (the last low entry) makes it the very last type restored.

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
The seven workload types this design adds to the defaults are canonical.

Any other spelling, such as a short name (`deploy`, `cm`) or a singular (`deployment.apps`), is not normalized, because that needs discovery and custom resource types only exist after the CRD pass:

- As an anchor it is invalid.
An anchor must match a server entry by canonical name, and `cm` does not match `configmaps`, so validation fails (check 2).
- As a resource it passes validation, which cannot tell what the name resolves to.
At restore time, if discovery resolves it to a server type (`cm` to `configmaps`, `deploy` to `deployments.apps`), the entry is skipped with a restore warning and the server type keeps its place (see Restore execution).

The restore-time skip relies on a change in the restorer: for a restore with insertions, it resolves the server entries through discovery at the start of the main pass.
Velero does not do that today.
Without it, the first occurrence of a type would win in `getOrderedResourceCollection`, so `cm` inserted before `configmaps` would restore ConfigMaps at the position of `cm`.

### Validation

Validation runs in `restoreReconciler.validateAndComplete` (`pkg/controller/restore_controller.go`), next to the `ExistingVolumeDataPolicy` check, only when the list has at least one entry.
A nil `resourcePriorities`, a nil `insertions` list and an empty one are the same: no validation, no insertion and no describe block.
It uses no discovery and no backup contents.
Each problem appends one message, prefixed `Invalid resourcePriorities.insertions: `, to `restore.Status.ValidationErrors`, and the restore goes to `FailedValidation` as today.
The reconciler gets the server list through a new `NewRestoreReconciler` parameter, from the same `s.config.RestoreResourcePriorities` value that the restorer already gets.

Checks:

1. Each anchor and resource matches the CRD pattern, each position is `before` or `after`, and each entry has at least one resource.
The controller repeats these schema checks, and the CLI runs the same function before it creates the Restore.
2. The anchor is in the server list, compared by canonical name (rule 1).
`customresourcedefinitions` is not a valid anchor, because CRDs are always restored first in their own pass.
3. No resource is in the server list, compared by canonical name (rule 2).
With the default list this includes the workload controller types.
`customresourcedefinitions` cannot be inserted either.
4. No resource appears twice across all entries, compared by canonical name.
5. No two entries have the same anchor and position, compared by canonical name, so `clusterroles before` and `clusterroles.rbac.authorization.k8s.io before` count as the same.
The types for one spot go in one entry.

Not validation errors:

- Inserted types that discovery cannot resolve, or that are not in the backup, are logged and skipped as today.
This keeps one Restore spec reusable across backups and lets it name custom resource types whose CRDs come from the backup.
- Types excluded by `includedResources`, `excludedResources`, namespace filters or the resource filter policy are skipped as today.
The order never includes anything, and `datauploads.velero.io` stays in `resourceMustHave`.

### Restore execution

- `pkg/restore.Request` gets `ResourcePriorities *types.Priorities`.
`runValidatedRestore` sets it, only when the list has an entry, with `ApplyPriorityInsertions`, the pure function of the Insertion algorithm.
- `kubernetesRestorer.RestoreWithResolvers` uses `*req.ResourcePriorities` when it is non-nil, and `kr.resourcePriorities` otherwise.
- `restoreContext.execute` logs the order right after "Starting restore of backup".
A restore with the field logs both lines below, and a restore without it logs only the `source=server` line:

```
level=info msg="Restore resource priorities (source=spec): <effective high list>,-,<effective low list>"
level=info msg="Restore resource priorities (source=server): <server high list>,-,<server low list>"
```

The value is built with `types.Priorities.String()`, so it is valid `--restore-resource-priorities` syntax.
Users can find it with `velero restore logs <name> | grep 'Restore resource priorities'`, which is also how they can see the server list.
- When `*req.ResourcePriorities` is set, `getOrderedResourceCollection` resolves the server entries through discovery at the start of the main pass (after the CRD pass, so custom types resolve).
Restores without the field skip this step.
Inserted entries are those in `*req.ResourcePriorities` whose string is not in `kr.resourcePriorities`; validation guarantees that no inserted type is in the server list, so the two never share a string.
An inserted entry that resolves to one of them, or to a type already restored under another entry, is skipped with a Velero restore warning, for example:

```
resourcePriorities.insertions entry "cm" was skipped: it resolves to configmaps, which is in the server list; use the name stored in the backup
```

Restores without the field get no new warnings.
- `getOrderedResources` and the CRD pass do not change.

### Worked examples

All rows use the default server list (30 high entries, 5 low entries), including the seven workload types this design adds.
VWC is `validatingwebhookconfigurations.admissionregistration.k8s.io`, and MWC is the mutating one.
Entries are written as `anchor position [resources]`.

| # | Case | Entries | Effective order | Result |
|---|---|---|---|---|
| 1 | Unset | none | `SH`, `SL` | Today's code path |
| 2 | Antrea (#4045) | `pods before [tiers.crd.antrea.io, clustergroups.crd.antrea.io, clusternetworkpolicies.crd.antrea.io]` | `... limitranges, priorityclasses, tiers.crd.antrea.io, clustergroups.crd.antrea.io, clusternetworkpolicies.crd.antrea.io, pods, replicasets.apps ...` | Valid |
| 3 | Fail-closed webhook, webhook last | `packageinstalls.packaging.carvel.dev after [VWC]` | `SH`, then `SL` followed by VWC | Valid |
| 4 | Fail-closed webhook, Widgets earlier | `services after [widgets.demo.example.com]` | `... endpoints, services, widgets.demo.example.com, controllerrevisions.apps ...` | Valid |
| 5 | ResourceQuota (#8100) | `namespaces after [resourcequotas]` | `customresourcedefinitions, namespaces, resourcequotas, storageclasses ...` | Valid |
| 6 | Both positions on one anchor | `pods before [a.example.io, b.example.io]`, `pods after [c.example.io]` | `... priorityclasses, a.example.io, b.example.io, pods, c.example.io, replicasets.apps ...` | Valid |
| 7 | Anchor not in the server list | `horizontalpodautoscalers.autoscaling after [x.example.io]` | | `FailedValidation`; the same for an inserted type used as an anchor, and for `customresourcedefinitions` |
| 8 | Insert a server type | `services after [datauploads.velero.io]` | | `FailedValidation`; the same for a workload type, for example `pods before [deployments.apps]`, and for `clusterroles.rbac.authorization.k8s.io`, through the name table |
| 9 | Backup name of a default type as anchor | `clusterroles.rbac.authorization.k8s.io before [x.example.io]` | `... persistentvolumeclaims, x.example.io, clusterroles ...` | Valid, through the name table |
| 10 | Short name of a server type as a resource | `namespaces after [cm]` | `... namespaces, cm, storageclasses ...` | Valid, but `cm` is skipped at restore time with a warning, because it resolves to `configmaps`; ConfigMaps keep their place. As an anchor, `cm` would fail validation (row 7) |
| 11 | Short name of a workload type as a resource | `pods before [deploy]` | `... priorityclasses, deploy, pods ...` | Valid, but `deploy` is skipped at restore time with a warning, because it resolves to `deployments.apps`; Deployments keep their place |
| 12 | Same anchor and position twice | `pods before [a.example.io]`, `pods before [b.example.io]` | | `FailedValidation`; row 6 shows the valid form, with both types in one entry |

Restore order for sample backups (first time each type is restored; Namespaces are created when the first item in them is restored, so they are left out; CRDs go first in their own pass).
Rows use the numbers of the worked examples above.

| Example row | Entries | Backup contains | Server order (no entries) | With the entries |
|---|---|---|---|---|
| 2 | `pods before [tiers.crd.antrea.io, clustergroups.crd.antrea.io, clusternetworkpolicies.crd.antrea.io]` | Antrea CRDs and CRs (Tiers, ClusterGroups, ClusterNetworkPolicies), ClusterRoles, ClusterRoleBindings, ServiceAccounts, Secrets, ConfigMaps, Services, Endpoints, EndpointSlices, Pods, ReplicaSets, Deployments, DaemonSets, ControllerRevisions, MWC, VWC | clusterroles, serviceaccounts, clusterrolebindings, secrets, configmaps, pods, replicasets.apps, endpoints, services, controllerrevisions.apps, daemonsets.apps, deployments.apps, clustergroups, clusternetworkpolicies, endpointslices, MWC, tiers, VWC | clusterroles, serviceaccounts, clusterrolebindings, secrets, configmaps, **tiers, clustergroups, clusternetworkpolicies**, pods, replicasets.apps, endpoints, services, controllerrevisions.apps, daemonsets.apps, deployments.apps, endpointslices, MWC, VWC |
| 3 | `packageinstalls.packaging.carvel.dev after [VWC]` | CRD for Widgets, 3 Widgets, a fail-closed VWC for them, a Deployment with its ReplicaSet and Pods, Secrets, ConfigMaps, Services, Endpoints, EndpointSlices | secrets, configmaps, pods, replicasets.apps, endpoints, services, deployments.apps, endpointslices, VWC, widgets | secrets, configmaps, pods, replicasets.apps, endpoints, services, deployments.apps, endpointslices, widgets, **VWC** |
| 4 | `services after [widgets.demo.example.com]` | Same as row 3 | Same as row 3 | secrets, configmaps, pods, replicasets.apps, endpoints, services, **widgets**, deployments.apps, endpointslices, VWC |
| 5 | `namespaces after [resourcequotas]` | A ResourceQuota with `pods: 10`, a Deployment with 15 replicas, its ReplicaSet and 10 Pods, ConfigMaps | configmaps, pods, replicasets.apps, deployments.apps, resourcequotas | **resourcequotas**, configmaps, pods, replicasets.apps, deployments.apps |

Rows 3 and 4 use the same backup with different entries.
Row 3 moves the webhook configuration last, and row 4 moves the Widgets earlier.
Both restore the Widgets before the webhook configuration, so both fix the failure.

Row 2 matches the order #4045 asks for: the defaults, then the Tiers, then the other Antrea CRs, then the controller Pods, ReplicaSets and Deployments, then the webhook configurations.
In the server order, the controller Pod and the mutating webhook come before the Tiers.
The cost of insertion is that only the listed types move, so every Antrea type that must exist before the controller starts has to be named.

### CLI

`velero restore create` gets two repeatable flags (`pkg/cmd/cli/restore/create.go`), next to `--skip-default-resource-modifier`:

```
--resource-priorities-insert-before ANCHOR=TYPE[,TYPE...]
--resource-priorities-insert-after ANCHOR=TYPE[,TYPE...]
```

Each use adds one entry.
A flag can be given more than once with different anchors; giving it twice with the same anchor fails validation (check 5), so all the types for one anchor go in one use, separated by commas.
The order between the two flags does not matter, because entries with different positions never interleave.

Help text for `--resource-priorities-insert-before` (the other flag says "right after"):

```
Restore the listed resource types right before ANCHOR, for this restore only.
ANCHOR must be a type in the server's --restore-resource-priorities list, and
the listed types must not be in it. Use the names stored in the backup, for
example horizontalpodautoscalers.autoscaling. Can be given more than once,
with a different ANCHOR each time.
```

Examples:

```shell
velero restore create antrea-restore --from-backup antrea-backup \
  --resource-priorities-insert-before 'pods=tiers.crd.antrea.io,clustergroups.crd.antrea.io,clusternetworkpolicies.crd.antrea.io'

velero restore create widgets-restore --from-backup widgets-backup \
  --resource-priorities-insert-after 'packageinstalls.packaging.carvel.dev=validatingwebhookconfigurations.admissionregistration.k8s.io'

velero restore create --from-backup app-backup --resource-priorities-insert-after 'namespaces=resourcequotas'
```

`Validate()` runs the validation checks that do not need the server list (1, 4 and 5) before anything is created.

`pkg/builder/restore_builder.go` gets `ResourcePriorityInsertion(anchor string, position velerov1api.InsertionPosition, resources ...string)`.
Schedules have no restore template, so nothing changes for schedules.

### Describe output

`velero restore describe` prints a block after the resource policy block (`pkg/cmd/util/output/restore_describer.go`), only when the list has an entry:

```
Resource Priority Insertions:
  before pods:  tiers.crd.antrea.io,clustergroups.crd.antrea.io,clusternetworkpolicies.crd.antrea.io
```

- One line per entry, as written.
- The block shows the entries, not the order.
The order a restore used is only in the restore log (see Restore execution), because the list can be long and is mainly used for debugging.
- Skipped-entry warnings appear in the existing Warnings section.
- Restores without the field print nothing new.

The structured describer (`restore_structured_describer.go`) adds `specInfo["resourcePriorities"]` with the `insertions` entries.

### Documentation

- `site/content/docs/main/restore-reference.md`: a new "Insert types for one restore" subsection under "Restore order", with the three rules, the naming rule, the Antrea, webhook and ResourceQuota recipes, and how to find the order in the restore log.
It states that the server flag replaces the list, while the per-restore field only inserts.
It also states that with a custom server list only the types that list names are fixed, so a custom list should keep the workload controller types.
- `site/content/docs/main/api-types/restore.md`: the new spec field in the sample Restore.
- A changelog entry in `changelogs/unreleased/`.

The default list change has its own docs and changelog (see Implementation).

## Alternatives Considered

**Combine a partial list with the server list.**
This was the first revision of this design.
A restore gave its own high and low lists, `"..."` marked where the server list went, and a server type that the restore named moved to where it was named.
It was dropped after review: the requirement is to insert types, not to move default ones.
Inserting next to one entry such as `pods` meant restating every server entry after it, and the Antrea case had to move `pods` and the controller types to the low list instead.
Because any server type could move, it also needed a table of orders to check and more rules to explain.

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
It would accept every spelling, but custom resource types only exist after the CRD pass, so validation would move into the restorer, after the restore has moved to `InProgress`.
The name table and the restore-time skip cover the common cases without that.

## Security Considerations

The field only reorders types that the restore already restores.
It cannot include a type, a namespace or an item that the restore filters exclude, and it needs no new RBAC.
Server types never move, and with the default list the workload controller types are server types, so an insertion cannot restore one of them before the Pods or ReplicaSets it adopts.
With a custom server list, only the types that list names are fixed (see Compatibility).
List lengths are limited by the schema, and validation is linear in the number of entries and the server list length.

## Compatibility

- The field is optional and additive.
A restore without it runs through today's code path; the only new output is one Info line (`source=server`) in the restore log.
- The server flag and its syntax do not change.
- Default list change: on the default list, an unlisted type that sorts before one of the seven workload types now restores after it, so restores whose backups contain both change order.
For example, cert-manager Certificates (`certificates.cert-manager.io`) and Kyverno ClusterPolicies (`clusterpolicies.kyverno.io`) now come after all seven types.
Built-in types are affected too, for example EndpointSlices, HorizontalPodAutoscalers and Ingresses now come after Jobs, ReplicationControllers and StatefulSets, and MutatingWebhookConfigurations, NetworkPolicies and PodDisruptionBudgets after ReplicationControllers and StatefulSets.
No type is added to or dropped from a restore, and the orders documented in the comments on `defaultRestorePriorities` still hold.
A restore that needs a type before the workload types again can insert it, for example `services after [certificates.cert-manager.io]`.
- Custom server lists: a `--restore-resource-priorities` value with a high part (`high`, `high,-,low` or `high,-`) replaces the default high list, so it does not get the new entries.
A low-only value (`-,low`) keeps the default high list and gets them.
With a custom high list that does not name the workload types, nothing stops an insertion from placing, for example, `deployments.apps` before `replicasets.apps`.
This design accepts that: a custom list already owns its order, as in #9885.
The docs will say that with a custom list only the types it names are fixed, so a custom list should keep the workload types.
- Old CRD with a new CLI: the velero CLI creates Restores through a controller-runtime client, so an older Restore CRD prunes the unknown field and the restore uses the server order.
`kubectl`, which validates fields strictly by default, rejects the unknown field instead.
- New CRD with an old server: the server ignores the field and the restore uses the server order.
- Downgrade: stored Restores keep the field, and an older server ignores it.
- The backup format does not change.

## Implementation

The author (abd-ulbasit) will implement this for v1.20, in two PRs after this design is approved.

The first PR is the default list change on its own: the seven entries and the comment line in `pkg/cmd/server/config/config.go`, a relative-order assertion in `config_test.go` (Pods and ReplicaSets before each workload type, ControllerRevisions before DaemonSets and StatefulSets, CronJobs before Jobs), the "Restore order" bullet list and the `--restore-resource-priorities` example in `site/content/docs/main/restore-reference.md`, and a changelog line.

The second PR implements the insertions, and the design doc moves to `design/Implemented/` in it:

1. `pkg/apis/velero/v1/restore_types.go`: the spec field and the new types.
Regenerate `zz_generated.deepcopy.go` and `config/crd/v1/bases/velero.io_restores.yaml` with controller-gen v0.16.5 (`hack/update-3generated-crd-code.sh`).
A unit test asserts that the embedded Restore CRD has `spec.resourcePriorities.insertions`.
2. `pkg/util/velero/restore/priorities.go` (new; the controller and the CLI already import this package): the name table, `ValidatePriorityInsertions(server *types.Priorities, insertions []velerov1api.ResourcePriorityInsertion) []string` (with a nil server list it runs only checks 1, 4 and 5, for the CLI) and `ApplyPriorityInsertions(server types.Priorities, insertions []velerov1api.ResourcePriorityInsertion) types.Priorities`.
3. `pkg/controller/restore_controller.go`: a `resourcePriorities types.Priorities` field and `NewRestoreReconciler` parameter, validation in `validateAndComplete`, and `Request.ResourcePriorities` in `runValidatedRestore`.
`pkg/cmd/server/server.go` passes `s.config.RestoreResourcePriorities`, and the other `NewRestoreReconciler` callers (mostly tests) are updated.
4. `pkg/restore/request.go` and `pkg/restore/restore.go`: `Request.ResourcePriorities`, its use in `RestoreWithResolvers`, the log line in `execute`, and the skip with warning in `getOrderedResourceCollection`.
5. `pkg/cmd/cli/restore/create.go` and `pkg/builder/restore_builder.go`: the flags, their validation and the builder setter.
6. `pkg/cmd/util/output/restore_describer.go` and `restore_structured_describer.go`: the describe block and structured keys.
7. Docs and changelog as listed above.

### Test plan

- `pkg/util/velero/restore/priorities_test.go`: `ApplyPriorityInsertions` cases for every valid row of the worked examples, a property test (removing the inserted types gives the server lists, inserted types appear in the order written, inputs are not modified), and `ValidatePriorityInsertions` cases for every failing row, a duplicate type across entries, and a repeated anchor and position written with two spellings of one canonical name.
- `pkg/cmd/server/config/config_test.go`: every `defaultRestorePriorities` entry is canonical or in the name table.
- `pkg/controller/restore_controller_test.go`: `TestValidateAndCompleteWithResourcePriorityInsertions`, following `TestValidateAndCompleteWithResourceModifierSpecified`.
Cases: valid entries pass, each invalid input fails validation with its message, and a nil `resourcePriorities` or an empty `insertions` list is treated as unset.
- `pkg/restore/restore_test.go`: extend `TestRestoreResourcePriorities` with cases that set `Request.ResourcePriorities`, a skipped-entry warning case (`cm`; `test.ConfigMaps` in `pkg/test/resources.go` has the short name `cm`), and a case that runs a restore with the field and then one without it on the same restorer to show nothing leaks into later restores.
`Test_getOrderedResources` does not change.
- `pkg/cmd/cli/restore/create_test.go`: each flag once and repeated with different anchors, the same anchor twice with one flag, an entry without `=`, an invalid name, and no flag.
- `pkg/cmd/util/output/restore_describer_test.go` and `restore_structured_describer_test.go`: the block with the field set, and no block without the field.
- Optional e2e test, if maintainers want one: the fail-closed webhook scenario from row 3, which fails today and completes with the field set.

## Open Issues

1. The name of the position field.
This design uses `position` with the values `before` and `after`.
Other options are another field name such as `placement` or `relation`, or making the position the key, as in the sketch in review (`before: pods` or `after: pods`), with validation that exactly one of the two is set.
The CLI flag names (`--resource-priorities-insert-before` and `--resource-priorities-insert-after`) would follow the choice.
2. Placing a type after all the alphabetical types needs an anchor in the server's low list.
The server always has one: `types.Priorities.Set` only replaces the part a value names, so a value without a low part keeps the default low list.
But the anchor names a specific low entry, so a Restore that uses one fails validation on a server whose low list does not have that entry.
This design keeps anchors to plain server entries; a way to anchor on the start or end of the alphabetical part could be added later if users need it.
