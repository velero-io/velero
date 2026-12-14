# OwnerReference Relinking

## Executive Summary

During a Kubernetes restore, newly created objects receive fresh UIDs. Velero strips `metadata.ownerReferences` before creating resources to avoid references to non-existent backup UIDs. Custom resources and operator-managed dependents can consequently lose ownership relationships that their controllers rely on.

Relinking is activated by an explicitly selected, valid server baseline or per-restore ConfigMap with a nonempty effective child allowlist. There is no default ConfigMap name or automatic lookup. With neither source specified, Velero performs no relinking ConfigMap reads. Without selected configuration, or when exclusions leave no eligible inclusions, Velero preserves legacy strip behavior without allocating a relinking UID map or child queue.

When active, this design reconstructs eligible ownership links using existing backup data and one relinking stage within synchronous restore execution:

1. **Capture and Register:** Retain backup UIDs and ownerReferences, restore resources with ownerReferences stripped, and register backup-to-live identities for created objects and successfully observed existing targets, including differing objects skipped under the default policy. Independently enqueue newly created children selected by the relinking allowlist.
2. **Resolve and Relink:** After synchronous resource restoration completes, resolve original parent UIDs using the completed in-memory map. GET each eligible live child, merge resolved references with its live references, and PATCH with a resourceVersion precondition when at least one reference requires addition or UID replacement. Retry conflicts and transient API failures in place with bounded backoff.
3. **Report and Continue:** Count successful child patches. Record permanent failures, retry exhaustion, and requests unattempted when the stage budget expires as restore errors. Commit diagnostics and status through the existing restore flow, then continue any existing async-operation wait and finalization. Relinking errors result in `PartiallyFailed` under normal completion rules.

The relinking stage does not require archive changes, global topological sorting, durable retry storage, or another Restore phase. Its state lasts only for the current restore execution. An interrupted `InProgress` restore is not resumable by this feature.

---

## Background & Problem Statement

### OwnerReferences and Garbage Collection

An `ownerReference` identifies a parent object by `apiVersion`, `kind`, `name`, and `UID`, optionally specifying `controller` and `blockOwnerDeletion` flags. Newly created objects receive new UIDs during restore. Reusing backed-up owner UIDs exposes restored children to immediate Kubernetes garbage collection because those original UIDs do not exist in the destination cluster.

Velero's `resetMetadataAndStatus()` strips `metadata.ownerReferences` before creation. This avoids dangling references, but controllers may not automatically adopt the resulting orphans. Some built-in controllers, such as Deployment and ReplicaSet controllers, support selector-based adoption. That behavior is not universal: the CronJob controller identifies its Jobs through controlling ownerReference UIDs, and custom controllers can also rely on ownerReferences for lifecycle tracking.

The restoration pipeline can create children before their parents. Rather than imposing a fragile global topological order, this design creates objects without ownerReferences and relinks them once synchronous restoration finishes and eligible parent UIDs are known.

### Controller Races Are an Operational Boundary

Active controllers can observe restored resources before their ownership relationships are established. Relinking alone does not prevent duplicate provisioning or other controller mutations during this interval. Workloads that cannot tolerate this intermediate state require external controller suspension; see [External Pause and Resume Procedure](#external-pause-and-resume-procedure) for operational guidance.

---

## Terminology & Glossary

- **Child allowlist:** Effective GroupKind selection from baseline and per-restore configuration; it determines which newly created children are queued for relinking. It does not restrict parent UID registration.
- **Resource scope:** Whether a target object is namespaced or cluster-scoped. The relinking engine derives this from its namespace captured from a target-cluster response: nonempty means namespaced; empty means cluster-scoped. This is independent of the child allowlist.
- **Synthesized Namespace:** A minimal Namespace object Velero constructs when the corresponding backup Namespace manifest is absent or cannot be read or decoded. It supplies the destination name without recovered source metadata, including the original UID and ownerReferences. Velero creates it if needed to host restored resources.
- **UID mapping:** In-memory lookup from an object's backup UID to a `UIDMappingRecord` describing the corresponding destination object's live UID, GroupKind, served API versions, name, and destination namespace.
- **Child request:** An in-memory `OwnerPatchRequest` containing the destination child identity, created child UID, destination namespace, and original ownerReferences with backup parent UIDs.
- **Relinking stage:** Resolution and child GET/merge/PATCH processing after synchronous item restoration. All API attempts and backoff share one budget configured by `--owner-ref-relink-timeout` (default 10 minutes), independently of `--resource-timeout`.
- **Live precedence:** Preserve an existing live controlling owner and skip a different incoming restored controlling ownerReference with a warning. Continue merging other eligible references without changing the skipped entry's live counterpart, if present.

---

## Goals & Non-Goals

### Goals

- Relink allowlisted ownerReferences using data already present in existing backup archives.
- Preserve existing resource priorities and native workload adoption behavior.
- Resolve parent identities from the completed in-memory UID map and relink in one synchronous stage.
- Preserve live references through GET/merge/PATCH with optimistic concurrency control.
- Handle transient child API failures with bounded in-place retries and backoff.
- Report unfinished or failed relinking through normal restore diagnostics and error/phase handling.
- Activate relinking through explicitly selected baseline and per-restore allowlist ConfigMaps; skip configuration reads when neither source is specified, and skip relinking state and UID registration when the effective allowlist is empty.
- Expose the successful child-patch count through Restore status and CLI output.

### Non-Goals

- Backup-side graphs, sidecar manifests, archive format changes, or global topological sorting.
- Relinking or rewriting UID-bearing object references within resource `.spec` or `.status`.
- Automated controller pause injection or unpause orchestration.
- Relinking pre-existing objects through update, skip, or ServiceAccount merge paths. Their observed identities can still supply parent UIDs, including when differing content is skipped under unset or `none` policy.
- Durable relinking checkpoints, automatic replay, or resumption after an `InProgress` crash.
- Running relinking again during async waiting or finalization.
- Authorizing cross-namespace ownership; namespaced owners must share their child's namespace, and cluster-scoped children may have only cluster-scoped owners.

---

## Core Architecture & Restore Workflow

### High-Level Workflow Diagram

```mermaid
flowchart TD
    subgraph RestoreController["RestoreController: synchronous execution"]
        Q["Load and validate explicitly selected configuration, if any"]
        Q --> R{"Effective child allowlist nonempty?"}
        R -->|Yes| A["Read backup object; retain original UID and ownerReferences"]
        R -->|No| S["Restore with legacy strip behavior; no UID registration or relinking"]
        S --> I
        A --> B["Strip ownerReferences; execute existing item actions and modifiers"]
        B --> C["Create target; register backup-to-live identity"]
        C --> D["Queue child if newly created and allowlisted"]
        D --> E{"More synchronous items?"}
        E -->|Yes| A
        E -->|No| F["Finish UID registration; resolve queued ownerReferences"]
        F --> G["GET, merge and PATCH references requiring changes with bounded retries"]
        G --> H["Record successful patches and errors for all unfinished requests"]
        H --> I["Publish diagnostics and commit next restore phase"]
    end
    I --> J["Existing asynchronous operation wait, if needed"]
    J --> K["Existing finalization"]
    K --> L["Completed or PartiallyFailed under normal error rules"]
```

The active branch shows the successful create path; successfully observed existing targets also register parent identities before update, merge, or skip handling, including differing objects skipped under unset or `none` policy. There is one relinking stage after the synchronous item loop, regardless of resource creation order. Async controllers and the finalizer do not reload or retry relinking requests.

### Worked Example: Child Created Before Parent

Consider a backup containing a namespaced `WidgetSet` named `workers` (UID `parent-old`) and an allowlisted `Widget` named `worker-1` whose ownerReference points to `workers`. Both belong to `workloads.example.io`; names, kinds, and namespaces remain unchanged during restore.

1. **Child Restored First:** `worker-1` (backup UID `child-old`) is restored with ownerReferences stripped and receives live UID `child-new`. Velero records `uidMap[child-old]` with `LiveUID: child-new`, even though the object is being described as a child: another object may reference it as a parent. Independently, because this newly created child is eligible under the allowlist, Velero enqueues an `OwnerPatchRequest` with its target identity, `RestoredUID: child-new`, destination namespace, and original ownerReference still containing `parent-old`.
2. **Parent Restored Later:** `workers` is created with live UID `parent-new`. Velero records `uidMap[parent-old]` with live UID `parent-new`, GroupKind `workloads.example.io/WidgetSet`, name `workers`, target namespace, and namespaced scope.
3. **Relink Child:** After synchronous restoration completes, the relinking stage resolves the queued owner UID `parent-old` to `parent-new`, performs a live GET on `worker-1`, merges ownerReferences, and patches the object using its current `resourceVersion`.
4. **Outcome / Retry:** A successful patch increments `OwnerRefsRelinked` by 1. A transient failure such as 429 or timeout is retried in place. If the retry limit or [stage deadline](#retry-and-timeout-contract) is reached, record a restore error identifying `worker-1` and the unfinished relinking operation; no later relinking attempt is scheduled. Existing async work and finalization still proceed, carrying the error toward `PartiallyFailed`.

This architecture decouples restoration order from resource creation priorities: parents and children resolve naturally without topological sorting.

---

## Data Structures and API Additions

### Internal Restore State

Synchronous restoration registers each successfully created object's backup UID and live identity, independently of whether the object is eligible as a relinking child. Successfully observed existing targets also supply parent identities before update, ServiceAccount merge, equal-skip, or differing-object skip handling. This includes `existingResourcePolicy` unset or `none`: content differences do not prevent registration. Registration does not require knowing in advance whether another object references this object.

Resource policy controls restoration of an existing object's content; UID registration separately records its destination identity and never queues it as a relinking child. The logical-identity assumption is that matching GroupKind, name, and destination namespace identify the intended destination owner; this does not prove historical continuity with the backup object. References still undergo the normal identity, namespace, and API-version checks.

Registration uses objects observed while processing backup items or ensuring their Namespaces; it does not search for arbitrary existing parents by owner name. An ordinary backup item excluded before lookup, or a failed lookup with no observed target identity, supplies no mapping. Missing backup or live UIDs also prevent registration. Later parent deletion or replacement remains subject to the parent identity stability limitation.

```go
// Internal state for the current synchronous restore execution.
type UIDMappingRecord struct {
    LiveUID           types.UID
    GroupKind         schema.GroupKind
    APIVersion        string
    ServedAPIVersions []string
    Name              string
    Namespace         string
}

// Key: original UID from the backup.
// Value: identity of the corresponding destination object.
// uidMap map[types.UID]UIDMappingRecord
```

For example, `uidMap["parent-old"].LiveUID == "parent-new"`. The map is not keyed by the new UID.

### Destination Namespace Provenance and Ownership Validation

`Namespace` is copied from the successful target Create response or from an existing target observed by GET or informer, before metadata reset or content-policy handling. This applies to both parent UID records and newly created child requests, including remapped namespaces. Backup manifests and plugin inputs do not supply the authoritative destination namespace. API Server namespace handling normalizes namespaced objects to the request namespace and clears namespace for cluster-scoped resources; see the [API Server implementation](https://github.com/kubernetes/apiserver/blob/v0.36.1/pkg/registry/rest/meta.go#L39-L68).

Given this invariant, an empty recorded namespace means cluster-scoped, not unavailable metadata. For namespace compatibility, omit a relationship with a warning when the parent's namespace is nonempty and differs from the child's namespace:

```go
if parent.Namespace != "" && parent.Namespace != child.Namespace {
    // Omit the relationship with a warning.
}
```

This permits a namespaced parent only for a child in the same namespace, rejects a namespaced parent for a cluster-scoped child, and permits a cluster-scoped parent for either kind of child. There is no separate resource-scope field or unknown-scope state. Other UID, GroupKind, name, and API-version checks still apply.

Creation order does not require a placeholder record. Creating a child queues its original ownerReferences with backup parent UIDs without looking up parents. Register each parent only when its destination object is observed; resolve references after synchronous registration completes. A parent that is never registered remains missing and its references are omitted with warnings. No scope discovery or rediscovery is needed for this validation; served-version discovery remains independent.

### In-Memory Child Queue

The queue is separate from the identity map and contains only newly created, allowlisted children with original ownerReferences:

```go
type OwnerPatchRequest struct {
    Group                   string
    Version                 string
    Kind                    string
    Namespace               string
    Name                    string
    RestoredUID             types.UID
    OriginalOwnerReferences []metav1.OwnerReference
}
```

At enqueue time, `OriginalOwnerReferences` is a copy of the child's ownerReferences from the backup and therefore contains **backup parent UIDs**. The other identity fields identify the destination child. The relinking stage resolves the parent UIDs through `uidMap` after synchronous registration is complete. Resolved references remain in memory for the current request and its retries; the backup UID map and queue are not serialized.

`RestoredUID` is the UID returned when Velero successfully creates the **child**; the UIDs in ownerReferences identify its **parents**. Comparing a fetched child's UID with `RestoredUID` detects deletion and recreation under the same name after creation, including between retry attempts. Under the [replacement policy](#replacement-child-policy), a mismatch produces a warning and the replacement proceeds through the normal merge rules for all eligible kinds. Parent-reference resolution does not depend on the child's `RestoredUID`.

### Restore API Extensions

```go
type RestoreSpec struct {
    // Existing fields omitted.
    OwnerRefConfigMap *corev1.TypedLocalObjectReference `json:"ownerRefConfigMap,omitempty"`
}

type RestoreStatus struct {
    // Existing fields omitted.
    OwnerRefsRelinked int `json:"ownerRefsRelinked,omitempty"`
}
```

`OwnerRefsRelinked` counts successfully patched **children**, rather than individual entries in their ownerReferences arrays. Increment once for a child whose PATCH is acknowledged successful, regardless of its reference count or retry count. If every incoming reference is already linked or omitted, submit no PATCH and leave the counter unchanged. A retry GET that confirms linking after a lost PATCH response also leaves the counter unchanged. It is a diagnostic counter, not a durable per-child completion ledger. Relinking warnings and errors use existing restore reporting; there is no pending queue in Restore status.

The data lifecycle is: register destination identities and queue original child requests, resolve parent identities, GET/merge/PATCH with retries, then retain only the ordinary results and diagnostics. Internal state can be released after the relinking stage has reported its outcomes.

---

## Detailed Restore Pipeline Execution

### Synchronous Restoration: Create and Register UIDs

During restore validation, load and validate the selected configuration once and compute the effective child allowlist. Create relinking state only if eligible inclusions remain. A dormant restore passes no relinking state into the item loop, retains no extra metadata for relinking, and skips UID registration and the relinking stage. Configuration warnings still enter ordinary restore reporting.

When active, in `restoreItem()`:

1. Retain `itemFromBackup` unchanged and copy its original UID and ownerReferences before invoking `resetMetadataAndStatus()`.
2. Execute existing restore item actions and ResourceModifiers on `obj`.
3. Immediately after a successful `resourceClient.Create(obj)`, register `uidMap[backupUID]` with the created object's live identity, whether or not its GroupKind is allowlisted as a child. If the newly created child has backup ownerReferences and is eligible under the [effective relinking allowlist](#effective-scope-evaluation), enqueue an `OwnerPatchRequest` containing the target child identity, created child UID, destination namespace, and original backup ownerReferences. Register before status updates, managedFields patches, or hooks that might exit early.
4. Capture destination namespace from the successful Create response or observed target object before metadata reset. Store it in `UIDMappingRecord` and, for queued children, `OwnerPatchRequest`. Do not infer it from backup metadata or plugin input. Keep RESTMapper discovery for served-version compatibility; ownership namespace validation requires no scope discovery or rediscovery.
5. As soon as an existing target is observed, record its identity before metadata reset, content comparison, or resource-policy handling. Include differing objects skipped under unset or `none` policy, as well as update, ServiceAccount merge, and equal-skip paths. Preserve the original live UID without requiring an extra object copy. Registration never queues ownerReference patches against existing objects and does not change skip warnings or content-restoration behavior.
6. Namespaces bypass the normal item restore path. In both the normal namespace ensure path and the path used for additional items, retain the server Namespace returned by GET or Create. Register backup-to-live UID mappings for newly created or existing Namespaces independently of child selection, content equality, and resource policy, provided archive metadata supplies the source identity. For newly created, selected Namespace children with original backup ownerReferences, enqueue the destination name, empty namespace, created UID, and original references. Read source metadata from the archive because `getNamespace()` strips UID and ownerReferences. Capture a created Namespace's identity from the Create response, never a later GET that might observe a replacement. Deduplicate registration and enqueueing for repeated ensures of the same source/destination pair.

Pre-existing Namespaces are never queued, including under `existingResourcePolicy: update`, following the ordinary existing-resource rule. Implicitly created Namespaces for selected or additional items follow the same child allowlist, even when Namespace resources were not explicitly selected. Synthesized Namespaces without archive metadata have no original ownership to reconstruct. Registration failures for newly created, selected Namespace children are restore errors; parent-only registration failures remain warnings.

### OwnerReference Relinking Stage

When relinking state is active, `RestoreController` invokes `ApplyOwnerRefRelinking()` immediately after synchronous `RestoreWithResolvers` completes, before publishing the results and committing the phase that leads to async waiting or finalization. A stage-local timeout or child failure is returned through the normal warning/error result path, so it does not bypass the remaining restore lifecycle.

1. **Finish UID Registration:** Complete all synchronous registration, then treat the map as read-only. This is a lifecycle boundary, not a separate Restore phase, a required map copy, or a persistence operation.
2. **Resolve Queued References:** For each queued child, look up each backup parent UID in the completed map and validate GroupKind, name, ownership namespace compatibility, and a destination-served API version using the captured records. Omit invalid, missing, or excluded owners with warnings. Perform no parent GETs or separate parent UID refresh. If no original references resolve, submit no child patch.
3. **GET, Merge, and PATCH:** GET the live child, compare its UID with `RestoredUID`, merge its live references with the resolved references in memory, and PATCH the resulting array with the live resourceVersion. “Merge” is the local calculation; “PATCH” is the API write. Preserve live controller precedence and the defined replacement-child policy. If no reference requires addition or UID replacement, complete that child without a PATCH or counter increment; only omissions and duplicates produce merge warnings.
4. **Retry Within Bounds:** Retry conflicts and transient API failures in place. Every retry starts with a fresh child GET and recomputes the merge, because a concurrent controller may have changed the child or a previous PATCH may have succeeded despite a lost response. Reuse resolved parent identities from the completed map. Treat all Forbidden responses as permanent failures; never weaken ownerReference flags automatically.
5. **Record Each Outcome:** Increment `OwnerRefsRelinked` once for an acknowledged successful child patch. Missing or invalid owner omissions remain warnings. Permanent child errors and exhausted retries become restore errors; continue other children while the stage budget permits.
6. **Account for Unfinished Work:** On stage deadline expiry, report an error for the interrupted eligible request and every remaining child with resolvable references that could not be attempted. Identify each affected child in diagnostics and include a summary count. Requests whose references all resolve to omissions remain warning-only. Do not silently treat unprocessed work as successful.
7. **Return Results:** Merge relinking outcomes with the synchronous restore results and use the existing results upload and status/phase commit path. The finalizer consumes the resulting normal restore state; it does not perform ownerReference work.

### Retry and Timeout Contract

All child GETs, PATCHes, conflict retries and backoff delays share one stage context derived from the restore context with the dedicated server setting `--owner-ref-relink-timeout` (default 10 minutes). The budget begins when the relinking stage starts, not when resource creation begins; it is shared across children and is never reset for a request or retry. An earlier parent deadline or cancellation still bounds the stage.

The flag must be positive; zero and negative values fail server startup. Omitting it uses an independent 10-minute default, even when `--resource-timeout` has been customized. The generic resource timeout retains its existing operation-level uses and does not determine the relinking budget. Operators can increase the stage budget for large queues, for example by adding `--owner-ref-relink-timeout=30m` to the Velero server arguments, without changing unrelated waits. This setting does not activate relinking: a valid ConfigMap with a nonempty effective child selection is still required. There is no per-restore timeout override, unlimited mode, or automatic queue-based sizing.

Use client-go `retry.DefaultBackoff`: **four total GET/merge/PATCH attempts per child**, with a 10 ms initial delay, factor 5, and jitter 0.1 (nominal delays 10 ms, 50 ms, and 250 ms, each with jitter). A GET failure consumes an attempt without PATCHing; a successful GET followed by a failed PATCH consumes that same attempt. Every later attempt starts with a fresh GET and merge. The policy is copied locally for each child and never mutates the shared client-go variable.

Retry HTTP 409 conflicts, 429 throttling, Kubernetes timeout/server-timeout errors, 500 internal errors, 503 service-unavailable errors, unexpected server failures, and recoverable transport failures (timeouts, resets/refusals, EOF, or lost HTTP/2 connections). Honor Kubernetes Retry-After hints as a minimum wait when greater than the normal backoff. Neither server hints nor local backoff may extend the shared stage deadline. Cancellation stops immediately; other errors, including 400, 401, 403, 404, and 422, stop that child's retries.

Reaching four attempts or the shared stage deadline ends retries and reports the unfinished request as a restore error. Continue other children while time remains. Use the existing client-go policy rather than introducing feature-specific retry flags, while keeping error classification aligned with the broader critical network-call resilience work.

A stage deadline means unfinished work is recorded as errors and the restore can proceed through its normal lifecycle. Failure to persist the resulting diagnostics or status is handled by existing restore behavior; this design does not introduce a second commit protocol or promise recovery from such failures. If the parent restore context is canceled or the process shuts down, stop API work rather than detaching retries; the process may be unable to publish final diagnostics or status.

### Results and Completion Contract

| Outcome | Restore reporting | Later behavior |
| :--- | :--- | :--- |
| A parent is missing from the UID map, excluded, invalid, or cannot be safely resolved | Warning for the omitted relationship; patch other valid references | Normal completion rules apply; omissions alone do not force failure. |
| Every incoming reference is already linked or omitted during merge | No PATCH or counter increment; merge warnings only for omissions and duplicates | Continue other children; already-linked references and omissions alone do not force failure. |
| Child patch succeeds | Increment successful child-patch count | Continue other children and normal restore processing. |
| Child operation fails permanently | Restore error with child identity and cause | Continue remaining work; carry the error through async waiting/finalization. |
| Child retries exhaust | Restore error with child identity and last failure | No deferred retry; normal error rules lead to `PartiallyFailed`. |
| Stage deadline interrupts or leaves eligible work unattempted | Errors identifying unfinished eligible children, plus a summary | Continue the existing restore lifecycle with errors. |
| Restore context is canceled or process exits | Stop calls and backoff; reporting is best effort within existing lifecycle behavior | No automatic reconstruction or replay of the in-memory work. |

Relinking errors must be included before selecting the existing next phase. For example, if async operations remain, use the existing partially-failed waiting path; otherwise use the existing partially-failed finalizing path. A later successful async operation must not clear those errors. The final phase can be `Completed` only when standard restore criteria permit it; any relinking error prevents it. Warnings and the successful-patch counter do not introduce extra completion conditions.

---

## OwnerReference Patch Mechanics

### Emitted OwnerReference API Version

For a reference Velero adds or replaces, the emitted reference must identify the resolved destination parent using an API version currently served by the destination cluster. Before choosing a version, validate that the backup reference's GroupKind and name match the parent's registered destination identity; a mismatch is omitted with a warning. Velero selects the emitted `apiVersion` for matching references using the following strict precedence:

1. **Live Reference Version:** Retain the live reference's `apiVersion` if destination discovery confirms it is currently served.
2. **Resolved Incoming Version:** Preserve the backed-up incoming `apiVersion` if destination discovery confirms it is currently served.
3. **Parent Destination Version:** Fall back to the served `apiVersion` recorded for the restored or eligible existing parent in the destination cluster.

For example, if a backup refers to `example.io/v1beta1` but the destination only serves `example.io/v1`, use the parent's destination-served `example.io/v1`; never blindly emit the removed backup version. If no destination-served version can be selected, omit the relationship with a warning.

*GroupKind* and *name* are never altered. Unrelated live references and matching live references with the resolved destination UID are preserved without modification, including their API versions. Already-linked references retain even an unserved live version, including when carried unchanged in a mixed PATCH; destination-served version selection applies only to additions and UID replacements.

### Merge and Retry Rules

- **Full Array Replacement:** Kubernetes merge patches replace the entire `ownerReferences` slice. Velero fetches live references, merges them in memory, and submits the unified array with the live `resourceVersion`.
- **Identity Matching:** Match incoming and live entries by `(Group, Kind, Name)`, ignoring the API version suffix.
- **Live Controller Precedence:** First preserve matching Same UID references unchanged, without evaluating their incoming controller flags. For references requiring addition or UID replacement, preserve an existing live controlling owner (`controller: true`). If a different incoming restored owner specifies `controller: true`, skip that incoming ownerReference entirely and log a warning identifying both owners. Check the incoming controller flag before applying matching-entry field precedence; if a matching live non-controlling reference exists, leave its UID, API version, and flags untouched. Continue merging other eligible references. A reference to the same controlling owner, matched by `(Group, Kind, Name)`, follows the normal merge rules. Skipping respects live ownership without introducing a non-controlling relationship whose garbage-collection and `blockOwnerDeletion` semantics might no longer be appropriate.
- **Forbidden:** Treat every 403 as a permanent child error and retain the requested flags. Do not strip `blockOwnerDeletion` or reinterpret a rejection by matching its message. Administrators must provide the required permissions or explicitly change their restore policy; the engine never weakens foreground-deletion semantics after an authorization failure.
- **Conflict Handling:** On HTTP 409 Conflict, re-fetch the live child, reassess replacement identity and controller precedence, re-merge references, and retry within the stage budget. If a different controller has claimed the child, skip the conflicting incoming reference. If no references still require addition or UID replacement, finish without another PATCH; only omissions and duplicates produce merge warnings.
- **Transient API Failures:** Retry 429, timeouts, and recoverable network failures in place with bounded backoff. A timeout or network reset can leave PATCH success uncertain, so re-read the child and re-merge rather than replaying a stale array. Retry exhaustion and stage timeout are restore errors. Every retry consumes the same attempt/time limits; no separate permission retry loop exists.

### Merge Field Precedence

Logical identity is `(Group, Kind, Name)`; the UID identifies a particular instance of that logical owner. Resolve the incoming UID before merging. Preserve unrelated live entries byte-for-byte, including their flags and API versions. After parent resolution and identity/scope validation, detect duplicate incoming logical identities, then preserve matching Same UID entries unchanged. Apply controller-conflict skipping to the remaining entries before merging their fields. The rules are:

| Field or condition | Result |
| :--- | :--- |
| No matching live reference | Add the resolved incoming reference with its destination UID and incoming flags. |
| Matching live reference, same resolved destination UID | Already linked: preserve the entire live ownerReference unchanged, including API version and nil or explicit flags. This reference requires no PATCH and produces no warning itself. |
| Matching live reference, different UID | Replace its UID with the resolved incoming destination UID. Use incoming flags, except preserve live `controller: true`; do not inherit blocking flags or explicit `controller: false` from the previous UID. |
| API version for an addition or UID replacement | Use the served live version first (when a matching live reference exists), then the served incoming version, then the registered destination parent version. |
| Different incoming controlling owner while a controller already exists in the merged array | Skip the incoming reference with a warning; preserve any matching live entry unchanged. |
| Repeated incoming logical identity | Keep the first resolved entry in backup order and warn for later duplicates. |

When no live controlling owner exists, the first added or replaced incoming reference whose merged `controller` value is `true` becomes controlling. Later incoming controlling references to different owners that require addition or UID replacement are skipped with warnings. Nil and explicit false are preserved according to the table. Repeated incoming identities still produce duplicate warnings, including when the first entry was already linked or omitted. Merge operates on copies and must be idempotent: a fresh GET after an uncertain PATCH response must not duplicate references or change precedence.

If every incoming reference is already linked or omitted, complete the child without PATCH or counter increment; only omissions and duplicates produce merge warnings. If at least one reference requires addition or UID replacement, PATCH the merged array and count the child once after acknowledged success, preserving already-linked entries unchanged. After a lost PATCH response, a fresh GET that shows all remaining relationships already linked completes successfully without another PATCH or counter increment. If changes are still required, continue normal bounded retries.

### Why blockOwnerDeletion Can Produce Forbidden

Kubernetes' built-in `OwnerReferencesPermissionEnforcement` admission controller can reject these patches without any custom webhook when Velero runs with restricted permissions.
Changing an existing child's ownerReferences requires delete permission on that child.
Setting a new `blockOwnerDeletion: true` also requires permission to update the referenced owner's `finalizers` subresource.
Patch permission on the child alone is therefore insufficient.
Velero's default installation binds its service account to `cluster-admin`, so these permission checks generally succeed and do not provide a security boundary against an untrusted backup.
Other admission policies can still reject a patch.
See the [admission controller documentation](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#ownerreferencespermissionenforcement), [implementation](https://github.com/kubernetes/kubernetes/blob/master/plugin/pkg/admission/gc/gc_admission.go), and [Security Considerations](#security-considerations).

A generic Forbidden response does not provide a stable, field-specific signal for automatically relaxing ownership flags. The initial implementation therefore has no automatic permission fallback: report the child error with its original cause and continue other children while the stage budget permits. Removing a blocking flag would also not remedy missing patch or child-delete permission.

### Failure Classification Matrix

| Condition | Classification | Behavior |
| :--- | :--- | :--- |
| Backup owner UID absent from the completed map, or parent excluded | Omission | Omit with warning; patch other resolved references. |
| Mismatched parent identity/namespace or no destination-served version | Invalid Reference | Omit with warning; do not retry the invalid relationship. |
| Child UID differs from RestoredUID | Replacement Child | Warn and continue against the replacement with its current resourceVersion. |
| Incoming controlling owner conflicts with the selected controller | Omission | Skip that incoming reference with a warning and preserve live references; PATCH other references requiring addition or UID replacement, or submit no PATCH if none require changes. |
| Child PATCH returns 409 Conflict | Transient Conflict | Back off, GET the current child, re-merge, and PATCH within attempt/time bounds. |
| Child GET/PATCH returns 429, timeout, 500/503, unexpected server failure, or recoverable network failure | Transient API Failure | Retry in place within attempt/time bounds; on exhaustion report a restore error. |
| Child GET/PATCH returns 400, 401, 403, 404, or 422 | Permanent Child Error | Report a restore error, stop this child's retries, and continue other requests. |
| Shared stage deadline expires | Unfinished Work | Stop API attempts; report errors for interrupted and unattempted children with resolvable work. |
| Parent context canceled | Cancellation | Stop calls and backoff; normal lifecycle reporting may be incomplete. |

There are no later parent-refresh or snapshot-storage failure classes. All parent identities come from synchronous UID registration; the consequences of later parent replacement are stated under [Open Issues and Limits](#open-issues-and-limits).

### Multiple Owners and Partial Resolution

Each entry in a child's original `ownerReferences` is resolved independently:

- If Parent A resolves successfully and Parent B was excluded or missing, Parent B is omitted with a warning. Add or replace Parent A if needed; if its live reference is already linked, preserve it without PATCH unless another reference requires changes.
- If transient patch failures exhaust the allowed attempts or stage budget, record a restore error for the child's unfinished patch. Keep other successful patches; no rollback or deferred replay is introduced.
- If no original references resolve, no patch is submitted and live references remain untouched.
- If references resolve but every incoming entry is already linked or omitted during merge, submit no patch and leave the successful-patch count unchanged; warn only for omissions and duplicates during merge. Mixed requests patch additions and UID replacements while preserving already-linked and unrelated live entries. Already-linked entries and omissions alone do not force `PartiallyFailed`.

### Replacement Child Policy

Velero queues a child only after successfully creating it and records the returned UID as `RestoredUID`. A controller, operator, or user may subsequently delete that child and recreate an object under the same `(GroupKind, Namespace, Name)` with a different UID. This can occur before the relinking stage or between retry attempts; it is a possible concurrent change, not an expected restore step.

The same API path then addresses a different object instance. Comparing the fetched UID with `RestoredUID` detects replacement since creation. The PATCH's live `resourceVersion` protects against changes after that GET; it does not establish that the fetched object is the instance Velero originally created.

For all eligible resource kinds, the policy allows relinking the replacement by logical identity. This is an explicit policy assumption: matching names do not prove that the replacement was intended to receive the restored ownership. `RestoredUID` makes the replacement observable through a warning:

1. Velero compares the fetched child's live UID against `RestoredUID`.
2. If the UIDs differ, Velero logs a warning identifying the expected and observed UIDs:
   ```text
    Relinking ownerReferences on replacement Machine default/worker-1:
    originally created UID A, current UID B.
   ```
3. Apply the normal merge rules to the replacement, including skipping incoming controlling references that conflict with its live controller. If at least one reference requires addition or UID replacement, PATCH using the replacement's current `resourceVersion`; acknowledged success increments `OwnerRefsRelinked`. If all incoming references are already linked or omitted, submit no PATCH and leave the counter unchanged; only omissions and duplicates produce merge warnings.

Resolved ownerReference UIDs identify parents and cannot replace the child's `RestoredUID`. These checks apply only during the current relinking stage; no child identity record is persisted for replay.

---

## State Lifetime and Restore Restart Behavior

### In-Memory State and Capacity

The UID map and child queue are allocated only when configuration produces a nonempty effective child allowlist, and exist only during synchronous restore execution. They are not written to ConfigMaps, Restore status, or backup archives.

Both are scoped to a single Restore's synchronous restore-controller reconciliation, not the controller's lifetime or the Restore object's full lifecycle. Once the relinking stage returns, its map and queue are no longer retained and become eligible for Go garbage collection. If reconciliation exits before relinking, its in-memory state is likewise discarded. Neither is retained for later async-operation waiting or finalization. Actual memory reclamation is managed by Go's garbage collector; it need not coincide with reconciliation returning.

When neither source is specified, dormant restores perform no relinking ConfigMap reads. When selected configuration yields an empty effective allowlist, they read only the selected sources. In either case, they allocate no relinking state, register no UIDs, and retain no additional ownerReferences for relinking. They incur no relinking memory cost proportional to restored objects.

While active, parent UID registration covers created objects and successfully observed existing identities, including differing skipped targets, independently of child selection, so the map can be much larger than the child queue. Memory usage scales with registered objects and queued ownerReferences. There is no compressed-queue size limit or inherited 10,000-pending-request cap. Large restores remain subject to normal process memory constraints and the shared stage deadline; timeout must produce diagnostics for unfinished work rather than silent truncation.

Scope-configuration ConfigMaps select eligible children; they are not work queues or checkpoints. This feature needs no snapshot ConfigMap naming, hashes, ownership labels, load/validation, replacement protocol, or garbage-collection logic.

### Restore Resumption Boundary

The restore controller starts synchronous processing only for an empty/New phase. A restart while the Restore is `InProgress` does not reconstruct its item loop, UID map, or child queue and resume from the interrupted point. Some resources may already have been patched, while others remain stripped; there is no automatic replay or rollback.

Once ordinary results and the next phase are durably committed, the existing async controllers and finalizer handle their normal phases. They carry relinking errors already recorded through to completion but do not retry patches. The feature adds no new recovery guarantees to those phases. See the [restore controller](https://github.com/velero-io/velero/blob/main/pkg/controller/restore_controller.go) and [finalizer controller](https://github.com/velero-io/velero/blob/main/pkg/controller/restore_finalizer_controller.go).

### Failure and Restart Cases

| Failure point | Consequence |
| :--- | :--- |
| Stage attempt limit or deadline reached while the process remains active | Record unfinished relinking as restore errors and continue normal restore processing. |
| Process exits during resource creation or relinking while phase is InProgress | In-memory state is lost; already-applied patches remain, and relinking does not resume automatically. |
| Diagnostics upload or next-phase status commit fails | Existing restore failure handling applies; the feature provides no separate checkpoint or guaranteed replay. |
| Process restarts during async waiting after normal results/status commit | Existing controllers continue their usual work; recorded relinking errors remain part of the outcome. |
| Finalization completes | Normal error criteria select Completed or PartiallyFailed; there is no ownerReference retry or snapshot cleanup. |

An administrator must inspect the normal restore diagnostics before deciding how to repair unresolved ownership or perform another restore. Starting a new restore is a separate operation; it is not a guaranteed replay of failed relinking because pre-existing children are not eligible for this feature's patch queue.

---

## Configuration and Scope Model

### ConfigMap Scope Schema

The child relinking allowlist is configured via a ConfigMap in the Velero namespace. Configuration “scope” means GroupKind selection, separate from the namespaced/cluster resource scope derived from observed target-object namespaces. The server baseline has no default: set `--owner-ref-configmap=<name>` to load one. When this flag is unset, Velero loads no baseline ConfigMap. Individual restores can override or augment scope via `Restore.Spec.OwnerRefConfigMap` (`--owner-ref-restore-configmap`). Configuration is loaded and evaluated once during validation of each restore; later ConfigMap changes apply to subsequent restores, not the running restore.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: velero-ownerref-config
  namespace: velero
data:
  inScope: |
    # Match an entire API group (omitting kind matches all kinds)
    - group: cluster.x-k8s.io
    # Match a specific GroupKind
    - group: controlplane.cluster.x-k8s.io
      kind: KubeadmControlPlane
    - group: bootstrap.cluster.x-k8s.io
      kind: KubeadmConfig
    - group: infrastructure.cluster.x-k8s.io
```

To use the example above as the server baseline, set `--owner-ref-configmap=velero-ownerref-config` on the Velero server. The name is only an example; applying the ConfigMap alone does not select it or activate relinking.

### Effective Scope Evaluation

Both `inScope` and `outOfScope` match target **child (dependent)** resources that hold `metadata.ownerReferences`, not the referenced parents.

A child is queued only if it was newly created by this restore, has original backup ownerReferences, and is included by the union of baseline/per-restore `inScope` after subtracting per-restore `outOfScope` and applying the built-in child deny list. Existing objects on update, merge, or skip paths are never queued. This eligibility rule is what “child matches scope” means; it does not mean merely having known namespaced or cluster scope.

```
[Baseline inScope]  ──┐
                      ├── Union ──► [Combined Inclusions] 
[Restore inScope]   ──┘                     │
                                            ▼
                                  Minus: [Restore outOfScope]
                                            │
                                            ▼
                                  Minus: [Built-in Denied Kinds]
                                         (Pod, ReplicaSet, RC)
                                            │
                                            ▼
                                  = Effective Child Scope
```

- **Inclusions (**`inScope`**):** Baseline and per-restore `inScope` entries are unioned.
- **Exclusions (**`outOfScope`**):** Per-restore `outOfScope` matches are subtracted. Exclusions always win over inclusions (including group-wide exclusions against exact-kind inclusions). Baseline ConfigMaps must not contain `outOfScope`.
- **Parents:** When relinking is active, parents do not need to be in the child allowlist to supply live UIDs. Register every newly created object's identity and successfully observed existing identities independently, including differing objects skipped under unset or `none` policy; an object may be both a relinking child and a parent of another child. The built-in deny list restricts child patching, not parent eligibility: a Pod can supply a parent UID for a selected PVC even though the Pod's own ownerReferences are not relinked.

### Configuration-Driven Activation and Precedence

| Configuration State | System Behavior |
| :--- | :--- |
| Server baseline flag unset, no per-restore ConfigMap selected | Dormant: no relinking ConfigMap reads, UID registration, child queue, or relinking stage. Legacy strip behavior is preserved without a configuration warning. |
| Explicitly selected valid baseline only, valid per-restore ConfigMap only, or both | Union `inScope`, subtract per-restore `outOfScope`, and apply child safety rules. Activate only if eligible inclusions remain. |
| Empty configuration, exclusions without inclusions, or all inclusions excluded | Dormant, even though a ConfigMap exists. No relinking UID map or child queue is allocated. |
| Explicit server baseline missing/unreadable | Report a warning and use an empty baseline; per-restore configuration can still activate relinking. Without eligible inclusions, remain dormant and retain the warning. |
| Readable baseline or per-restore configuration is invalid | Fail restore validation, even if exclusions would otherwise leave no eligible children. |
| Selected per-restore ConfigMap missing/unreadable | Fail restore validation; per-restore configuration is required when referenced. |

Emptiness is determined from configuration without discovery or a backup pre-scan. An exact-kind inclusion must survive exclusions and child safety rules. A group-wide inclusion remains potentially eligible unless the entire group is excluded; individual kind exclusions do not exhaust a group wildcard. Thus a nonempty allowlist activates registration even if a particular backup ultimately contains no matching children. Activation never expands the child allowlist automatically.

### Scope and Safety Boundaries

| Resource Class                                                                     | Configuration Rule                                                                       | Engine Relink Behavior                                                                                                                                                                                                                                                                 |
| :--------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Denied Workloads** (`core/Pod`, `apps/ReplicaSet`, `core/ReplicationController`) | Forbidden in `inScope` (validation error)                                                | **Always stripped.** Relinking disabled to preserve native controller selector adoption.                                                                                                                                                                                               |
| **Allowlisted Resources** (e.g., CAPI CRDs, `Deployment`, `StatefulSet`, `Job`, `Namespace`, `PersistentVolumeClaim`) | Included in baseline or per-restore `inScope`, not excluded | **Created stripped, then relinked** in the synchronous relinking stage. Only newly created children with original backup ownerReferences are queued. Pre-existing children are never queued. |
| **Unlisted or Excluded Resources**                                                 | Omitted from `inScope` or matched by `outOfScope`                                        | **Legacy strip behavior.** Created stripped, never queued for relinking. UIDs remain available for children.                                                                                                                                                                           |

### Namespace Ownership and Lifecycle

A concrete use case is a Capsule cluster-scoped `Tenant` owning its Namespaces; restoring the Tenant with a new UID requires relinking those Namespace references. Another Namespace can also be an owner, subject to the common [ownership-scope checks](#destination-namespace-provenance-and-ownership-validation). Merely residing in a namespace does not create an explicit ownerReference to it. See [Capsule's tenant model](https://clastix.io/faq/capsule/).

Select `group: ""`, `kind: Namespace` through the [ordinary child allowlist](#effective-scope-evaluation). For example:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: namespace-ownerrefs
  namespace: velero
data:
  inScope: |
    - group: ""
      kind: Namespace
```

A backed-up Namespace `team-a` can refer to a cluster-scoped Tenant `team-a` with UID `tenant-old`. If registration records the Tenant's destination UID as `tenant-new`, relinking patches the Namespace's reference to `tenant-new`, regardless of their creation order.

Namespaces bypass the normal item restore path. Both normal namespace ensures and those for additional items recover original identity and ownerReferences from the archive and capture the destination identity from the server response; see [synchronous registration](#synchronous-restoration-create-and-register-uids). A [synthesized Namespace](#terminology--glossary) has no backed-up ownership to recover. Child eligibility and parent registration follow the common rules in that section.

Live ownership and child replacement follow [merge field precedence](#merge-field-precedence) and the [replacement-child policy](#replacement-child-policy). Permissions follow [ownerReference admission requirements](#why-blockownerdeletion-can-produce-forbidden). Relinking leaves Namespace finalizers, spec, and status untouched.

Restored ownership can expose the Namespace and all its contents to cascading deletion, including when ownership is attached to a replacement Namespace. Operators make this lifecycle choice through the ordinary allowlist. See [Namespace deletion](https://kubernetes.io/docs/tasks/administer-cluster/namespaces/#deleting-a-namespace).

Namespace remapping affects the child's destination name. A renamed Namespace child can reference an unchanged cluster-scoped owner. References **to** a renamed Namespace remain omitted by the existing parent-name identity check; this feature does not rewrite parent names.

### PersistentVolumeClaim Ownership

Select `group: ""`, `kind: PersistentVolumeClaim` through the [ordinary child allowlist](#effective-scope-evaluation). The shipped baseline example leaves PVC selection disabled. Concrete use cases include KubeVirt DataVolume-owned disks and Tekton workspace PVCs. Child eligibility and owner resolution follow [synchronous registration](#synchronous-restoration-create-and-register-uids) and the [relinking stage](#ownerreference-relinking-stage).

Restoring ownership also restores deletion behavior: deleting an owner can garbage-collect its PVC and potentially delete the backing storage, depending on the reclaim policy.

Two Kubernetes lifecycle examples illustrate why Pod ownership is not categorically filtered:

- **StatefulSet retention:** `whenDeleted: Delete` uses StatefulSet ownership. With `whenScaled: Delete`, the controller assigns condemned Pods as owners of their PVCs before deleting the Pods. Such backed-up references are eligible for generic resolution. PVCs without backed-up ownership references, as normally expected under default `Retain`, receive no invented relationships. See [StatefulSet PVC retention](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#persistentvolumeclaim-retention).
- **Generic ephemeral volumes:** A Pod owns its generated PVC, and Kubernetes checks that ownership before using an existing PVC for the ephemeral volume. Omitting that relationship can prevent Pod startup. See [generic ephemeral volume ownership and naming](https://kubernetes.io/docs/concepts/storage/ephemeral-volumes/#persistentvolumeclaim-naming).

Metadata relinking does not establish controller lifecycle correctness. StatefulSet retention, generic ephemeral volume behavior, and storage deletion outcomes require real-cluster validation. Controller races and parent identity stability remain subject to [Open Issues and Limits](#open-issues-and-limits).

---

## Validation and Observability (CLI)

### Validation Rules

- Load and validate only explicitly selected configuration sources before deciding whether relinking is active. An unset server baseline flag causes no baseline lookup; a referenced per-restore ConfigMap must exist and be readable.
- Verify ConfigMap references point to the Velero namespace.
- Reject invalid YAML, unknown keys, binary data, or unsupported sections.
- Reject explicit denied workloads in `inScope`.
- Reject `outOfScope` in server baseline ConfigMaps.

### CLI Inspection

`velero restore describe` reads the successful child-patch count directly from `Restore.Status`. Detailed omissions, failures, retry exhaustion, and unattempted children appear in the normal restore warnings/errors and logs:

```text
OwnerReference Relinking:
  ConfigMap:           velero-ownerref-config
  Relinked Children:   48 items
```

---



## Operational Considerations: External Pause and Resume Procedure

### Why Controller Suspension May Be Needed

Because resources are created without ownerReferences and relinked only after synchronous restore finishes, active controllers running in the destination cluster may observe intermediate states:

```
[Backup State]            Parent P owns Child C

[Restore Step 1]          Child C created (ownerReferences stripped)
                          Parent P created (not yet linked to C)

[Controller Race Window]  Controller reconciles Parent P before relinking C.
                          Controller does not recognize C and provisions duplicate Child C'.

[Restore Step 2]          Relinking establishes P -> C. Duplicate C' remains!
```

Workloads vulnerable to this race require external controller suspension until restoration completes.

### Injecting Pauses with ResourceModifiers

Use Velero's existing ResourceModifier feature to inject pause annotations on root resources during creation:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: restore-controller-pauses
  namespace: velero
data:
  resource-modifiers.yaml: |
    version: v1
    resourceModifierRules:
      - conditions:
          groupResource: clusters.cluster.x-k8s.io
          namespaces:
            - source-workloads
        mergePatches:
          - patchData: |
              metadata:
                annotations:
                  cluster.x-k8s.io/paused: ""
```

Run restore specifying both modifiers and relinking scope:

```bash
velero restore create cluster-restore \
  --from-backup cluster-backup \
  --owner-ref-restore-configmap velero-ownerref-config \
  --resource-modifier-configmap restore-controller-pauses
```

### Operational Checklist for Administrators

1. **Pre-Restore:** Inventory pre-existing pauses. Configure GitOps to prevent automated reconcilers from stripping injected pause annotations during restore.
2. **Execute Restore:** Trigger restore with pause ResourceModifiers and ownerRef configuration.
3. **Inspect Results:** Check restore warnings/errors, the relinked-child count, and data movement status. Relink errors require inspection; there is no queued finalizer retry to wait for.
4. **Resume Controllers:** Once ownership and workload readiness are verified, manually unpause controllers:
   ```bash
    kubectl annotate clusters.cluster.x-k8s.io -n target-workloads prod-cluster cluster.x-k8s.io/paused-
   ```

---

## Security Considerations

Relinking runs with Velero's service-account permissions, not the Restore submitter's permissions on the affected resources.
The [default installation grants](https://github.com/velero-io/velero/blob/83c63702efa8961361320f53b6c0c8cb3330e289/pkg/install/resources.go#L126-L152) `cluster-admin`, so `OwnerReferencesPermissionEnforcement` generally permits the ownership changes described above.
This design adds no authorization check against the submitter's permissions on owners or children.

Operators who control the server configuration choose the baseline ConfigMap name.
Creating or modifying the baseline ConfigMap explicitly selected by `--owner-ref-configmap` can enable relinking for subsequent restores when eligible inclusions remain. An unselected ConfigMap, regardless of its name, is not loaded and cannot activate relinking by its existence alone.
Restore submitters can also select an existing per-restore ConfigMap that Velero can read; the engine does not separately check the submitter's permission to read or modify it.
Per-restore inclusions can expand the baseline, so the baseline is not an enforced maximum scope.
Configuration is loaded once per restore; changes affect subsequent evaluations.

An untrusted backup can fabricate a parent entry matching an existing destination object's GroupKind, name, and target namespace, then reference its backup UID from a newly created, selected child.
Parent registration can resolve that reference to the existing live UID even when the parent differs from the backup and its content is skipped.
Identity and namespace checks establish structural consistency, not authenticity of the backed-up relationship.
The child allowlist does not restrict which registered objects can supply parent UIDs.
Unwanted ownership can expose children to cascading deletion, including Namespace contents or PVC-backed storage where those children are selected.
An accepted `blockOwnerDeletion: true` reference can also obstruct an existing owner's foreground deletion while a blocking dependent remains; see [foreground deletion](https://kubernetes.io/docs/concepts/architecture/garbage-collection/#foreground-deletion).

The design assumes trusted restore operators, scope configuration, and backup inputs.
Administrators must protect Restore submission and backup/configuration selection, writes to relinking ConfigMaps, and backup storage and storage-location configuration.
Delegating restores to less-trusted users requires additional restrictions, such as admission policies limiting selectable backups and ConfigMaps or permitted ownership relationships, and appropriately restricted Velero service-account permissions.
Child selection, child denial, and identity checks do not establish tenant isolation or authenticate ownership.

---

## Compatibility and Relationship to Prior Research

### Compatibility

- Relinking is configuration-driven and requires explicit selection through the server baseline flag and/or a per-restore ConfigMap reference. With neither specified, installations retain legacy behavior without relinking ConfigMap reads, UID registration, or configuration warnings. Valid selected configuration with an empty effective allowlist is also dormant.
- Backups created by older Velero versions remain fully compatible without modification.

### Key Distinctions from Prior Proposal

The earlier [proposal](https://github.com/velero-io/velero/pull/10556) attempted to bundle three distinct features: ownerReference relinking, automated controller pause/unpause orchestration, and spec-level UID rewriting. This design isolates and refines the core relinking engine:

1. **Decoupled Controller Pause Orchestration:** Automated pause injection and unpause tracking are deferred. Operational pauses are handled via existing ResourceModifiers and manual runbooks, avoiding complex root-dependency tracking.
2. **Omission of Spec/Status Rewriting:** Rewriting UIDs embedded inside `.spec` or `.status` is excluded. That capability serves different use cases and requires dedicated schemas and safety boundaries.
3. **One Relinking Stage:** Resolve and patch after synchronous resource restoration using bounded in-place retries. Restore warnings/errors and the successful child-patch count are the only retained results; unfinished work is reported through the normal restore error path.
4. **Configuration Only:** ConfigMaps select the child allowlist. Durable patch storage, pending status fields, snapshot ownership/cleanup, and finalizer relinking are excluded.

---

## Alternatives Considered

- **Backup-Side Dependency Graph:** Not selected. Existing backup ownerReferences and restore-side identity registration are sufficient; an archive-side graph would add format and version coupling.
- **Global Topological Sorting:** Not selected. Delaying relinking until synchronous registration completes preserves existing resource priorities without requiring parents to be created before children.
- **Durable Finalizer Relinking Pass:** Dropped for this draft's assumed decision. Transient failures are handled by bounded retries at the operation site, and async volume movement alone establishes no need for another ownership pass. Additional snapshot storage and replay complexity would not make an interrupted InProgress restore resumable.
- **Durable Queue Sharding or Alternative Snapshot Storage:** Unnecessary for this design because failed requests become ordinary restore errors instead of durable work. There is no pending queue to fit into one or more ConfigMaps.
- **Unbounded Retries:** Not selected. A finite per-child attempt limit and shared stage deadline bound restore latency and make unfinished work visible through errors.

---

## Open Issues and Limits

- **Live Controller Interference:** Controllers can create duplicate dependents before relinking; see [controller suspension](#why-controller-suspension-may-be-needed).
- **Parent Identity Stability:** Parent deletion/recreation after registration can leave stale owner UIDs; parent stability during restore remains an operational assumption. See [internal restore state](#internal-restore-state).
- **Partial Results and Crash Boundary:** Successful patches remain applied after interruption or other child failures; there is no rollback or automatic replay. See [restart behavior](#state-lifetime-and-restore-restart-behavior).
- **Scale and Shared Deadline:** Large queues can exhaust the shared budget; narrow the allowlist or increase the [stage timeout](#retry-and-timeout-contract).
- **Namespace Lifecycle:** Restored Namespace ownership can expose all its contents to cascading deletion; see [Namespace lifecycle](#namespace-ownership-and-lifecycle).
- **PVC Lifecycle Validation:** StatefulSet retention, generic ephemeral volume behavior, and storage deletion outcomes require real-cluster validation; see [PVC ownership](#persistentvolumeclaim-ownership).
- **Job Lifecycle Validation:** Relinking does not restore execution progress or CronJob status; scheduling, operator reconciliation, duplicate execution, and dependent-storage deletion require real-cluster validation. See [relinking stage](#ownerreference-relinking-stage).
- **Retry Policy Integration:** Future shared-policy changes should align with [#10754](https://github.com/velero-io/velero/issues/10754); see the current [retry contract](#retry-and-timeout-contract). Broader API and object-store resilience remains separate.
- **UID-Bearing Spec References:** UIDs embedded in spec/status remain unchanged; see [Non-Goals](#non-goals).
