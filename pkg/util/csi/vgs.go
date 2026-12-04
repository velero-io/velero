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

	"github.com/cockroachdb/errors"
	volumegroupsnapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumegroupsnapshot/v1"
	snapshotv1 "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	corev1api "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	velerov1 "github.com/velero-io/velero/pkg/apis/velero/v1"
)

// VolumeGroupSnapshot (VGS) API access.
//
// Different clusters serve different versions of the VGS API (e.g. OCP 5.0
// serves groupsnapshot.storage.k8s.io/v1, OCP 4.22 serves v1beta2), so the
// version cannot be hardcoded. Rather than a typed controller-runtime client
// (which sends the GVK of the Go type and can't negotiate), these helpers do
// all VGS I/O with *unstructured.Unstructured on the existing crClient: the
// object's GVK is stamped to the served version and controller-runtime routes
// it via its RESTMapper. Objects are converted to/from the canonical v1 typed
// structs, whose field layout is identical across v1beta1/v1beta2/v1 for
// everything Velero reads or writes.
const (
	// VGSGroup is the VolumeGroupSnapshot API group.
	VGSGroup = "groupsnapshot.storage.k8s.io"

	kindVGS            = "VolumeGroupSnapshot"
	kindVGSList        = "VolumeGroupSnapshotList"
	kindVGSClass       = "VolumeGroupSnapshotClass"
	kindVGSClassList   = "VolumeGroupSnapshotClassList"
	kindVGSContent     = "VolumeGroupSnapshotContent"
	kindVGSContentList = "VolumeGroupSnapshotContentList"

	// vgsContentBoundProtectionFinalizer is the finalizer the external-snapshotter
	// common controller adds to a VolumeGroupSnapshotContent once a VolumeGroupSnapshot
	// is actually bound to it (Spec.VolumeGroupSnapshotRef.UID set). The common
	// controller's own add-finalizer step early-returns for any content whose ref
	// has no UID yet, treating it as "waiting to be bound" — which a static content
	// with a deliberately dangling ref (no real VolumeGroupSnapshot behind it, as
	// here) never will be. Without this finalizer, deleting the content removes it
	// from the API server immediately instead of setting DeletionTimestamp, so the
	// sidecar never gets a live object to act on and the real CSI
	// DeleteVolumeGroupSnapshot call never happens. Velero sets it explicitly for
	// exactly this reason (verified against external-snapshotter v8.6.0 source).
	// The sidecar removes it itself once the real delete succeeds.
	vgsContentBoundProtectionFinalizer = "groupsnapshot.storage.kubernetes.io/volumegroupsnapshotcontent-bound-protection"
)

// vgsPreferredVersions lists the VGS API versions Velero supports, most
// preferred first.
var vgsPreferredVersions = []string{"v1", "v1beta2", "v1beta1"}

// ErrVGSAPINotAvailable is returned when the cluster serves no VolumeGroupSnapshot
// API version. Callers that only clean up VGS resources can treat it as a no-op.
var ErrVGSAPINotAvailable = errors.New("VolumeGroupSnapshot API is not available in the cluster")

// ResolveVGSGroupVersion returns the highest-preference VolumeGroupSnapshot
// GroupVersion served by the cluster (v1 > v1beta2 > v1beta1), using the
// client's RESTMapper. Returns ErrVGSAPINotAvailable if none is served.
func ResolveVGSGroupVersion(mapper meta.RESTMapper) (schema.GroupVersion, error) {
	mappings, err := mapper.RESTMappings(schema.GroupKind{Group: VGSGroup, Kind: kindVGS})
	if err != nil {
		if meta.IsNoMatchError(err) {
			return schema.GroupVersion{}, ErrVGSAPINotAvailable
		}
		return schema.GroupVersion{}, errors.Wrap(err, "failed to get REST mappings for VolumeGroupSnapshot")
	}
	if len(mappings) == 0 {
		return schema.GroupVersion{}, ErrVGSAPINotAvailable
	}

	served := map[string]bool{}
	for _, m := range mappings {
		served[m.GroupVersionKind.Version] = true
	}
	for _, v := range vgsPreferredVersions {
		if served[v] {
			return schema.GroupVersion{Group: VGSGroup, Version: v}, nil
		}
	}

	versions := make([]string, 0, len(served))
	for v := range served {
		versions = append(versions, v)
	}
	return schema.GroupVersion{}, errors.Errorf(
		"cluster serves VolumeGroupSnapshot but no version Velero supports (served: %v, supported: %v)",
		versions, vgsPreferredVersions)
}

func toUnstructured(obj client.Object, gvk schema.GroupVersionKind) (*unstructured.Unstructured, error) {
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return nil, errors.Wrap(err, "failed to convert object to unstructured")
	}
	u := &unstructured.Unstructured{Object: m}
	u.SetGroupVersionKind(gvk)
	return u, nil
}

func fromUnstructured(u *unstructured.Unstructured, out any) error {
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, out); err != nil {
		return errors.Wrap(err, "failed to convert unstructured to typed object")
	}
	return nil
}

// ---- VolumeGroupSnapshotClass (cluster-scoped) ----

// ListVGSClasses lists all VolumeGroupSnapshotClasses served by the cluster.
func ListVGSClasses(ctx context.Context, c client.Client) (*volumegroupsnapshotv1.VolumeGroupSnapshotClassList, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	ul := &unstructured.UnstructuredList{}
	ul.SetGroupVersionKind(gv.WithKind(kindVGSClassList))
	if err := c.List(ctx, ul); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshotClassList{}
	for i := range ul.Items {
		item := volumegroupsnapshotv1.VolumeGroupSnapshotClass{}
		if err := fromUnstructured(&ul.Items[i], &item); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// ---- VolumeGroupSnapshot (namespaced) ----

// CreateVGS creates a VolumeGroupSnapshot and returns the created object.
func CreateVGS(ctx context.Context, c client.Client, vgs *volumegroupsnapshotv1.VolumeGroupSnapshot) (*volumegroupsnapshotv1.VolumeGroupSnapshot, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	u, err := toUnstructured(vgs, gv.WithKind(kindVGS))
	if err != nil {
		return nil, err
	}
	if err := c.Create(ctx, u); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshot{}
	if err := fromUnstructured(u, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetVGS fetches a VolumeGroupSnapshot by namespace/name.
func GetVGS(ctx context.Context, c client.Client, namespace, name string) (*volumegroupsnapshotv1.VolumeGroupSnapshot, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gv.WithKind(kindVGS))
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, u); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshot{}
	if err := fromUnstructured(u, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListVGS lists VolumeGroupSnapshots in a namespace matching the given labels.
func ListVGS(ctx context.Context, c client.Client, namespace string, matchLabels map[string]string) (*volumegroupsnapshotv1.VolumeGroupSnapshotList, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	ul := &unstructured.UnstructuredList{}
	ul.SetGroupVersionKind(gv.WithKind(kindVGSList))
	opts := []client.ListOption{client.InNamespace(namespace)}
	if len(matchLabels) > 0 {
		opts = append(opts, client.MatchingLabels(matchLabels))
	}
	if err := c.List(ctx, ul, opts...); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshotList{}
	for i := range ul.Items {
		item := volumegroupsnapshotv1.VolumeGroupSnapshot{}
		if err := fromUnstructured(&ul.Items[i], &item); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// DeleteVGS deletes a VolumeGroupSnapshot by namespace/name.
func DeleteVGS(ctx context.Context, c client.Client, namespace, name string) error {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gv.WithKind(kindVGS))
	u.SetNamespace(namespace)
	u.SetName(name)
	return c.Delete(ctx, u)
}

// ---- VolumeGroupSnapshotContent (cluster-scoped) ----

// CreateVGSC creates a VolumeGroupSnapshotContent and returns the created object.
func CreateVGSC(ctx context.Context, c client.Client, vgsc *volumegroupsnapshotv1.VolumeGroupSnapshotContent) (*volumegroupsnapshotv1.VolumeGroupSnapshotContent, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	u, err := toUnstructured(vgsc, gv.WithKind(kindVGSContent))
	if err != nil {
		return nil, err
	}
	if err := c.Create(ctx, u); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
	if err := fromUnstructured(u, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetVGSC fetches a VolumeGroupSnapshotContent by name.
func GetVGSC(ctx context.Context, c client.Client, name string) (*volumegroupsnapshotv1.VolumeGroupSnapshotContent, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gv.WithKind(kindVGSContent))
	if err := c.Get(ctx, client.ObjectKey{Name: name}, u); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
	if err := fromUnstructured(u, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListVGSC lists VolumeGroupSnapshotContents matching the given labels.
func ListVGSC(ctx context.Context, c client.Client, matchLabels map[string]string) (*volumegroupsnapshotv1.VolumeGroupSnapshotContentList, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	ul := &unstructured.UnstructuredList{}
	ul.SetGroupVersionKind(gv.WithKind(kindVGSContentList))
	var opts []client.ListOption
	if len(matchLabels) > 0 {
		opts = append(opts, client.MatchingLabels(matchLabels))
	}
	if err := c.List(ctx, ul, opts...); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshotContentList{}
	for i := range ul.Items {
		item := volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
		if err := fromUnstructured(&ul.Items[i], &item); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// UpdateVGSC updates a VolumeGroupSnapshotContent (spec/metadata).
func UpdateVGSC(ctx context.Context, c client.Client, vgsc *volumegroupsnapshotv1.VolumeGroupSnapshotContent) (*volumegroupsnapshotv1.VolumeGroupSnapshotContent, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	u, err := toUnstructured(vgsc, gv.WithKind(kindVGSContent))
	if err != nil {
		return nil, err
	}
	if err := c.Update(ctx, u); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
	if err := fromUnstructured(u, out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateVGSCStatus updates the status subresource of a VolumeGroupSnapshotContent.
func UpdateVGSCStatus(ctx context.Context, c client.Client, vgsc *volumegroupsnapshotv1.VolumeGroupSnapshotContent) (*volumegroupsnapshotv1.VolumeGroupSnapshotContent, error) {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return nil, err
	}
	u, err := toUnstructured(vgsc, gv.WithKind(kindVGSContent))
	if err != nil {
		return nil, err
	}
	if err := c.Status().Update(ctx, u); err != nil {
		return nil, err
	}
	out := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{}
	if err := fromUnstructured(u, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteVGSC deletes a VolumeGroupSnapshotContent by name.
func DeleteVGSC(ctx context.Context, c client.Client, name string) error {
	gv, err := ResolveVGSGroupVersion(c.RESTMapper())
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gv.WithKind(kindVGSContent))
	u.SetName(name)
	return c.Delete(ctx, u)
}

// EnsureStaticVGSCForHandle ensures a static VolumeGroupSnapshotContent named
// name exists for groupSnapshotHandle, creating it with the given deletion
// policy, labels and VolumeGroupSnapshotRef if needed, and adds
// snapshotHandle to its member handle list when non-empty. The group
// snapshotter deletion secrets are resolved from the live
// VolumeGroupSnapshotClass for driver. The content status is populated with
// the group handle so that the CSI snapshotter sidecar can act on the
// content without waiting for a driver status sync.
func EnsureStaticVGSCForHandle(
	ctx context.Context,
	c client.Client,
	log logrus.FieldLogger,
	name, driver, groupSnapshotHandle, snapshotHandle string,
	policy snapshotv1.DeletionPolicy,
	labels map[string]string,
	ref corev1api.ObjectReference,
) error {
	existing, err := GetVGSC(ctx, c, name)
	if err == nil {
		// The stub may already exist from a previous restore item whose status
		// write failed (only warned about below): ensure the status now —
		// writing the same handle and readyToUse is idempotent — so a stub is
		// never left permanently without readyToUse for the sidecar to keep
		// revalidating.
		if err := setStaticVGSCStatus(ctx, c, name, groupSnapshotHandle); err != nil {
			log.WithError(err).Warnf("Static VGSC %s exists but its status could not be set", name)
		}
		return AddSnapshotHandleToVGSC(ctx, c, log, existing, snapshotHandle)
	}
	if !apierrors.IsNotFound(err) {
		return errors.Wrapf(err, "failed to check for existing VGSC %s", name)
	}

	handles := []string{}
	if snapshotHandle != "" {
		handles = append(handles, snapshotHandle)
	}
	vgsClasses, err := ListVGSClasses(ctx, c)
	if err != nil {
		log.WithError(err).Warn("Failed to list VolumeGroupSnapshotClasses for group snapshot deletion secrets")
		vgsClasses = nil
	}
	created, err := CreateStaticVGSCForHandles(ctx, c, log, name, driver, groupSnapshotHandle, handles, policy, labels, ref, nil, vgsClasses, false)
	if err != nil {
		return err
	}
	// The restore stub carries no class, so the sidecar's validation cannot
	// authenticate and must not gate this content's usability: status is set
	// directly, forcing readyToUse so the sidecar leaves the long-lived stub
	// alone. A failure here does not risk losing the only record of this
	// handle the way it would on the release path — the stub is reconciled
	// independently of this call — so it is logged and tolerated rather than
	// failing the restore item.
	if err := setStaticVGSCStatus(ctx, c, name, groupSnapshotHandle); err != nil {
		log.WithError(err).Warnf("Static VGSC %s created but its status could not be set", name)
	}
	if !created {
		// Another item created the content between the Get and Create.
		// Re-fetch and add this handle.
		raceVGSC, getErr := GetVGSC(ctx, c, name)
		if getErr != nil {
			return errors.Wrapf(getErr, "failed to get VGSC %s after race", name)
		}
		return AddSnapshotHandleToVGSC(ctx, c, log, raceVGSC, snapshotHandle)
	}
	return nil
}

// CreateStaticVGSCForHandles creates a static VolumeGroupSnapshotContent
// named name for groupSnapshotHandle carrying the complete list of member
// snapshotHandles, the given deletion policy, labels and
// VolumeGroupSnapshotRef. The content is created once, complete: the CSI
// CRDs mark source, deletionPolicy and volumeGroupSnapshotRef immutable, and
// groupSnapshotHandles is additionally required to carry both the group
// handle and the member handle list, so an incomplete content can never be
// completed afterwards. Callers must therefore know the full member list
// before calling this. If the content already exists it is left untouched
// and created is false, which makes the create idempotent for retries. The
// group snapshotter deletion secrets for driver are resolved from backup (nil
// for callers with no backup in scope, e.g. the restore stub path) and
// vgsClasses, which the caller resolves once (via ListVGSClasses) and shares
// across every content it creates in one operation, rather than this
// function re-listing identical cluster-wide data per call. No status is
// written here: with setClassName true (the release path) the sidecar's own
// validation promotes the handle and readyToUse and the caller waits for
// that; with setClassName false (the restore stub) the caller sets status
// itself via setStaticVGSCStatus.
func CreateStaticVGSCForHandles(
	ctx context.Context,
	c client.Client,
	log logrus.FieldLogger,
	name, driver, groupSnapshotHandle string,
	snapshotHandles []string,
	policy snapshotv1.DeletionPolicy,
	labels map[string]string,
	ref corev1api.ObjectReference,
	backup *velerov1.Backup,
	vgsClasses *volumegroupsnapshotv1.VolumeGroupSnapshotClassList,
	setClassName bool,
) (created bool, err error) {
	log.Infof("Creating static VGSC %s for VolumeGroupSnapshotHandle %s with %d member snapshot handles",
		name, groupSnapshotHandle, len(snapshotHandles))

	// volumeSnapshotHandles is a required field of groupSnapshotHandles, so
	// the list is always initialized even when no member handle is known.
	handles := make([]string, 0, len(snapshotHandles))
	handles = append(handles, snapshotHandles...)

	// The sidecar's first sync of a pre-provisioned content (GroupSnapshotHandles
	// set) calls GetVolumeGroupSnapshot to validate it before anything else can
	// happen, including the later delete. That call resolves credentials solely
	// through VolumeGroupSnapshotClassName and the class's
	// "csi.storage.k8s.io/group-snapshotter-get-secret-name"/"-namespace"
	// parameters — there is no annotation-based fallback the way the later
	// delete has (verified against external-snapshotter v8.6.0 source).
	//
	// When setClassName is true (the backup-deletion release path), the resolved
	// class is recorded in Spec.VolumeGroupSnapshotClassName so that validation
	// call can authenticate. No status is written by this function in that case:
	// the sidecar's own successful validation promotes the group handle and
	// readyToUse into status, and the caller waits for that before deleting the
	// content. Leaving status to the sidecar makes it the single writer — an
	// earlier revision of this flow wrote status itself and raced the sidecar's
	// error-handling path (updateGroupSnapshotContentErrorStatusWithEvent decides
	// patch-vs-replace from a stale pre-RPC copy of the object), which could wipe
	// the handle on drivers whose GetVolumeGroupSnapshot fails. With no Velero
	// status write there is nothing to race: on a driver whose validation fails
	// (missing get-secret class parameters, or a driver bug), the caller's
	// readyToUse wait times out and the release fails loudly instead of leaking.
	//
	// When setClassName is false (the long-lived restore stub), the class stays
	// unset and the caller sets status itself via setStaticVGSCStatus: a stub
	// content exists so restored CSI objects have a consistent group to bind
	// against, it carries no get-secret credentials, and it must not depend on
	// driver validation succeeding — forced readyToUse makes the sidecar leave
	// it alone. The deletion-secret annotations set below are used by the real
	// delete either way: it reads credentials from them exclusively, never from
	// the class.
	class := resolveVGSClass(backup, vgsClasses, driver, log)

	vgsc := &volumegroupsnapshotv1.VolumeGroupSnapshotContent{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Labels:      labels,
			Annotations: groupSnapshotDeletionSecrets(class),
			// The common controller never adds its own bound-protection
			// finalizer to this content, since VolumeGroupSnapshotRef is
			// deliberately left pointing at a VolumeGroupSnapshot that does
			// not exist (see the constant's doc comment). Without it,
			// deleting this content removes it immediately instead of
			// giving the sidecar a live object to process the real delete
			// against.
			Finalizers: []string{vgsContentBoundProtectionFinalizer},
		},
		Spec: volumegroupsnapshotv1.VolumeGroupSnapshotContentSpec{
			DeletionPolicy: policy,
			Driver:         driver,
			Source: volumegroupsnapshotv1.VolumeGroupSnapshotContentSource{
				GroupSnapshotHandles: &volumegroupsnapshotv1.GroupSnapshotHandles{
					VolumeGroupSnapshotHandle: groupSnapshotHandle,
					VolumeSnapshotHandles:     handles,
				},
			},
			VolumeGroupSnapshotRef: ref,
		},
	}
	if setClassName && class != nil {
		vgsc.Spec.VolumeGroupSnapshotClassName = &class.Name
	}

	created = true
	if _, err := CreateVGSC(ctx, c, vgsc); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return false, errors.Wrapf(err, "failed to create static VGSC %s", name)
		}
		// Either a genuine race with another item building the same
		// deterministically-named content, or a previous release attempt
		// that failed later and is now being retried. Both cases are safe:
		// the name is derived from the same group snapshot handle, so the
		// existing content carries the same handles the caller would have
		// written.
		log.Infof("Static VGSC %s already exists", name)
		created = false
	}

	return created, nil
}

// setStaticVGSCStatus writes groupSnapshotHandle and readyToUse=true into the
// status of the static content name. It is used only by the long-lived restore
// stub (EnsureStaticVGSCForHandle), whose content carries no class and must not
// depend on the sidecar validating it — see CreateStaticVGSCForHandles. The
// short-lived content the backup-deletion release path creates deliberately
// leaves status to the sidecar instead and waits for it.
func setStaticVGSCStatus(
	ctx context.Context,
	c client.Client,
	name, groupSnapshotHandle string,
) error {
	readyToUse := true
	// Re-fetch inside the retry to pick up the latest resourceVersion and
	// avoid conflicts with the CSI controller. This is always a separate
	// call from the content's Create — Kubernetes does not persist an
	// initial status included in a Create request for a status-subresource
	// resource — so the status can only ever be set here, after creation.
	if err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		createdVGSC, err := GetVGSC(ctx, c, name)
		if err != nil {
			return err
		}
		if createdVGSC.Status == nil {
			createdVGSC.Status = &volumegroupsnapshotv1.VolumeGroupSnapshotContentStatus{}
		}
		createdVGSC.Status.VolumeGroupSnapshotHandle = &groupSnapshotHandle
		createdVGSC.Status.ReadyToUse = &readyToUse
		_, err = UpdateVGSCStatus(ctx, c, createdVGSC)
		return err
	}); err != nil {
		return errors.Wrapf(err, "failed to set static VGSC %s status", name)
	}
	return nil
}

// AddSnapshotHandleToVGSC adds a snapshot handle to an existing static
// VolumeGroupSnapshotContent if not already present, so that items sharing a
// group snapshot accumulate their handles on the same content.
func AddSnapshotHandleToVGSC(
	ctx context.Context,
	c client.Client,
	log logrus.FieldLogger,
	vgsc *volumegroupsnapshotv1.VolumeGroupSnapshotContent,
	snapshotHandle string,
) error {
	if snapshotHandle == "" {
		return nil
	}
	if vgsc.Spec.Source.GroupSnapshotHandles != nil {
		for _, handle := range vgsc.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles {
			if handle == snapshotHandle {
				return nil
			}
		}
	}

	// Add the snapshot handle to the list. Re-fetch inside the retry to pick
	// up the latest resourceVersion and avoid conflicts with concurrent
	// items.
	if err := retry.RetryOnConflict(retry.DefaultBackoff, func() error {
		latest, err := GetVGSC(ctx, c, vgsc.Name)
		if err != nil {
			return err
		}

		if latest.Spec.Source.GroupSnapshotHandles == nil {
			latest.Spec.Source.GroupSnapshotHandles = &volumegroupsnapshotv1.GroupSnapshotHandles{}
		}
		for _, handle := range latest.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles {
			if handle == snapshotHandle {
				return nil
			}
		}

		latest.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles = append(
			latest.Spec.Source.GroupSnapshotHandles.VolumeSnapshotHandles,
			snapshotHandle,
		)

		_, err = UpdateVGSC(ctx, c, latest)
		return err
	}); err != nil {
		return errors.Wrapf(err, "failed to add snapshot handle to VGSC %s", vgsc.Name)
	}

	log.Infof("Added snapshot handle %s to existing VGSC %s", snapshotHandle, vgsc.Name)
	return nil
}

// groupSnapshotDeletionSecrets resolves the group snapshotter deletion
// secrets from the already-resolved class (see resolveVGSClass). A nil class
// is treated as "no secrets found" rather than an error, matching the
// best-effort nature of this lookup: without the secrets the CSI snapshotter
// sidecar cannot authenticate against drivers that require them, but content
// creation still proceeds.
func groupSnapshotDeletionSecrets(class *volumegroupsnapshotv1.VolumeGroupSnapshotClass) map[string]string {
	annotations := map[string]string{}
	if class == nil {
		return annotations
	}
	if secretName, ok := class.Parameters["csi.storage.k8s.io/group-snapshotter-secret-name"]; ok {
		annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-name"] = secretName
	}
	if secretNS, ok := class.Parameters["csi.storage.k8s.io/group-snapshotter-secret-namespace"]; ok {
		annotations["groupsnapshot.storage.kubernetes.io/deletion-secret-namespace"] = secretNS
	}
	return annotations
}

// resolveVGSClass picks the VolumeGroupSnapshotClass to trust for driver's
// deletion secrets, mirroring the precedence pvcBackupItemAction.determineVGSClass
// uses to pick the class a group is actually created with (backup-level
// override, then a single labeled default, then the single class for the
// driver) — minus the PVC-level override, which has no equivalent at this
// point (there is no single originating PVC in scope for a release spanning
// a whole group, or for the restore stub).
//
// An unresolvable class here is deliberately not a hard error: this only
// fills in the class name and deletion-secret annotations, and drivers that
// need no credentials for their group snapshot calls work without any class
// at all. Returning nil and proceeding lets the sidecar's validation decide:
// on credential-requiring drivers it fails with the driver's own error
// (surfaced by the readyToUse wait), on credential-free ones it succeeds.
// The warning below makes the former diagnosable instead of a silent
// timeout: guessing wrong — silently using another pool's credentials —
// would be worse than either outcome.
func resolveVGSClass(backup *velerov1.Backup, vgsClasses *volumegroupsnapshotv1.VolumeGroupSnapshotClassList, driver string, log logrus.FieldLogger) *volumegroupsnapshotv1.VolumeGroupSnapshotClass {
	if class := vgsClassFromBackupAnnotation(backup, vgsClasses, driver); class != nil {
		return class
	}
	class, err := defaultVGSClassForDriver(vgsClasses, driver)
	if err != nil {
		log.WithError(err).Warnf("Could not resolve a VolumeGroupSnapshotClass for driver %s; proceeding without a class and deletion-secret annotations. If this driver requires credentials for its group snapshot calls, the release will fail validation: label exactly one VolumeGroupSnapshotClass for the driver with %s=true, or annotate the backup with %s<driver>", driver, velerov1.VolumeGroupSnapshotClassDefaultLabel, velerov1.VolumeGroupSnapshotClassAnnotationBackupPrefix)
		return nil
	}
	return class
}

// vgsClassFromBackupAnnotation returns the VolumeGroupSnapshotClass named by
// backup's per-driver class-override annotation (the same one
// pvcBackupItemAction.determineVGSClass honors when the group was created),
// or nil if backup is nil, the annotation is unset, or the named class
// cannot be found among vgsClasses for driver.
func vgsClassFromBackupAnnotation(backup *velerov1.Backup, vgsClasses *volumegroupsnapshotv1.VolumeGroupSnapshotClassList, driver string) *volumegroupsnapshotv1.VolumeGroupSnapshotClass {
	if backup == nil || vgsClasses == nil {
		return nil
	}
	name, ok := backup.Annotations[velerov1.VolumeGroupSnapshotClassAnnotationBackupPrefix+driver]
	if !ok || name == "" {
		return nil
	}
	for i := range vgsClasses.Items {
		class := &vgsClasses.Items[i]
		if class.Name == name && class.Driver == driver {
			return class
		}
	}
	return nil
}

// defaultVGSClassForDriver returns the VolumeGroupSnapshotClass for driver
// labeled as Velero's default (VolumeGroupSnapshotClassDefaultLabel=true),
// the same label pvcBackupItemAction.determineVGSClass requires exactly one
// match for. It errors rather than guessing when zero or multiple classes
// for driver carry that label, since picking an arbitrary one among several
// could resolve a different storage pool's credentials than the group
// actually used.
func defaultVGSClassForDriver(vgsClasses *volumegroupsnapshotv1.VolumeGroupSnapshotClassList, driver string) (*volumegroupsnapshotv1.VolumeGroupSnapshotClass, error) {
	if vgsClasses == nil {
		return nil, errors.Errorf("no VolumeGroupSnapshotClass available for driver %s", driver)
	}
	var matched []*volumegroupsnapshotv1.VolumeGroupSnapshotClass
	for i := range vgsClasses.Items {
		class := &vgsClasses.Items[i]
		if class.Driver != driver {
			continue
		}
		if val, ok := class.Labels[velerov1.VolumeGroupSnapshotClassDefaultLabel]; ok && val == "true" {
			matched = append(matched, class)
		}
	}
	if len(matched) == 1 {
		return matched[0], nil
	}
	if len(matched) == 0 {
		// Fall back to the single class for the driver, labeled or not —
		// the same fallback GetVolumeSnapshotClassForStorageClass applies
		// for plain snapshots, and the same one determineVGSClass applies
		// at group creation, so both ends resolve identically on a cluster
		// with exactly one class per driver.
		var forDriver []*volumegroupsnapshotv1.VolumeGroupSnapshotClass
		for i := range vgsClasses.Items {
			class := &vgsClasses.Items[i]
			if class.Driver == driver {
				forDriver = append(forDriver, class)
			}
		}
		switch len(forDriver) {
		case 1:
			return forDriver[0], nil
		case 0:
			return nil, errors.Errorf("no VolumeGroupSnapshotClass found for driver %s", driver)
		default:
			return nil, errors.Errorf("multiple VolumeGroupSnapshotClasses found for driver %s and none carries label %s=true", driver, velerov1.VolumeGroupSnapshotClassDefaultLabel)
		}
	}
	return nil, errors.Errorf("multiple VolumeGroupSnapshotClasses found for driver %s with label %s=true", driver, velerov1.VolumeGroupSnapshotClassDefaultLabel)
}
