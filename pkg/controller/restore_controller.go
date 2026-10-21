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

package controller

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/sirupsen/logrus"
	corev1api "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/velero-io/velero/internal/hook"
	"github.com/velero-io/velero/internal/resourcepolicies"
	"github.com/velero-io/velero/internal/volume"
	api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/constant"
	"github.com/velero-io/velero/pkg/itemoperation"
	"github.com/velero-io/velero/pkg/label"
	"github.com/velero-io/velero/pkg/metrics"
	"github.com/velero-io/velero/pkg/persistence"
	"github.com/velero-io/velero/pkg/plugin/clientmgmt"
	"github.com/velero-io/velero/pkg/plugin/framework"
	"github.com/velero-io/velero/pkg/podvolume"
	"github.com/velero-io/velero/pkg/resourcemodifiers"
	pkgrestore "github.com/velero-io/velero/pkg/restore"
	"github.com/velero-io/velero/pkg/util/boolptr"
	"github.com/velero-io/velero/pkg/util/collections"
	kubeutil "github.com/velero-io/velero/pkg/util/kube"
	"github.com/velero-io/velero/pkg/util/logging"
	"github.com/velero-io/velero/pkg/util/results"
	veleroutil "github.com/velero-io/velero/pkg/util/velero"
	pkgrestoreUtil "github.com/velero-io/velero/pkg/util/velero/restore"
)

// nonRestorableResources is an exclusion list  for the restoration process. Any resources
// included here are explicitly excluded from the restoration process.
var nonRestorableResources = []string{
	"nodes",
	"events",
	"events.events.k8s.io",

	// Don't ever restore backups - if appropriate, they'll be synced in from object storage.
	// https://github.com/velero-io/velero/issues/622
	"backups.velero.io",

	// Restores are cluster-specific, and don't have value moving across clusters.
	// https://github.com/velero-io/velero/issues/622
	"restores.velero.io",

	// TODO: Remove this in v1.11 or v1.12
	// Restic repositories are automatically managed by Velero and will be automatically
	// created as needed if they don't exist.
	// https://github.com/velero-io/velero/issues/1113
	"resticrepositories.velero.io",

	// CSINode delegates cluster node for CSI operation.
	// VolumeAttachement records PV mounts to which node.
	// https://github.com/velero-io/velero/issues/4823
	"csinodes.storage.k8s.io",
	"volumeattachments.storage.k8s.io",

	// Backup repositories were renamed from Restic repositories
	"backuprepositories.velero.io",
}

var ExternalResourcesFinalizer = "restores.velero.io/external-resources-finalizer"

type restoreReconciler struct {
	ctx                         context.Context
	namespace                   string
	restorer                    pkgrestore.Restorer
	kbClient                    client.Client
	restoreLogLevel             logrus.Level
	logger                      logrus.FieldLogger
	metrics                     *metrics.ServerMetrics
	logFormat                   logging.Format
	clock                       clock.WithTickerAndDelayedExecution
	defaultCSISnapshotTimeout   time.Duration
	defaultItemOperationTimeout time.Duration
	disableInformerCache        bool

	newPluginManager                 func(logger logrus.FieldLogger) clientmgmt.Manager
	backupStoreGetter                persistence.ObjectBackupStoreGetter
	globalCrClient                   client.Client
	resourceTimeout                  time.Duration
	defaultResourceModifierConfigMap string
}

type backupInfo struct {
	backup   *api.Backup
	location *api.BackupStorageLocation
}

func NewRestoreReconciler(
	ctx context.Context,
	namespace string,
	restorer pkgrestore.Restorer,
	kbClient client.Client,
	logger logrus.FieldLogger,
	restoreLogLevel logrus.Level,
	newPluginManager func(logrus.FieldLogger) clientmgmt.Manager,
	backupStoreGetter persistence.ObjectBackupStoreGetter,
	metrics *metrics.ServerMetrics,
	logFormat logging.Format,
	defaultCSISnapshotTimeout time.Duration,
	defaultItemOperationTimeout time.Duration,
	disableInformerCache bool,
	globalCrClient client.Client,
	resourceTimeout time.Duration,
	defaultResourceModifierConfigMap string,
) *restoreReconciler {
	r := &restoreReconciler{
		ctx:                         ctx,
		namespace:                   namespace,
		restorer:                    restorer,
		kbClient:                    kbClient,
		logger:                      logger,
		restoreLogLevel:             restoreLogLevel,
		metrics:                     metrics,
		logFormat:                   logFormat,
		clock:                       &clock.RealClock{},
		defaultCSISnapshotTimeout:   defaultCSISnapshotTimeout,
		defaultItemOperationTimeout: defaultItemOperationTimeout,
		disableInformerCache:        disableInformerCache,

		// use variables to refer to these functions so they can be
		// replaced with fakes for testing.
		newPluginManager:  newPluginManager,
		backupStoreGetter: backupStoreGetter,

		globalCrClient:                   globalCrClient,
		resourceTimeout:                  resourceTimeout,
		defaultResourceModifierConfigMap: defaultResourceModifierConfigMap,
	}

	// Move the periodical backup and restore metrics computing logic from controllers to here.
	// This is due to, after controllers using controller-runtime, controllers doesn't have a
	// timer as the before generic-controller, and the backup and restore controller only have
	// one length queue, furthermore the backup and restore process could last for a long time.
	// Compute the metric here is a better choice.
	r.updateTotalRestoreMetric()

	return r
}

func (r *restoreReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	// Developer note: any error returned by this method will
	// cause the restore to be re-enqueued and re-processed by
	// the controller.
	log := r.logger.WithField("Restore", req.NamespacedName.String())

	restore := &api.Restore{}
	err := r.kbClient.Get(ctx, client.ObjectKey{Namespace: req.Namespace, Name: req.Name}, restore)
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Debugf("restore[%s] not found", req.Name)
			return ctrl.Result{}, nil
		}

		log.Errorf("Fail to get restore %s: %s", req.NamespacedName.String(), err.Error())
		return ctrl.Result{}, err
	}

	// deal with finalizer
	if !restore.DeletionTimestamp.IsZero() {
		// check the finalizer and run clean-up
		if controllerutil.ContainsFinalizer(restore, ExternalResourcesFinalizer) {
			if err := r.deleteExternalResources(ctx, restore); err != nil {
				log.Errorf("fail to delete external resources: %s", err.Error())
				return ctrl.Result{}, err
			}
			// once finish clean-up, remove the finalizer from the restore so that the restore will be unlocked and deleted.
			original := restore.DeepCopy()
			controllerutil.RemoveFinalizer(restore, ExternalResourcesFinalizer)
			if err := kubeutil.PatchResource(original, restore, r.kbClient); err != nil {
				log.Errorf("fail to remove finalizer: %s", err.Error())
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		} else {
			log.Error("DeletionTimestamp is marked but can't find the expected finalizer")
			return ctrl.Result{}, nil
		}
	}

	// add finalizer
	if restore.DeletionTimestamp.IsZero() && !controllerutil.ContainsFinalizer(restore, ExternalResourcesFinalizer) {
		original := restore.DeepCopy()
		controllerutil.AddFinalizer(restore, ExternalResourcesFinalizer)
		if err := kubeutil.PatchResource(original, restore, r.kbClient); err != nil {
			log.Errorf("fail to add finalizer: %s", err.Error())
			return ctrl.Result{}, err
		}
	}

	switch restore.Status.Phase {
	case "", api.RestorePhaseNew:
		// only process new restores
	default:
		r.logger.WithFields(logrus.Fields{
			"restore": kubeutil.NamespaceAndName(restore),
			"phase":   restore.Status.Phase,
		}).Debug("Restore is not handled")
		return ctrl.Result{}, nil
	}

	// store a copy of the original restore for creating patch
	original := restore.DeepCopy()

	// Validate the restore and fetch the backup
	info, resourceModifiers, restoreResPolicies := r.validateAndComplete(ctx, restore)

	// Register attempts after validation so we don't have to fetch the backup multiple times
	backupScheduleName := restore.Spec.ScheduleName
	r.metrics.RegisterRestoreAttempt(backupScheduleName)

	if len(restore.Status.ValidationErrors) > 0 {
		restore.Status.Phase = api.RestorePhaseFailedValidation
		r.metrics.RegisterRestoreValidationFailed(backupScheduleName)
	} else {
		restore.Status.StartTimestamp = &metav1.Time{Time: r.clock.Now()}
		restore.Status.Phase = api.RestorePhaseInProgress
	}
	if restore.Spec.CSISnapshotTimeout.Duration == 0 {
		// set default CSI snapshot timeout
		restore.Spec.CSISnapshotTimeout.Duration = r.defaultCSISnapshotTimeout
	}
	if restore.Spec.ItemOperationTimeout.Duration == 0 {
		// set default item operation timeout
		restore.Spec.ItemOperationTimeout.Duration = r.defaultItemOperationTimeout
	}

	// patch to update status and persist to API
	// This is patching from "" or New. A transient error does not tell us whether
	// the patch was applied; if it was, the restore is already InProgress and a
	// requeued reconcile would skip it, so retry such errors.
	err = retry.OnError(startPhasePatchBackoff, isTransientAPIError, func() error {
		return kubeutil.PatchResource(original, restore, r.kbClient)
	})
	if err != nil {
		// return the error so the restore can be re-processed; it's currently
		// still in phase = New.
		log.Errorf("fail to update restore %s status to %s: %s",
			req.NamespacedName.String(), restore.Status.Phase, err.Error())
		return ctrl.Result{}, errors.Wrapf(err, "error updating Restore phase to %s", restore.Status.Phase)
	}
	// store ref to just-updated item for creating patch
	original = restore.DeepCopy()

	if restore.Status.Phase == api.RestorePhaseFailedValidation {
		return ctrl.Result{}, nil
	}

	if err := r.runValidatedRestore(ctx, restore, info, resourceModifiers, restoreResPolicies); err != nil {
		log.WithError(err).Debug("Restore failed")
		restore.Status.Phase = api.RestorePhaseFailed
		restore.Status.FailureReason = fmt.Sprintf("restore execution failed: %v", err)
		r.metrics.RegisterRestoreFailed(backupScheduleName)
	}

	// mark completion if in terminal phase
	if restore.Status.Phase == api.RestorePhaseFailed ||
		restore.Status.Phase == api.RestorePhasePartiallyFailed ||
		restore.Status.Phase == api.RestorePhaseCompleted {
		restore.Status.CompletionTimestamp = &metav1.Time{Time: r.clock.Now()}
	}
	log.Debug("Updating restore's status")
	// Phases were updated in runValidatedRestore
	// This patch with retry update Phase from InProgress to
	// WaitingForPluginOperations
	// WaitingForPluginOperationsPartiallyFailed
	// Finalizing
	// FinalizingPartiallyFailed
	if err = kubeutil.PatchResourceWithRetriesOnErrors(r.resourceTimeout, original, restore, r.kbClient); err != nil {
		log.WithError(errors.WithStack(err)).Infof("Error updating restore's status from %v to %v", original.Status.Phase, restore.Status.Phase)
		// No need to re-enqueue here, because restore's already set to InProgress before.
		// Controller only handle New restore.
	}

	return ctrl.Result{}, nil
}

func (r *restoreReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&api.Restore{}).
		Named(constant.ControllerRestore).
		Complete(r)
}

func (r *restoreReconciler) validateAndComplete(ctx context.Context, restore *api.Restore) (backupInfo, *resourcemodifiers.ResourceModifiers, *resourcepolicies.Policies) {
	// add non-restorable resources to restore's excluded resources
	excludedResources := sets.NewString(restore.Spec.ExcludedResources...)
	for _, nonrestorable := range nonRestorableResources {
		if !excludedResources.Has(nonrestorable) {
			restore.Spec.ExcludedResources = append(restore.Spec.ExcludedResources, nonrestorable)
		}
	}

	// validate that included resources don't contain any non-restorable resources
	includedResources := sets.NewString(restore.Spec.IncludedResources...)
	for _, nonRestorableResource := range nonRestorableResources {
		if includedResources.Has(nonRestorableResource) {
			restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("%v are non-restorable resources", nonRestorableResource))
		}
	}

	// validate included/excluded resources
	for _, err := range collections.ValidateIncludesExcludes(restore.Spec.IncludedResources, restore.Spec.ExcludedResources) {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("Invalid included/excluded resource lists: %v", err))
	}

	// validate included/excluded namespaces
	for _, err := range collections.ValidateIncludesExcludes(restore.Spec.IncludedNamespaces, restore.Spec.ExcludedNamespaces) {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("Invalid included/excluded namespace lists: %v", err))
	}

	// validate that only one exists orLabelSelector or just labelSelector (singular)
	if restore.Spec.OrLabelSelectors != nil && restore.Spec.LabelSelector != nil {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, "encountered labelSelector as well as orLabelSelectors in restore spec, only one can be specified")
	}

	// validate that exactly one of BackupName and ScheduleName have been specified
	if !backupXorScheduleProvided(restore) {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, "Either a backup or schedule must be specified as a source for the restore, but not both")
		return backupInfo{}, nil, nil
	}

	// validate Restore Init Hook's InitContainers
	restoreHooks, err := hook.GetRestoreHooksFromSpec(&restore.Spec.Hooks)
	if err != nil {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("invalid restore hooks: %v", err))
	}
	for _, resource := range restoreHooks {
		for _, h := range resource.RestoreHooks {
			if h.Init != nil {
				for _, container := range h.Init.InitContainers {
					err = hook.ValidateContainer(container.Raw)
					if err != nil {
						restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("invalid init container in restore hook %q: %v", resource.Name, err))
					}
				}
			}
		}
	}

	// validate ExistingResourcePolicy
	if !pkgrestoreUtil.IsResourcePolicyValid(string(restore.Spec.ExistingResourcePolicy)) {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("Invalid ExistingResourcePolicy: %s", restore.Spec.ExistingResourcePolicy))
	}

	// validate ExistingVolumeDataPolicy
	if !pkgrestoreUtil.IsVolumeDataPolicyValid(string(restore.Spec.ExistingVolumeDataPolicy)) {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("Invalid ExistingVolumeDataPolicy: %s", restore.Spec.ExistingVolumeDataPolicy))
	}

	// if ScheduleName is specified, fill in BackupName with the most recent successful backup from
	// the schedule
	if restore.Spec.ScheduleName != "" {
		selector := labels.SelectorFromSet(labels.Set(map[string]string{
			api.ScheduleNameLabel: restore.Spec.ScheduleName,
		}))

		backupList := &api.BackupList{}
		if err := r.kbClient.List(ctx, backupList, &client.ListOptions{LabelSelector: selector}); err != nil {
			restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, "Unable to list backups for schedule")
			return backupInfo{}, nil, nil
		}
		if len(backupList.Items) == 0 {
			restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, "No backups found for schedule")
		}

		if backup := mostRecentCompletedBackup(backupList.Items); backup.Name != "" {
			restore.Spec.BackupName = backup.Name
		} else {
			restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, "No completed backups found for schedule")
			return backupInfo{}, nil, nil
		}
	}

	info, err := r.fetchBackupInfo(ctx, restore.Spec.BackupName)
	if err != nil {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("Error retrieving backup: %v", err))
		return backupInfo{}, nil, nil
	}

	if !veleroutil.BSLIsAvailable(*info.location) {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("The BSL %s is unavailable, cannot retrieve the backup", info.location.Name))
		return backupInfo{}, nil, nil
	}

	// reject restores from backups that are not in a usable phase
	switch info.backup.Status.Phase {
	case api.BackupPhaseCompleted, api.BackupPhasePartiallyFailed:
		// ok
	default:
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors,
			fmt.Sprintf("backup %q is in phase %q and cannot be used as a restore source",
				info.backup.Name, info.backup.Status.Phase))
		return backupInfo{}, nil, nil
	}

	if err := podvolume.ValidateBackupUploadersIfAny(ctx, r.kbClient, info.backup); err != nil {
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors, fmt.Sprintf("Cannot restore backup %q: %v", info.backup.Name, err))
		return backupInfo{}, nil, nil
	}

	// Fill in the ScheduleName so it's easier to consume for metrics.
	if restore.Spec.ScheduleName == "" {
		restore.Spec.ScheduleName = info.backup.GetLabels()[api.ScheduleNameLabel]
	}

	var restoreResPolicies *resourcepolicies.Policies
	if restore.Spec.ResourcePolicy != nil {
		var err error
		restoreResPolicies, err = resourcepolicies.GetResourcePoliciesFromRestore(
			ctx, restore, r.kbClient, r.logger,
		)
		if err != nil {
			restore.Status.ValidationErrors = append(
				restore.Status.ValidationErrors, fmt.Sprintf("invalid restore resource policies: %v", err),
			)
			return backupInfo{}, nil, nil
		}
	}

	var resourceModifiers *resourcemodifiers.ResourceModifiers
	if restore.Spec.ResourceModifier != nil {
		if strings.EqualFold(restore.Spec.ResourceModifier.Kind, resourcemodifiers.ConfigmapRefType) {
			resourceModifiers = r.loadResourceModifierConfigMap(ctx, restore, restore.Spec.ResourceModifier.Name, false)
			if resourceModifiers == nil && len(restore.Status.ValidationErrors) > 0 {
				return backupInfo{}, nil, nil
			}
		} else {
			r.logger.Warnf("Unsupported resource modifier kind %q, only %q is supported", restore.Spec.ResourceModifier.Kind, resourcemodifiers.ConfigmapRefType)
		}
	} else if r.defaultResourceModifierConfigMap != "" {
		if boolptr.IsSetToTrue(restore.Spec.SkipDefaultResourceModifier) {
			r.logger.Infof("Skipping default resource modifier configmap %s/%s as SkipDefaultResourceModifier is set", restore.Namespace, r.defaultResourceModifierConfigMap)
		} else {
			resourceModifiers = r.loadResourceModifierConfigMap(ctx, restore, r.defaultResourceModifierConfigMap, true)
		}
	}

	return info, resourceModifiers, restoreResPolicies
}

// loadResourceModifierConfigMap loads and validates a resource modifier ConfigMap.
// When isDefault is true, errors are non-fatal (logged as warnings, returns nil).
// When isDefault is false, errors are added to restore.Status.ValidationErrors.
func (r *restoreReconciler) loadResourceModifierConfigMap(
	ctx context.Context, restore *api.Restore, cmName string, isDefault bool,
) *resourcemodifiers.ResourceModifiers {
	cm := &corev1api.ConfigMap{}
	if err := r.kbClient.Get(ctx, client.ObjectKey{Namespace: restore.Namespace, Name: cmName}, cm); err != nil {
		if isDefault {
			r.logger.WithError(err).Warnf("Failed to retrieve default resource modifier configmap %s/%s, skipping", restore.Namespace, cmName)
			return nil
		}
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors,
			fmt.Sprintf("failed to get resource modifiers configmap %s/%s: %v", restore.Namespace, cmName, err))
		return nil
	}

	modifiers, err := resourcemodifiers.GetResourceModifiersFromConfig(cm)
	if err != nil {
		if isDefault {
			r.logger.WithError(err).Warnf("Error parsing default resource modifier configmap %s/%s, skipping", restore.Namespace, cmName)
			return nil
		}
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors,
			errors.Wrapf(err, "Error in parsing resource modifiers provided in configmap %s/%s", restore.Namespace, cmName).Error())
		return nil
	}

	if err = modifiers.Validate(); err != nil {
		if isDefault {
			r.logger.WithError(err).Warnf("Validation error in default resource modifier configmap %s/%s, skipping", restore.Namespace, cmName)
			return nil
		}
		restore.Status.ValidationErrors = append(restore.Status.ValidationErrors,
			errors.Wrapf(err, "Validation error in resource modifiers provided in configmap %s/%s", restore.Namespace, cmName).Error())
		return nil
	}

	source := "per-restore"
	if isDefault {
		source = "default"
	}
	r.logger.Infof("Retrieved %s resource modifiers from configmap %s/%s", source, restore.Namespace, cmName)
	return modifiers
}

// backupXorScheduleProvided returns true if exactly one of BackupName and
// ScheduleName are non-empty for the restore, or false otherwise.
func backupXorScheduleProvided(restore *api.Restore) bool {
	if restore.Spec.BackupName != "" && restore.Spec.ScheduleName != "" {
		return false
	}

	if restore.Spec.BackupName == "" && restore.Spec.ScheduleName == "" {
		return false
	}

	return true
}

// mostRecentCompletedBackup returns the most recent backup that's
// completed from a list of backups.
func mostRecentCompletedBackup(backups []api.Backup) api.Backup {
	sort.Slice(backups, func(i, j int) bool {
		// Use .After() because we want descending sort.

		var iStartTime, jStartTime time.Time
		if backups[i].Status.StartTimestamp != nil {
			iStartTime = backups[i].Status.StartTimestamp.Time
		}
		if backups[j].Status.StartTimestamp != nil {
			jStartTime = backups[j].Status.StartTimestamp.Time
		}
		return iStartTime.After(jStartTime)
	})

	for _, backup := range backups {
		if backup.Status.Phase == api.BackupPhaseCompleted {
			return backup
		}
	}

	return api.Backup{}
}

// fetchBackupInfo checks the backup lister for a backup that matches the given name. If it doesn't
// find it, it returns an error.
func (r *restoreReconciler) fetchBackupInfo(ctx context.Context, backupName string) (backupInfo, error) {
	return fetchBackupInfoInternal(ctx, r.kbClient, r.namespace, backupName)
}

func fetchBackupInfoInternal(ctx context.Context, kbClient client.Client, namespace, backupName string) (backupInfo, error) {
	backup := &api.Backup{}
	err := kbClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: backupName}, backup)
	if err != nil {
		return backupInfo{}, errors.Wrap(err, fmt.Sprintf("can't find backup %s/%s", namespace, backupName))
	}

	location := &api.BackupStorageLocation{}
	if err := kbClient.Get(ctx, client.ObjectKey{
		Namespace: namespace,
		Name:      backup.Spec.StorageLocation,
	}, location); err != nil {
		return backupInfo{}, errors.WithStack(err)
	}

	return backupInfo{
		backup:   backup,
		location: location,
	}, nil
}

// runValidatedRestore takes a validated restore API object and executes the restore process.
// The log and results files are uploaded to backup storage. Any error returned from this function
// means that the restore failed. This function updates the restore API object with warning and error
// counts, but *does not* update its phase or patch it via the API.
func (r *restoreReconciler) runValidatedRestore(ctx context.Context, restore *api.Restore, info backupInfo, resourceModifiers *resourcemodifiers.ResourceModifiers, restoreResPolicies *resourcepolicies.Policies) error {
	// instantiate the per-restore logger that will output both to a temp file
	// (for upload to object storage) and to stdout.
	restoreLog, err := logging.NewTempFileLogger(r.restoreLogLevel, r.logFormat, nil, logrus.Fields{"restore": kubeutil.NamespaceAndName(restore)})
	if err != nil {
		return err
	}
	defer restoreLog.Dispose(r.logger)

	pluginManager := r.newPluginManager(restoreLog)
	defer pluginManager.CleanupClients()

	backupStore, err := r.backupStoreGetter.Get(info.location, pluginManager, r.logger)
	if err != nil {
		return err
	}

	actions, err := pluginManager.GetRestoreItemActionsV2()
	if err != nil {
		return errors.Wrap(err, "error getting restore item actions")
	}
	actionsResolver := framework.NewRestoreItemActionResolverV2(actions)

	backupFile, err := downloadToTempFile(restore.Spec.BackupName, backupStore, restoreLog)
	if err != nil {
		return errors.Wrap(err, "error downloading backup")
	}
	defer closeAndRemoveFile(backupFile, r.logger)

	listOpts := &client.ListOptions{
		LabelSelector: labels.Set(map[string]string{
			api.BackupNameLabel: label.GetValidName(restore.Spec.BackupName),
		}).AsSelector(),
		Namespace: restore.Namespace,
	}

	podVolumeBackupList := &api.PodVolumeBackupList{}
	err = r.kbClient.List(ctx, podVolumeBackupList, listOpts)
	if err != nil {
		restoreLog.Errorf("Fail to list PodVolumeBackup :%s", err.Error())
		return errors.WithStack(err)
	}

	volumeSnapshots, err := backupStore.GetBackupVolumeSnapshots(restore.Spec.BackupName)
	if err != nil {
		return errors.Wrap(err, "error fetching volume snapshots metadata")
	}

	csiVolumeSnapshots, err := backupStore.GetCSIVolumeSnapshots(restore.Spec.BackupName)
	if err != nil {
		return errors.Wrap(err, "fail to fetch CSI VolumeSnapshots metadata")
	}

	backupVolumeInfoMap := make(map[string]volume.BackupVolumeInfo)
	volumeInfos, err := backupStore.GetBackupVolumeInfos(restore.Spec.BackupName)
	if err != nil {
		restoreLog.WithError(err).Errorf("fail to get VolumeInfos metadata file for backup %s", restore.Spec.BackupName)
		return errors.WithStack(err)
	} else {
		for _, volumeInfo := range volumeInfos {
			backupVolumeInfoMap[volumeInfo.PVName] = *volumeInfo
		}
	}

	restoreLog.Info("starting restore")

	var podVolumeBackups []*api.PodVolumeBackup
	for i := range podVolumeBackupList.Items {
		podVolumeBackups = append(podVolumeBackups, &podVolumeBackupList.Items[i])
	}

	restoreReq := &pkgrestore.Request{
		Log:                           restoreLog,
		Restore:                       restore,
		Backup:                        info.backup,
		PodVolumeBackups:              podVolumeBackups,
		VolumeSnapshots:               volumeSnapshots,
		BackupReader:                  backupFile,
		ResourceModifiers:             resourceModifiers,
		ResPolicies:                   restoreResPolicies,
		DisableInformerCache:          r.disableInformerCache,
		CSIVolumeSnapshots:            csiVolumeSnapshots,
		BackupVolumeInfoMap:           backupVolumeInfoMap,
		RestoreVolumeInfoTracker:      volume.NewRestoreVolInfoTracker(restore, restoreLog, r.globalCrClient),
		ResourceDeletionStatusTracker: kubeutil.NewResourceDeletionStatusTracker(),
	}
	restoreWarnings, restoreErrors := r.restorer.RestoreWithResolvers(restoreReq, actionsResolver, pluginManager)

	// Iterate over restore item operations and update progress.
	// Any errors on operations at this point should be added to restore errors.
	// If any operations are still not complete, then restore will not be set to
	// Completed yet.
	inProgressOperations, _, opsCompleted, opsFailed, errs := getRestoreItemOperationProgress(restoreReq.Restore, pluginManager, *restoreReq.GetItemOperationsList())
	if len(errs) > 0 {
		for _, err := range errs {
			restoreErrors.Velero = append(restoreErrors.Velero, fmt.Sprintf("error from restore item operation: %v", err))
		}
	}

	restore.Status.RestoreItemOperationsAttempted = len(*restoreReq.GetItemOperationsList())
	restore.Status.RestoreItemOperationsCompleted = opsCompleted
	restore.Status.RestoreItemOperationsFailed = opsFailed

	// log errors and warnings to the restore log
	for _, msg := range restoreErrors.Velero {
		restoreLog.Errorf("Velero restore error: %v", msg)
	}
	for _, msg := range restoreErrors.Cluster {
		restoreLog.Errorf("Cluster resource restore error: %v", msg)
	}
	for ns, errs := range restoreErrors.Namespaces {
		for _, msg := range errs {
			restoreLog.Errorf("Namespace %v, resource restore error: %v", ns, msg)
		}
	}
	for _, msg := range restoreWarnings.Velero {
		restoreLog.Warnf("Velero restore warning: %v", msg)
	}
	for _, msg := range restoreWarnings.Cluster {
		restoreLog.Warnf("Cluster resource restore warning: %v", msg)
	}
	for ns, errs := range restoreWarnings.Namespaces {
		for _, msg := range errs {
			restoreLog.Warnf("Namespace %v, resource restore warning: %v", ns, msg)
		}
	}
	restoreLog.Info("restore completed")

	restoreLog.DoneForPersist(r.logger)

	// re-instantiate the backup store because credentials could have changed since the original
	// instantiation, if this was a long-running restore
	backupStore, err = r.backupStoreGetter.Get(info.location, pluginManager, r.logger)
	if err != nil {
		return errors.Wrap(err, "error setting up backup store to persist log and results files")
	}

	if logReader, err := restoreLog.GetPersistFile(); err != nil {
		restoreErrors.Velero = append(restoreErrors.Velero, fmt.Sprintf("error getting restore log reader: %v", err))
	} else {
		if err := backupStore.PutRestoreLog(restore.Spec.BackupName, restore.Name, logReader); err != nil {
			restoreErrors.Velero = append(restoreErrors.Velero, fmt.Sprintf("error uploading log file to backup storage: %v", err))
		}
	}

	// At this point, no further logs should be written to restoreLog since it's been uploaded
	// to object storage.

	restore.Status.Warnings = len(restoreWarnings.Velero) + len(restoreWarnings.Cluster)
	for _, w := range restoreWarnings.Namespaces {
		restore.Status.Warnings += len(w)
	}

	restore.Status.Errors = len(restoreErrors.Velero) + len(restoreErrors.Cluster)
	for _, e := range restoreErrors.Namespaces {
		restore.Status.Errors += len(e)
	}

	m := map[string]results.Result{
		"warnings": restoreWarnings,
		"errors":   restoreErrors,
	}

	if err := putResults(restore, m, backupStore); err != nil {
		r.logger.WithError(err).Error("Error uploading restore results to backup storage")
	}

	if err := putRestoredResourceList(restore, restoreReq.RestoredResourceList(), backupStore); err != nil {
		r.logger.WithError(err).Error("Error uploading restored resource list to backup storage")
	}

	if err := putOperationsForRestore(restore, *restoreReq.GetItemOperationsList(), backupStore); err != nil {
		r.logger.WithError(err).Error("Error uploading restore item action operation resource list to backup storage")
	}

	restoreReq.RestoreVolumeInfoTracker.Populate(context.TODO(), restoreReq.RestoredResourceList())
	if err := putRestoreVolumeInfoList(restore, restoreReq.RestoreVolumeInfoTracker.Result(), backupStore); err != nil {
		r.logger.WithError(err).Error("Error uploading restored volume info to backup storage")
	}

	if restore.Status.Errors > 0 {
		if inProgressOperations {
			r.logger.Debug("Restore WaitingForPluginOperationsPartiallyFailed")
			restore.Status.Phase = api.RestorePhaseWaitingForPluginOperationsPartiallyFailed
		} else {
			r.logger.Debug("Restore FinalizingPartiallyFailed")
			restore.Status.Phase = api.RestorePhaseFinalizingPartiallyFailed
		}
	} else {
		if inProgressOperations {
			r.logger.Debug("Restore WaitingForPluginOperations")
			restore.Status.Phase = api.RestorePhaseWaitingForPluginOperations
		} else {
			r.logger.Debug("Restore Finalizing")
			restore.Status.Phase = api.RestorePhaseFinalizing
		}
	}
	return nil
}

// updateTotalRestoreMetric update the velero_restore_total metric every minute.
func (r *restoreReconciler) updateTotalRestoreMetric() {
	go func() {
		// Wait for 5 seconds to let controller-runtime to setup k8s clients.
		time.Sleep(5 * time.Second)

		wait.Until(
			func() {
				// recompute restore_total metric
				restoreList := &api.RestoreList{}
				err := r.kbClient.List(context.Background(), restoreList, &client.ListOptions{})
				if err != nil {
					r.logger.Error(err, "Error computing restore_total metric")
				} else {
					r.metrics.SetRestoreTotal(int64(len(restoreList.Items)))
				}
			},
			1*time.Minute,
			r.ctx.Done(),
		)
	}()
}

// deleteExternalResources deletes all the external resources related to the restore
func (r *restoreReconciler) deleteExternalResources(ctx context.Context, restore *api.Restore) error {
	r.logger.Infof("Finalizer is deleting external resources, backup: %s", restore.Spec.BackupName)

	if restore.Spec.BackupName == "" {
		return nil
	}

	backupInfo, err := r.fetchBackupInfo(ctx, restore.Spec.BackupName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			r.logger.Errorf("got not found error: %v, skip deleting the restore files in object storage", err)
			return nil
		}
		return errors.Wrap(err, fmt.Sprintf("can't get backup info, backup: %s", restore.Spec.BackupName))
	}

	if !veleroutil.BSLIsAvailable(*backupInfo.location) {
		return fmt.Errorf("bsl %s is unavailable, cannot get the backup info", backupInfo.location.Name)
	}

	// delete restore files in object storage
	pluginManager := r.newPluginManager(r.logger)
	defer pluginManager.CleanupClients()

	backupStore, err := r.backupStoreGetter.Get(backupInfo.location, pluginManager, r.logger)
	if err != nil {
		return errors.Wrap(err, fmt.Sprintf("can't get backupStore, backup: %s", restore.Spec.BackupName))
	}

	if err = backupStore.DeleteRestore(restore.Name); err != nil {
		return errors.Wrap(err, fmt.Sprintf("can't delete restore files in object storage, backup: %s", restore.Spec.BackupName))
	}

	return nil
}

func putResults(restore *api.Restore, results map[string]results.Result, backupStore persistence.BackupStore) error {
	buf := new(bytes.Buffer)
	gzw := gzip.NewWriter(buf)
	defer gzw.Close()

	if err := json.NewEncoder(gzw).Encode(results); err != nil {
		return errors.Wrap(err, "error encoding restore results to JSON")
	}

	if err := gzw.Close(); err != nil {
		return errors.Wrap(err, "error closing gzip writer")
	}

	if err := backupStore.PutRestoreResults(restore.Spec.BackupName, restore.Name, buf); err != nil {
		return err
	}

	return nil
}

func putRestoredResourceList(restore *api.Restore, list map[string][]string, backupStore persistence.BackupStore) error {
	buf := new(bytes.Buffer)
	gzw := gzip.NewWriter(buf)
	defer gzw.Close()

	if err := json.NewEncoder(gzw).Encode(list); err != nil {
		return errors.Wrap(err, "error encoding restored resource list to JSON")
	}

	if err := gzw.Close(); err != nil {
		return errors.Wrap(err, "error closing gzip writer")
	}

	if err := backupStore.PutRestoredResourceList(restore.Name, buf); err != nil {
		return err
	}

	return nil
}

func putOperationsForRestore(restore *api.Restore, operations []*itemoperation.RestoreOperation, backupStore persistence.BackupStore) error {
	buf := new(bytes.Buffer)
	gzw := gzip.NewWriter(buf)
	defer gzw.Close()

	if err := json.NewEncoder(gzw).Encode(operations); err != nil {
		return errors.Wrap(err, "error encoding restore item operations list to JSON")
	}

	if err := gzw.Close(); err != nil {
		return errors.Wrap(err, "error closing gzip writer")
	}

	if err := backupStore.PutRestoreItemOperations(restore.Name, buf); err != nil {
		return err
	}

	return nil
}

func putRestoreVolumeInfoList(restore *api.Restore, volInfoList []*volume.RestoreVolumeInfo, store persistence.BackupStore) error {
	buf := new(bytes.Buffer)
	gzw := gzip.NewWriter(buf)
	defer gzw.Close()

	if err := json.NewEncoder(gzw).Encode(volInfoList); err != nil {
		return errors.Wrap(err, "error encoding restore volume info list to JSON")
	}

	if err := gzw.Close(); err != nil {
		return errors.Wrap(err, "error closing gzip writer")
	}

	return store.PutRestoreVolumeInfo(restore.Name, buf)
}

func downloadToTempFile(backupName string, backupStore persistence.BackupStore, logger logrus.FieldLogger) (*os.File, error) {
	readCloser, err := backupStore.GetBackupContents(backupName)
	if err != nil {
		return nil, err
	}
	defer readCloser.Close()

	file, err := os.CreateTemp("", backupName)
	if err != nil {
		return nil, errors.Wrap(err, "error creating Backup temp file")
	}

	n, err := io.Copy(file, readCloser)
	if err != nil {
		// Temporary file has been created if we go here. And some problems occurs such as network interruption and
		// so on. So we close and remove temporary file first to prevent residual file.
		closeAndRemoveFile(file, logger)
		return nil, errors.Wrap(err, "error copying Backup to temp file")
	}

	log := logger.WithField("backup", backupName)

	log.WithFields(logrus.Fields{
		"fileName": file.Name(),
		"bytes":    n,
	}).Debug("Copied Backup to file")

	if _, err := file.Seek(0, 0); err != nil {
		closeAndRemoveFile(file, logger)
		return nil, errors.Wrap(err, "error resetting Backup file offset")
	}

	return file, nil
}
