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

package output

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	corev1api "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kbclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/velero-io/velero/internal/volume"
	velerov1api "github.com/velero-io/velero/pkg/apis/velero/v1"
	"github.com/velero-io/velero/pkg/cmd/util/cacert"
	"github.com/velero-io/velero/pkg/cmd/util/downloadrequest"
	"github.com/velero-io/velero/pkg/itemoperation"
	"github.com/velero-io/velero/pkg/util/boolptr"
	"github.com/velero-io/velero/pkg/util/results"
)

// DescribeRestoreInSF describes a restore in structured format.
func DescribeRestoreInSF(
	ctx context.Context,
	kbClient kbclient.Client,
	restore *velerov1api.Restore,
	podVolumeRestores []velerov1api.PodVolumeRestore,
	details bool,
	insecureSkipTLSVerify bool,
	caCertFile string,
	outputFormat string,
) string {
	return DescribeInSF(func(d *StructuredDescriber) {
		d.DescribeMetadata(restore.ObjectMeta)

		phase := restore.Status.Phase
		if phase == "" {
			phase = velerov1api.RestorePhaseNew
		}
		phaseString := string(phase)
		if !restore.DeletionTimestamp.IsZero() {
			phaseString += " (Deleting)"
		}
		d.Describe("phase", phaseString)

		describeRestoreProgressInSF(d, restore)
		describeRestoreTimestampsInSF(d, restore)

		if len(restore.Status.ValidationErrors) > 0 {
			d.Describe("validationErrors", restore.Status.ValidationErrors)
		}

		bsl, err := cacert.GetBSLFromRestore(ctx, kbClient, restore)
		if err != nil {
			// Log the error but don't fail - we can still try to download without the BSL
			fmt.Fprintf(os.Stderr, "WARNING: Error getting BSL of restore: %v\n", err)
		}
		bslCACert, err := cacert.GetCACertFromBSL(ctx, kbClient, bsl)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: Error getting cacert from BSL: %v\n", err)
		}
		encryptionKey, err := cacert.GetSSECKeyFromBSL(ctx, kbClient, bsl)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: Error getting SSE-C key from BSL: %v\n", err)
		}

		describeRestoreResultsInSF(ctx, kbClient, d, restore, insecureSkipTLSVerify, caCertFile, bslCACert, encryptionKey)

		describeRestoreSpecInSF(d, restore.Spec)

		describePodVolumeRestoresInSF(d, podVolumeRestores, details)

		describeRestoreCSISnapshotsInSF(ctx, kbClient, d, restore, details, insecureSkipTLSVerify, caCertFile, bslCACert, encryptionKey)

		describeRestoreItemOperationsInSF(ctx, kbClient, d, restore, details, insecureSkipTLSVerify, caCertFile, bslCACert, encryptionKey)

		if restore.Status.HookStatus != nil {
			hookStatus := map[string]any{
				"hooksAttempted": restore.Status.HookStatus.HooksAttempted,
				"hooksFailed":    restore.Status.HookStatus.HooksFailed,
			}
			d.Describe("hookStatus", hookStatus)
		}

		if details {
			describeRestoreResourceListInSF(ctx, kbClient, d, restore, insecureSkipTLSVerify, caCertFile, bslCACert, encryptionKey)
		}
	}, outputFormat)
}

func describeRestoreProgressInSF(d *StructuredDescriber, restore *velerov1api.Restore) {
	if restore.Status.Progress == nil {
		return
	}
	progress := map[string]any{}
	if restore.Status.Phase == velerov1api.RestorePhaseInProgress {
		progress["estimatedTotalItemsToBeRestored"] = restore.Status.Progress.TotalItems
		progress["itemsRestoredSoFar"] = restore.Status.Progress.ItemsRestored
	} else {
		progress["totalItemsToBeRestored"] = restore.Status.Progress.TotalItems
		progress["itemsRestored"] = restore.Status.Progress.ItemsRestored
	}
	d.Describe("progress", progress)
}

func describeRestoreTimestampsInSF(d *StructuredDescriber, restore *velerov1api.Restore) {
	timestamps := map[string]any{}
	if restore.Status.StartTimestamp == nil || restore.Status.StartTimestamp.IsZero() {
		timestamps["started"] = "<n/a>"
	} else {
		timestamps["started"] = restore.Status.StartTimestamp.String()
	}
	if restore.Status.CompletionTimestamp == nil || restore.Status.CompletionTimestamp.IsZero() {
		timestamps["completed"] = "<n/a>"
	} else {
		timestamps["completed"] = restore.Status.CompletionTimestamp.String()
	}
	d.Describe("timestamps", timestamps)
}

func describeRestoreSpecInSF(d *StructuredDescriber, spec velerov1api.RestoreSpec) {
	specInfo := map[string]any{}

	specInfo["backupName"] = spec.BackupName

	// namespaces
	namespaceInfo := map[string]any{}
	var s string
	if len(spec.IncludedNamespaces) == 0 || (len(spec.IncludedNamespaces) == 1 && spec.IncludedNamespaces[0] == "*") {
		s = "all namespaces found in the backup"
	} else {
		s = strings.Join(spec.IncludedNamespaces, ", ")
	}
	namespaceInfo["included"] = s
	if len(spec.ExcludedNamespaces) == 0 {
		s = emptyDisplay
	} else {
		s = strings.Join(spec.ExcludedNamespaces, ", ")
	}
	namespaceInfo["excluded"] = s
	specInfo["namespaces"] = namespaceInfo

	// resources
	resourcesInfo := map[string]string{}
	if len(spec.IncludedResources) == 0 {
		s = "*"
	} else {
		s = strings.Join(spec.IncludedResources, ", ")
	}
	resourcesInfo["included"] = s
	if len(spec.ExcludedResources) == 0 {
		s = emptyDisplay
	} else {
		s = strings.Join(spec.ExcludedResources, ", ")
	}
	resourcesInfo["excluded"] = s
	resourcesInfo["clusterScoped"] = BoolPointerString(spec.IncludeClusterResources, "excluded", "included", "auto")
	specInfo["resources"] = resourcesInfo

	// namespace mappings
	if len(spec.NamespaceMapping) > 0 {
		specInfo["namespaceMappings"] = spec.NamespaceMapping
	} else {
		specInfo["namespaceMappings"] = emptyDisplay
	}

	// label selector
	s = emptyDisplay
	if spec.LabelSelector != nil {
		s = metav1.FormatLabelSelector(spec.LabelSelector)
	}
	specInfo["labelSelector"] = s

	// or label selectors
	if len(spec.OrLabelSelectors) == 0 {
		specInfo["orLabelSelectors"] = emptyDisplay
	} else {
		orSelectors := make([]string, 0, len(spec.OrLabelSelectors))
		for _, v := range spec.OrLabelSelectors {
			orSelectors = append(orSelectors, metav1.FormatLabelSelector(v))
		}
		specInfo["orLabelSelectors"] = strings.Join(orSelectors, " or ")
	}

	specInfo["restorePVs"] = BoolPointerString(spec.RestorePVs, "false", "true", "auto")

	// existing resource policy
	if spec.ExistingResourcePolicy != "" {
		specInfo["existingResourcePolicy"] = string(spec.ExistingResourcePolicy)
	} else {
		specInfo["existingResourcePolicy"] = emptyDisplay
	}

	// existing volume data policy
	if spec.ExistingVolumeDataPolicy != "" {
		specInfo["existingVolumeDataPolicy"] = string(spec.ExistingVolumeDataPolicy)
	} else {
		specInfo["existingVolumeDataPolicy"] = emptyDisplay
	}

	specInfo["itemOperationTimeout"] = spec.ItemOperationTimeout.Duration.String()
	specInfo["preserveNodePorts"] = BoolPointerString(spec.PreserveNodePorts, "false", "true", "auto")

	// resource modifier
	if spec.ResourceModifier != nil {
		specInfo["resourceModifier"] = describeResourceModifierInSF(spec.ResourceModifier)
	}

	// resource policy
	if spec.ResourcePolicy != nil {
		specInfo["resourcePolicy"] = map[string]any{
			"type": spec.ResourcePolicy.Kind,
			"name": spec.ResourcePolicy.Name,
		}
	}

	// uploader config
	if spec.UploaderConfig != nil {
		uploaderConfig := map[string]any{}
		if boolptr.IsSetToTrue(spec.UploaderConfig.WriteSparseFiles) {
			uploaderConfig["writeSparseFiles"] = true
		}
		if spec.UploaderConfig.ParallelFilesDownload > 0 {
			uploaderConfig["parallelFilesDownload"] = spec.UploaderConfig.ParallelFilesDownload
		}
		specInfo["uploaderConfig"] = uploaderConfig
	}

	d.Describe("spec", specInfo)
}

func describeResourceModifierInSF(resModifier *corev1api.TypedLocalObjectReference) map[string]any {
	return map[string]any{
		"type": resModifier.Kind,
		"name": resModifier.Name,
	}
}

func describePodVolumeRestoresInSF(d *StructuredDescriber, restores []velerov1api.PodVolumeRestore, details bool) {
	if len(restores) == 0 {
		d.Describe("podVolumeRestores", "<none included>")
		return
	}

	uploaderType := restores[0].Spec.UploaderType
	podVolumeInfo := map[string]any{
		"uploaderType": uploaderType,
	}

	restoresByPhase := groupRestoresByPhase(restores)

	for _, phase := range []string{
		string(velerov1api.PodVolumeRestorePhaseCompleted),
		string(velerov1api.PodVolumeRestorePhaseCanceled),
		string(velerov1api.PodVolumeRestorePhaseFailed),
		"In Progress",
		string(velerov1api.PodVolumeRestorePhasePrepared),
		string(velerov1api.PodVolumeRestorePhaseAccepted),
		string(velerov1api.PodVolumeRestorePhaseNew),
	} {
		if len(restoresByPhase[phase]) == 0 {
			continue
		}
		if !details {
			podVolumeInfo[phase] = len(restoresByPhase[phase])
			continue
		}

		restoresByPod := new(volumesByPod)
		for _, restore := range restoresByPhase[phase] {
			restoresByPod.Add(restore.Spec.Pod.Namespace, restore.Spec.Pod.Name, restore.Spec.Volume, phase, restore.Status.Progress, nil)
		}

		podEntries := make([]map[string]string, 0)
		for _, restoreGroup := range restoresByPod.Sorted() {
			podEntries = append(podEntries, map[string]string{
				restoreGroup.label: strings.Join(restoreGroup.volumes, ", "),
			})
		}
		podVolumeInfo[phase] = podEntries
	}

	d.Describe("podVolumeRestores", podVolumeInfo)
}

func describeRestoreCSISnapshotsInSF(ctx context.Context, kbClient kbclient.Client, d *StructuredDescriber, restore *velerov1api.Restore, details bool, insecureSkipTLSVerify bool, caCertFile string, bslCACert string, encryptionKey string) {
	buf := new(bytes.Buffer)
	if err := downloadrequest.StreamWithBSLCACert(ctx, kbClient, restore.Namespace, restore.Name, velerov1api.DownloadTargetKindRestoreVolumeInfo,
		buf, downloadRequestTimeout, insecureSkipTLSVerify, caCertFile, bslCACert, encryptionKey); err != nil {
		if !errors.Is(err, downloadrequest.ErrNotFound) {
			d.Describe("csiSnapshotRestores", fmt.Sprintf("<error getting restore volume info: %v>", err))
		}
		return
	}

	describeCSISnapshotsRestoresFromReader(d, buf, details)
}

func describeCSISnapshotsRestoresFromReader(d *StructuredDescriber, r io.Reader, details bool) {
	var restoreVolInfo []volume.RestoreVolumeInfo
	if err := json.NewDecoder(r).Decode(&restoreVolInfo); err != nil {
		d.Describe("csiSnapshotRestores", fmt.Sprintf("<error reading restore volume info: %v>", err))
		return
	}
	describeCSISnapshotsRestoresInSF(d, restoreVolInfo, details)
}

func describeCSISnapshotsRestoresInSF(d *StructuredDescriber, restoreVolInfo []volume.RestoreVolumeInfo, details bool) {
	var nonDMInfoList, dmInfoList []volume.RestoreVolumeInfo
	for _, info := range restoreVolInfo {
		if info.RestoreMethod != volume.CSISnapshot {
			continue
		}
		if info.SnapshotDataMoved {
			dmInfoList = append(dmInfoList, info)
		} else {
			nonDMInfoList = append(nonDMInfoList, info)
		}
	}

	if len(nonDMInfoList) == 0 && len(dmInfoList) == 0 {
		d.Describe("csiSnapshotRestores", "<none included>")
		return
	}

	csiRestores := map[string]any{}

	for _, info := range nonDMInfoList {
		key := fmt.Sprintf("%s/%s", info.PVCNamespace, info.PVCName)
		if details {
			if info.CSISnapshotInfo == nil {
				csiRestores[key] = map[string]any{
					"snapshot": "<CSI snapshot info not found>",
				}
				continue
			}
			csiRestores[key] = map[string]any{
				"snapshot": map[string]any{
					"snapshotContentName": info.CSISnapshotInfo.VSCName,
					"storageSnapshotID":   info.CSISnapshotInfo.SnapshotHandle,
					"csiDriver":           info.CSISnapshotInfo.Driver,
				},
			}
		} else {
			csiRestores[key] = map[string]any{
				"snapshot": "specify --details for more information",
			}
		}
	}

	for _, info := range dmInfoList {
		key := fmt.Sprintf("%s/%s", info.PVCNamespace, info.PVCName)
		if details {
			if info.SnapshotDataMovementInfo == nil {
				csiRestores[key] = map[string]any{
					"dataMovement": "<snapshot data movement info not found>",
				}
				continue
			}
			dmInfo := map[string]any{
				"operationID":  info.SnapshotDataMovementInfo.OperationID,
				"dataMover":    info.SnapshotDataMovementInfo.DataMover,
				"uploaderType": info.SnapshotDataMovementInfo.UploaderType,
			}
			if info.RestoreType != "" {
				restoreType := info.RestoreType
				if info.FallbackFull {
					restoreType += " (fallen back to Full)"
				}

				dmInfo["restoreType"] = restoreType
			}
			if info.SnapshotDataMovementInfo.Size > 0 {
				dmInfo["size"] = info.SnapshotDataMovementInfo.Size
			}
			if info.SnapshotDataMovementInfo.IncrementalSize != nil {
				dmInfo["incrementalSize"] = *info.SnapshotDataMovementInfo.IncrementalSize
			}
			if len(info.Activities) > 0 {
				dmInfo["activities"] = info.Activities
			}
			csiRestores[key] = map[string]any{
				"dataMovement": dmInfo,
			}
		} else {
			csiRestores[key] = map[string]any{
				"dataMovement": "specify --details for more information",
			}
		}
	}

	d.Describe("csiSnapshotRestores", csiRestores)
}

func describeRestoreResultsInSF(ctx context.Context, kbClient kbclient.Client, d *StructuredDescriber, restore *velerov1api.Restore, insecureSkipTLSVerify bool, caCertPath string, bslCACert string, encryptionKey string) {
	if restore.Status.Warnings == 0 && restore.Status.Errors == 0 {
		return
	}

	var buf bytes.Buffer
	warnings, errs := make(map[string]any), make(map[string]any)
	defer func() {
		if restore.Status.Warnings > 0 {
			d.Describe("warnings", warnings)
		}
		if restore.Status.Errors > 0 {
			d.Describe("errors", errs)
		}
	}()

	if err := downloadrequest.StreamWithBSLCACert(ctx, kbClient, restore.Namespace, restore.Name, velerov1api.DownloadTargetKindRestoreResults, &buf, downloadRequestTimeout, insecureSkipTLSVerify, caCertPath, bslCACert, encryptionKey); err != nil {
		if restore.Status.Warnings > 0 {
			warnings["errorGettingWarnings"] = fmt.Sprintf("<error getting warnings: %v>", err)
		}
		if restore.Status.Errors > 0 {
			errs["errorGettingErrors"] = fmt.Sprintf("<error getting errors: %v>", err)
		}
		return
	}

	describeRestoreResultsFromReader(warnings, errs, &buf, restore)
}

func describeRestoreResultsFromReader(warnings, errs map[string]any, r io.Reader, restore *velerov1api.Restore) {
	var resultMap map[string]results.Result
	if err := json.NewDecoder(r).Decode(&resultMap); err != nil {
		if restore.Status.Warnings > 0 {
			warnings["errorDecodingWarnings"] = fmt.Sprintf("<error decoding warnings: %v>", err)
		}
		if restore.Status.Errors > 0 {
			errs["errorDecodingErrors"] = fmt.Sprintf("<error decoding errors: %v>", err)
		}
		return
	}

	if restore.Status.Warnings > 0 {
		describeResultInSF(warnings, resultMap["warnings"])
	}
	if restore.Status.Errors > 0 {
		describeResultInSF(errs, resultMap["errors"])
	}
}

func describeRestoreItemOperationsInSF(ctx context.Context, kbClient kbclient.Client, d *StructuredDescriber, restore *velerov1api.Restore, details bool, insecureSkipTLSVerify bool, caCertPath string, bslCACert string, encryptionKey string) {
	status := restore.Status
	if status.RestoreItemOperationsAttempted == 0 {
		return
	}

	opsInfo := map[string]any{
		"attempted": status.RestoreItemOperationsAttempted,
		"completed": status.RestoreItemOperationsCompleted,
		"failed":    status.RestoreItemOperationsFailed,
	}

	if !details {
		d.Describe("restoreItemOperations", opsInfo)
		return
	}

	buf := new(bytes.Buffer)
	if err := downloadrequest.StreamWithBSLCACert(ctx, kbClient, restore.Namespace, restore.Name, velerov1api.DownloadTargetKindRestoreItemOperations, buf, downloadRequestTimeout, insecureSkipTLSVerify, caCertPath, bslCACert, encryptionKey); err != nil {
		opsInfo["errorGettingOperations"] = fmt.Sprintf("<error getting operation info: %v>", err)
		d.Describe("restoreItemOperations", opsInfo)
		return
	}

	describeRestoreItemOperationsFromReader(d, opsInfo, buf)
}

func describeRestoreItemOperationsFromReader(d *StructuredDescriber, opsInfo map[string]any, r io.Reader) {
	var operations []*itemoperation.RestoreOperation
	if err := json.NewDecoder(r).Decode(&operations); err != nil {
		opsInfo["errorReadingOperations"] = fmt.Sprintf("<error reading operation info: %v>", err)
		d.Describe("restoreItemOperations", opsInfo)
		return
	}

	opsList := make([]map[string]any, 0, len(operations))
	for _, op := range operations {
		opsList = append(opsList, describeRestoreItemOperationInSF(op))
	}
	opsInfo["operations"] = opsList
	d.Describe("restoreItemOperations", opsInfo)
}

func describeRestoreItemOperationInSF(op *itemoperation.RestoreOperation) map[string]any {
	opEntry := map[string]any{
		"resource":                fmt.Sprintf("%s %s/%s", op.Spec.ResourceIdentifier, op.Spec.ResourceIdentifier.Namespace, op.Spec.ResourceIdentifier.Name),
		"restoreItemActionPlugin": op.Spec.RestoreItemAction,
		"operationID":             op.Spec.OperationID,
		"phase":                   op.Status.Phase,
	}
	if op.Status.Error != "" {
		opEntry["error"] = op.Status.Error
	}
	if op.Status.NTotal > 0 || op.Status.NCompleted > 0 {
		opEntry["progress"] = map[string]any{
			"completed": op.Status.NCompleted,
			"total":     op.Status.NTotal,
			"units":     op.Status.OperationUnits,
		}
	}
	if op.Status.Description != "" {
		opEntry["progressDescription"] = op.Status.Description
	}
	if op.Status.Created != nil {
		opEntry["created"] = op.Status.Created.String()
	}
	if op.Status.Started != nil {
		opEntry["started"] = op.Status.Started.String()
	}
	if op.Status.Updated != nil {
		opEntry["updated"] = op.Status.Updated.String()
	}
	return opEntry
}

func describeRestoreResourceListInSF(ctx context.Context, kbClient kbclient.Client, d *StructuredDescriber, restore *velerov1api.Restore, insecureSkipTLSVerify bool, caCertPath string, bslCACert string, encryptionKey string) {
	buf := new(bytes.Buffer)
	if err := downloadrequest.StreamWithBSLCACert(ctx, kbClient, restore.Namespace, restore.Name, velerov1api.DownloadTargetKindRestoreResourceList, buf, downloadRequestTimeout, insecureSkipTLSVerify, caCertPath, bslCACert, encryptionKey); err != nil {
		if errors.Is(err, downloadrequest.ErrNotFound) {
			d.Describe("resourceList", "<restore resource list not found>")
		} else {
			d.Describe("resourceList", fmt.Sprintf("<error getting restore resource list: %v>", err))
		}
		return
	}

	describeRestoreResourceListFromReader(d, buf)
}

func describeRestoreResourceListFromReader(d *StructuredDescriber, r io.Reader) {
	var resourceList map[string][]string
	if err := json.NewDecoder(r).Decode(&resourceList); err != nil {
		d.Describe("resourceList", fmt.Sprintf("<error reading restore resource list: %v>", err))
		return
	}

	d.Describe("resourceList", resourceList)
}
