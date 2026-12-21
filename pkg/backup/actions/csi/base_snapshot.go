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

	snapshotmetadataservicev1beta1 "github.com/kubernetes-csi/external-snapshot-metadata/client/apis/snapshotmetadataservice/v1beta1"
	"github.com/sirupsen/logrus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
)

// driverRequiresBaseSnapshotForDelta returns spec.requireBaseSnapshotForDelta
// of the SnapshotMetadataService of the CSI driver, the cluster-scoped object
// named after the driver: the driver's declaration of whether it needs the
// base snapshot to compute a delta. It returns nil -- not set -- when the
// driver does not set the field, when the installed CRD predates the field
// (the API server prunes it), when the driver has no SnapshotMetadataService
// or the cluster no CRD, and when the object cannot be read; a failed read is
// logged as a warning and never fails the backup.
func driverRequiresBaseSnapshotForDelta(ctx context.Context, c crclient.Client, driver string, log logrus.FieldLogger) *bool {
	if c == nil || driver == "" {
		return nil
	}
	sms := &snapshotmetadataservicev1beta1.SnapshotMetadataService{}
	if err := c.Get(ctx, crclient.ObjectKey{Name: driver}, sms); err != nil {
		if !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err) {
			log.WithError(err).Warnf("Failed to read the SnapshotMetadataService of CSI driver %s, its requireBaseSnapshotForDelta is treated as not set", driver)
		}
		return nil
	}
	return sms.Spec.RequireBaseSnapshotForDelta
}

// Sources of the base snapshot retention decision, named in the backup log.
const (
	retentionDecidedByDriver  = "the CSI driver's SnapshotMetadataService"
	retentionDecidedByPolicy  = "the volume policy"
	retentionDecidedByDefault = "the default"
)

// decideBaseSnapshotRetention applies the precedence of the retention
// decision. The driver's declaration, spec.requireBaseSnapshotForDelta of its
// SnapshotMetadataService, decides when it is set, true or false: the driver
// is the authority on how it computes a delta. Otherwise the
// requireBaseSnapshotForDelta parameter of the volume policy decides, and
// without it the snapshot is not retained, today's behavior. It returns the
// decision, the source that made it, and whether the volume policy set a
// different value that is ignored.
func decideBaseSnapshotRetention(driver, policy *bool) (retain bool, decidedBy string, policyIgnored bool) {
	switch {
	case driver != nil:
		return *driver, retentionDecidedByDriver, policy != nil && *policy != *driver
	case policy != nil:
		return *policy, retentionDecidedByPolicy, false
	default:
		return false, retentionDecidedByDefault, false
	}
}
