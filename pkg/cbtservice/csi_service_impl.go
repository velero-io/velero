/*
Copyright The Velero Contributors.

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

package cbtservice

import (
	"context"
	"fmt"

	snapshotmetadataservicev1beta1 "github.com/kubernetes-csi/external-snapshot-metadata/client/apis/snapshotmetadataservice/v1beta1"
	"github.com/kubernetes-csi/external-snapshot-metadata/pkg/iterator"
	"github.com/sirupsen/logrus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/rest"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
)

var (
	buildClients        = iterator.BuildClients
	getSnapshotMetadata = iterator.GetSnapshotMetadata
)

type emitterImpl struct {
	logger         logrus.FieldLogger
	recordCallBack func([]Range) error
}

func (e *emitterImpl) SnapshotMetadataIteratorRecord(recordNumber int, metadata iterator.IteratorMetadata) error {
	for _, b := range metadata.BlockMetadata {
		// Offset and size should not be negative, if they are, it indicates some error in the metadata and we should return error to stop the iteration.
		if b.ByteOffset < 0 || b.SizeBytes < 0 {
			return fmt.Errorf("invalid CBT metadata: offset: %v, size %v", b.ByteOffset, b.SizeBytes)
		}

		e.logger.Debugf("recording metadata for record number %d, offset: %v, size: %v",
			recordNumber, b.ByteOffset, b.SizeBytes)

		if err := e.recordCallBack([]Range{{Offset: uint64(b.ByteOffset), Length: uint64(b.SizeBytes)}}); err != nil {
			return err
		}
	}

	return nil
}

func (e *emitterImpl) SnapshotMetadataIteratorDone(numberRecords int) error {
	e.logger.Infof("finished iterating snapshot metadata, total number of records: %d", numberRecords)

	return nil
}

type ServiceImpl struct {
	logger       logrus.FieldLogger
	vsNamespace  string
	SAName       string
	clientConfig *rest.Config
}

func NewService(
	logger logrus.FieldLogger,
	vsNamespace,
	saName string,
	clientConfig *rest.Config,
) Service {
	return &ServiceImpl{
		logger:       logger,
		vsNamespace:  vsNamespace,
		SAName:       saName,
		clientConfig: clientConfig,
	}
}

func (s *ServiceImpl) GetAllocatedBlocks(ctx context.Context, snapshot string, record func([]Range) error) error {
	clients, err := buildClients(s.clientConfig)
	if err != nil {
		return err
	}

	saNamespace := ""
	if s.SAName != "" {
		// The SA is created in the same namespace as Velero server. vsNamespace is the namespace of Velero	server.
		saNamespace = s.vsNamespace
	}

	args := iterator.Args{
		SnapshotName: snapshot,
		Emitter: &emitterImpl{
			logger:         s.logger,
			recordCallBack: record,
		},

		Clients:         clients,
		Namespace:       s.vsNamespace, // DataUpload is created in the same namespace as Velero server. vsNamespace is the namespace of the Velero server.
		SANamespace:     saNamespace,
		SAName:          s.SAName,
		TokenExpirySecs: iterator.DefaultTokenExpirySeconds,
		MaxResults:      0, // If 0 then the CSI driver decides the value.
	}

	return getSnapshotMetadata(ctx, args)
}

func (s *ServiceImpl) GetChangedBlocks(ctx context.Context, snapshot string, changeID string, record func([]Range) error) error {
	clients, err := buildClients(s.clientConfig)
	if err != nil {
		return err
	}

	saNamespace := ""
	if s.SAName != "" {
		// The SA is created in the same namespace as Velero server. vsNamespace is the namespace of Velero	server.
		saNamespace = s.vsNamespace
	}

	args := iterator.Args{
		SnapshotName:   snapshot,
		PrevSnapshotID: changeID,
		Emitter: &emitterImpl{
			logger:         s.logger,
			recordCallBack: record,
		},

		Clients:         clients,
		Namespace:       s.vsNamespace,
		SANamespace:     saNamespace,
		SAName:          s.SAName,
		TokenExpirySecs: iterator.DefaultTokenExpirySeconds,
		MaxResults:      0, // If 0 then the CSI driver decides the value.
	}

	return getSnapshotMetadata(ctx, args)
}

// DriverRequiresBaseSnapshotForDelta returns spec.requireBaseSnapshotForDelta
// of the SnapshotMetadataService of the CSI driver, the cluster-scoped object
// named after the driver: the driver's declaration of whether it needs the
// base snapshot to compute a delta. It returns nil -- not set -- when the
// driver does not set the field, when the installed CRD predates the field
// (the API server prunes it), when the driver has no SnapshotMetadataService
// or the cluster no CRD, and when the object cannot be read; a failed read is
// logged as a warning and never fails the backup.
func DriverRequiresBaseSnapshotForDelta(ctx context.Context, c crclient.Client, driver string, log logrus.FieldLogger) *bool {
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
	RetentionDecidedByDriver  = "the CSI driver's SnapshotMetadataService"
	RetentionDecidedByPolicy  = "the volume policy"
	RetentionDecidedByDefault = "the default"
)

// DecideBaseSnapshotRetention applies the precedence of the retention
// decision. The driver's declaration, spec.requireBaseSnapshotForDelta of its
// SnapshotMetadataService, decides when it is set, true or false: the driver
// is the authority on how it computes a delta. Otherwise the
// requireBaseSnapshotForDelta parameter of the volume policy decides, and
// without it the snapshot is not retained, today's behavior. It returns the
// decision, the source that made it, and whether the volume policy set a
// different value that is ignored.
func DecideBaseSnapshotRetention(driver, policy *bool) (retain bool, decidedBy string, policyIgnored bool) {
	switch {
	case driver != nil:
		return *driver, RetentionDecidedByDriver, policy != nil && *policy != *driver
	case policy != nil:
		return *policy, RetentionDecidedByPolicy, false
	default:
		return false, RetentionDecidedByDefault, false
	}
}
