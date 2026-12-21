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
	"errors"
	"testing"

	snapshotmetadataservicev1beta1 "github.com/kubernetes-csi/external-snapshot-metadata/client/apis/snapshotmetadataservice/v1beta1"
	snapshotv1api "github.com/kubernetes-csi/external-snapshotter/client/v8/apis/volumesnapshot/v1"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	velerotest "github.com/velero-io/velero/pkg/test"
)

const smsTestDriver = "rbd.csi.ceph.com"

// snapshotMetadataService builds the SnapshotMetadataService of the test
// driver; a nil require leaves the field unset, as a CRD that predates it
// stores the object.
func snapshotMetadataService(require *bool) *snapshotmetadataservicev1beta1.SnapshotMetadataService {
	return &snapshotmetadataservicev1beta1.SnapshotMetadataService{
		ObjectMeta: metav1.ObjectMeta{Name: smsTestDriver},
		Spec: snapshotmetadataservicev1beta1.SnapshotMetadataServiceSpec{
			Address:                     "csi-snapshot-metadata.rook-ceph:6443",
			Audience:                    "velero",
			CACert:                      []byte("ca"),
			RequireBaseSnapshotForDelta: require,
		},
	}
}

// TestDecideBaseSnapshotRetention proves the precedence: the driver's
// declaration decides when set, true or false, and a volume policy parameter
// with a different value is reported as ignored; without the declaration the
// policy parameter decides; without either the snapshot is not retained.
func TestDecideBaseSnapshotRetention(t *testing.T) {
	for _, tc := range []struct {
		name              string
		driver            *bool
		policy            *bool
		wantRetain        bool
		wantSource        string
		wantPolicyIgnored bool
	}{
		{name: "driver true, policy unset", driver: ptr.To(true), wantRetain: true, wantSource: retentionDecidedByDriver},
		{name: "driver true, policy true", driver: ptr.To(true), policy: ptr.To(true), wantRetain: true, wantSource: retentionDecidedByDriver},
		{name: "driver true, policy false", driver: ptr.To(true), policy: ptr.To(false), wantRetain: true, wantSource: retentionDecidedByDriver, wantPolicyIgnored: true},
		{name: "driver false, policy unset", driver: ptr.To(false), wantRetain: false, wantSource: retentionDecidedByDriver},
		{name: "driver false, policy false", driver: ptr.To(false), policy: ptr.To(false), wantRetain: false, wantSource: retentionDecidedByDriver},
		{name: "driver false, policy true", driver: ptr.To(false), policy: ptr.To(true), wantRetain: false, wantSource: retentionDecidedByDriver, wantPolicyIgnored: true},
		{name: "driver unset, policy true", policy: ptr.To(true), wantRetain: true, wantSource: retentionDecidedByPolicy},
		{name: "driver unset, policy false", policy: ptr.To(false), wantRetain: false, wantSource: retentionDecidedByPolicy},
		{name: "driver unset, policy unset", wantRetain: false, wantSource: retentionDecidedByDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			retain, source, policyIgnored := decideBaseSnapshotRetention(tc.driver, tc.policy)
			assert.Equal(t, tc.wantRetain, retain)
			assert.Equal(t, tc.wantSource, source)
			assert.Equal(t, tc.wantPolicyIgnored, policyIgnored)
		})
	}
}

// TestPVCActionDecideBaseSnapshotRetention proves what the backup log shows
// for each decision: one line with the value and its source, a warning naming
// both values only when the volume policy differs from the driver, the read
// of the driver only for the block data mover, a failed read that warns and
// leaves the decision to the policy, and no retention for a VolumeGroupSnapshot
// member whichever source asks for it.
func TestPVCActionDecideBaseSnapshotRetention(t *testing.T) {
	groupName := "vgs-1"
	for _, tc := range []struct {
		name         string
		dataMover    string
		policy       *bool
		sms          *bool // nil: no SnapshotMetadataService object
		smsUnset     bool  // object present, field not set
		readErr      error
		groupMember  bool
		wantRetain   bool
		wantWarnings []string
		wantInfo     string
		wantReads    int
	}{
		{
			name: "driver true, no policy", dataMover: "velero-block", sms: ptr.To(true),
			wantRetain: true, wantInfo: "Base snapshot retention: true, decided by the CSI driver's SnapshotMetadataService", wantReads: 1,
		},
		{
			name: "driver true, policy false: the driver decides, one warning names both values", dataMover: "velero-block", sms: ptr.To(true), policy: ptr.To(false),
			wantRetain:   true,
			wantWarnings: []string{"The requireBaseSnapshotForDelta parameter of the volume policy is false, but the SnapshotMetadataService of CSI driver rbd.csi.ceph.com sets it to true; following the driver and ignoring the volume policy"},
			wantInfo:     "Base snapshot retention: true, decided by the CSI driver's SnapshotMetadataService", wantReads: 1,
		},
		{
			name: "driver false, policy true: the driver decides, one warning names both values", dataMover: "velero-block", sms: ptr.To(false), policy: ptr.To(true),
			wantRetain:   false,
			wantWarnings: []string{"The requireBaseSnapshotForDelta parameter of the volume policy is true, but the SnapshotMetadataService of CSI driver rbd.csi.ceph.com sets it to false; following the driver and ignoring the volume policy"},
			wantInfo:     "Base snapshot retention: false, decided by the CSI driver's SnapshotMetadataService", wantReads: 1,
		},
		{
			name: "driver true, policy true: no warning", dataMover: "velero-block", sms: ptr.To(true), policy: ptr.To(true),
			wantRetain: true, wantInfo: "Base snapshot retention: true, decided by the CSI driver's SnapshotMetadataService", wantReads: 1,
		},
		{
			name: "field not set, policy true: the policy decides", dataMover: "velero-block", smsUnset: true, policy: ptr.To(true),
			wantRetain: true, wantInfo: "Base snapshot retention: true, decided by the volume policy", wantReads: 1,
		},
		{
			name: "no SnapshotMetadataService, no policy", dataMover: "velero-block",
			wantRetain: false, wantInfo: "Base snapshot retention: false, decided by the default", wantReads: 1,
		},
		{
			name: "failed read, policy true: warning, the policy decides", dataMover: "velero-block", readErr: errors.New("forbidden"), policy: ptr.To(true),
			wantRetain:   true,
			wantWarnings: []string{"Failed to read the SnapshotMetadataService of CSI driver rbd.csi.ceph.com, its requireBaseSnapshotForDelta is treated as not set"},
			wantInfo:     "Base snapshot retention: true, decided by the volume policy", wantReads: 1,
		},
		{
			name: "file system data mover, policy true: ignored with a warning, the driver is not read", dataMover: "velero", sms: ptr.To(true), policy: ptr.To(true),
			wantRetain:   false,
			wantWarnings: []string{`The "requireBaseSnapshotForDelta" parameter of the volume policy is only supported for the "velero-block" data mover, but the volume is backed up by "velero"; ignoring it`},
		},
		{
			name: "file system data mover, driver true, no policy: not read, no log", dataMover: "velero", sms: ptr.To(true),
			wantRetain: false,
		},
		{
			name: "group member, driver true: not retained, said in a log line", dataMover: "velero-block", sms: ptr.To(true), groupMember: true,
			wantRetain: false, wantInfo: "Base snapshot retention: false, VolumeSnapshot ns-1/vs-1 is a member of VolumeGroupSnapshot vgs-1", wantReads: 1,
		},
		{
			name: "group member, policy true: ignored with a warning", dataMover: "velero-block", smsUnset: true, policy: ptr.To(true), groupMember: true,
			wantRetain:   false,
			wantWarnings: []string{"The requireBaseSnapshotForDelta parameter of the volume policy is ignored for VolumeSnapshot ns-1/vs-1, which is a member of VolumeGroupSnapshot vgs-1; a group member's snapshot is released with the group and cannot be retained on its own"},
			wantInfo:     "Base snapshot retention: false, VolumeSnapshot ns-1/vs-1 is a member of VolumeGroupSnapshot vgs-1", wantReads: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var objs []runtime.Object
			switch {
			case tc.sms != nil:
				objs = append(objs, snapshotMetadataService(tc.sms))
			case tc.smsUnset:
				objs = append(objs, snapshotMetadataService(nil))
			}
			reads := 0
			c := interceptor.NewClient(velerotest.NewFakeControllerRuntimeClientBuilder(t).WithRuntimeObjects(objs...).Build(), interceptor.Funcs{
				Get: func(ctx context.Context, c crclient.WithWatch, key crclient.ObjectKey, obj crclient.Object, opts ...crclient.GetOption) error {
					reads++
					if tc.readErr != nil {
						return tc.readErr
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})

			vs := &snapshotv1api.VolumeSnapshot{ObjectMeta: metav1.ObjectMeta{Namespace: "ns-1", Name: "vs-1"}}
			vsc := &snapshotv1api.VolumeSnapshotContent{Spec: snapshotv1api.VolumeSnapshotContentSpec{Driver: smsTestDriver}}
			if tc.groupMember {
				vs.Status = &snapshotv1api.VolumeSnapshotStatus{VolumeGroupSnapshotName: ptr.To(groupName)}
				vsc.Status = &snapshotv1api.VolumeSnapshotContentStatus{VolumeGroupSnapshotHandle: ptr.To("group-handle")}
			}
			logger, hook := logrustest.NewNullLogger()
			logger.SetLevel(logrus.DebugLevel)
			p := &pvcBackupItemAction{log: logger, crClient: c}

			assert.Equal(t, tc.wantRetain, p.decideBaseSnapshotRetention(tc.policy, tc.dataMover, vs, vsc, logger))
			assert.Equal(t, tc.wantReads, reads)

			var warnings []string
			var infos []string
			for _, entry := range hook.AllEntries() {
				switch entry.Level {
				case logrus.WarnLevel:
					warnings = append(warnings, entry.Message)
				case logrus.InfoLevel:
					infos = append(infos, entry.Message)
				}
			}
			assert.Equal(t, tc.wantWarnings, warnings)
			if tc.wantInfo != "" {
				assert.Contains(t, infos, tc.wantInfo)
			}
		})
	}
}

// TestDriverRequiresBaseSnapshotForDelta proves the read of the driver's
// guidance: the field when set, and no guidance -- nil -- when it is unset or
// pruned by a CRD that predates it, when the driver has no
// SnapshotMetadataService, when the cluster has no such CRD, or when the read
// fails, which is logged.
func TestDriverRequiresBaseSnapshotForDelta(t *testing.T) {
	for _, tc := range []struct {
		name     string
		objs     []runtime.Object
		getErr   error
		want     *bool
		wantWarn bool
	}{
		{name: "field true", objs: []runtime.Object{snapshotMetadataService(ptr.To(true))}, want: ptr.To(true)},
		{name: "field false", objs: []runtime.Object{snapshotMetadataService(ptr.To(false))}, want: ptr.To(false)},
		{name: "field unset, or pruned by a CRD that predates it", objs: []runtime.Object{snapshotMetadataService(nil)}},
		{name: "no SnapshotMetadataService for the driver"},
		{name: "no SnapshotMetadataService CRD in the cluster", getErr: &meta.NoKindMatchError{GroupKind: snapshotmetadataservicev1beta1.SchemeGroupVersion.WithKind("SnapshotMetadataService").GroupKind()}},
		{name: "the read fails", getErr: errors.New("forbidden"), wantWarn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c crclient.Client = velerotest.NewFakeControllerRuntimeClientBuilder(t).WithRuntimeObjects(tc.objs...).Build()
			if tc.getErr != nil {
				c = interceptor.NewClient(c.(crclient.WithWatch), interceptor.Funcs{
					Get: func(context.Context, crclient.WithWatch, crclient.ObjectKey, crclient.Object, ...crclient.GetOption) error {
						return tc.getErr
					},
				})
			}
			logger, hook := logrustest.NewNullLogger()

			assert.Equal(t, tc.want, driverRequiresBaseSnapshotForDelta(t.Context(), c, smsTestDriver, logger))
			warned := false
			for _, entry := range hook.AllEntries() {
				warned = warned || entry.Level == logrus.WarnLevel
			}
			assert.Equal(t, tc.wantWarn, warned)
		})
	}
}
