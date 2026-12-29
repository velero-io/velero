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
	"errors"
	"testing"

	snapshotmetadataservicev1beta1 "github.com/kubernetes-csi/external-snapshot-metadata/client/apis/snapshotmetadataservice/v1beta1"
	"github.com/kubernetes-csi/external-snapshot-metadata/pkg/api"
	"github.com/kubernetes-csi/external-snapshot-metadata/pkg/iterator"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	velerotest "github.com/velero-io/velero/pkg/test"
)

func TestEmitterImplSnapshotMetadataIteratorRecord(t *testing.T) {
	t.Run("records block metadata as ranges", func(t *testing.T) {
		var got [][]Range
		emitter := &emitterImpl{
			logger: logrus.New(),
			recordCallBack: func(ranges []Range) error {
				got = append(got, ranges)
				return nil
			},
		}

		err := emitter.SnapshotMetadataIteratorRecord(7, iterator.IteratorMetadata{
			BlockMetadata: []*api.BlockMetadata{
				{ByteOffset: 10, SizeBytes: 20},
				{ByteOffset: 40, SizeBytes: 50},
			},
		})

		require.NoError(t, err)
		assert.Equal(t, [][]Range{
			{{Offset: 10, Length: 20}},
			{{Offset: 40, Length: 50}},
		}, got)
	})

	t.Run("rejects negative block metadata", func(t *testing.T) {
		callbackCalled := false
		emitter := &emitterImpl{
			logger: logrus.New(),
			recordCallBack: func(ranges []Range) error {
				callbackCalled = true
				return nil
			},
		}

		err := emitter.SnapshotMetadataIteratorRecord(3, iterator.IteratorMetadata{
			BlockMetadata: []*api.BlockMetadata{{ByteOffset: -1, SizeBytes: 20}},
		})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid CBT metadata")
		assert.False(t, callbackCalled)
	})

	t.Run("returns callback error", func(t *testing.T) {
		wantErr := errors.New("record failed")
		emitter := &emitterImpl{
			logger: logrus.New(),
			recordCallBack: func(ranges []Range) error {
				return wantErr
			},
		}

		err := emitter.SnapshotMetadataIteratorRecord(5, iterator.IteratorMetadata{
			BlockMetadata: []*api.BlockMetadata{{ByteOffset: 1, SizeBytes: 2}},
		})

		require.ErrorIs(t, err, wantErr)
	})
}

func TestEmitterImplSnapshotMetadataIteratorDone(t *testing.T) {
	emitter := &emitterImpl{logger: logrus.New()}
	assert.NoError(t, emitter.SnapshotMetadataIteratorDone(4))
}

func TestNewServiceInitializesFields(t *testing.T) {
	logger := logrus.New()
	cfg := &rest.Config{Host: "https://example.com"}

	svc := NewService(logger, "velero-ns", "velero-sa", cfg)

	impl, ok := svc.(*ServiceImpl)
	require.True(t, ok)
	assert.Same(t, logger, impl.logger)
	assert.Equal(t, "velero-ns", impl.vsNamespace)
	assert.Equal(t, "velero-sa", impl.SAName)
	assert.Same(t, cfg, impl.clientConfig)
}

func TestNewServiceForwardsSANameToArgs(t *testing.T) {
	originalBuildClients := buildClients
	originalGetSnapshotMetadata := getSnapshotMetadata
	t.Cleanup(func() {
		buildClients = originalBuildClients
		getSnapshotMetadata = originalGetSnapshotMetadata
	})

	buildClients = func(config *rest.Config) (iterator.Clients, error) {
		return iterator.Clients{}, nil
	}

	var capturedArgs iterator.Args
	getSnapshotMetadata = func(ctx context.Context, args iterator.Args) error {
		capturedArgs = args
		return nil
	}

	svc := NewService(logrus.New(), "velero-ns", "velero-sa", &rest.Config{Host: "https://example.com"})

	err := svc.GetAllocatedBlocks(t.Context(), "snap-1", func([]Range) error { return nil })
	require.NoError(t, err)
	assert.Equal(t, "velero-ns", capturedArgs.Namespace)
	assert.Equal(t, "velero-ns", capturedArgs.SANamespace)
	assert.Equal(t, "velero-sa", capturedArgs.SAName)
}

func TestServiceImplGetAllocatedBlocks(t *testing.T) {
	originalBuildClients := buildClients
	originalGetSnapshotMetadata := getSnapshotMetadata
	t.Cleanup(func() {
		buildClients = originalBuildClients
		getSnapshotMetadata = originalGetSnapshotMetadata
	})

	t.Run("build clients error is returned", func(t *testing.T) {
		wantErr := errors.New("build clients failed")
		getSnapshotCalled := false
		buildClients = func(config *rest.Config) (iterator.Clients, error) {
			return iterator.Clients{}, wantErr
		}
		getSnapshotMetadata = func(ctx context.Context, args iterator.Args) error {
			getSnapshotCalled = true
			return nil
		}

		service := &ServiceImpl{logger: logrus.New(), clientConfig: &rest.Config{Host: "https://example.com"}}

		err := service.GetAllocatedBlocks(t.Context(), "snap-1", func([]Range) error { return nil })

		require.ErrorIs(t, err, wantErr)
		assert.False(t, getSnapshotCalled)
	})

	t.Run("forwards args and callback", func(t *testing.T) {
		cfg := &rest.Config{Host: "https://example.com"}
		fakeClients := iterator.Clients{}
		var capturedArgs iterator.Args
		var recorded [][]Range
		buildClients = func(config *rest.Config) (iterator.Clients, error) {
			assert.Same(t, cfg, config)
			return fakeClients, nil
		}
		getSnapshotMetadata = func(ctx context.Context, args iterator.Args) error {
			capturedArgs = args
			return args.Emitter.SnapshotMetadataIteratorRecord(1, iterator.IteratorMetadata{
				BlockMetadata: []*api.BlockMetadata{{ByteOffset: 11, SizeBytes: 22}},
			})
		}

		service := &ServiceImpl{
			logger:       logrus.New(),
			vsNamespace:  "velero-ns",
			SAName:       "sa-name",
			clientConfig: cfg,
		}

		err := service.GetAllocatedBlocks(t.Context(), "snap-1", func(ranges []Range) error {
			recorded = append(recorded, ranges)
			return nil
		})

		require.NoError(t, err)
		assert.Equal(t, fakeClients, capturedArgs.Clients)
		assert.Equal(t, "snap-1", capturedArgs.SnapshotName)
		assert.Empty(t, capturedArgs.PrevSnapshotName)
		assert.Equal(t, "velero-ns", capturedArgs.Namespace)
		assert.Equal(t, "velero-ns", capturedArgs.SANamespace)
		assert.Equal(t, "sa-name", capturedArgs.SAName)
		assert.Equal(t, iterator.DefaultTokenExpirySeconds, capturedArgs.TokenExpirySecs)
		assert.Zero(t, capturedArgs.MaxResults)
		assert.Equal(t, [][]Range{{{Offset: 11, Length: 22}}}, recorded)
	})
}

func TestServiceImplGetChangedBlocks(t *testing.T) {
	originalBuildClients := buildClients
	originalGetSnapshotMetadata := getSnapshotMetadata
	t.Cleanup(func() {
		buildClients = originalBuildClients
		getSnapshotMetadata = originalGetSnapshotMetadata
	})

	buildClients = func(config *rest.Config) (iterator.Clients, error) {
		return iterator.Clients{}, nil
	}

	t.Run("sets previous snapshot name", func(t *testing.T) {
		var capturedArgs iterator.Args
		getSnapshotMetadata = func(ctx context.Context, args iterator.Args) error {
			capturedArgs = args
			return nil
		}

		service := &ServiceImpl{
			logger:       logrus.New(),
			vsNamespace:  "velero-ns",
			SAName:       "sa-name",
			clientConfig: &rest.Config{Host: "https://example.com"},
		}

		err := service.GetChangedBlocks(t.Context(), "snap-2", "snap-1", func([]Range) error { return nil })

		require.NoError(t, err)
		assert.Equal(t, "snap-2", capturedArgs.SnapshotName)
		assert.Equal(t, "snap-1", capturedArgs.PrevSnapshotID)
		assert.Equal(t, "velero-ns", capturedArgs.Namespace)
		assert.Equal(t, iterator.DefaultTokenExpirySeconds, capturedArgs.TokenExpirySecs)
		assert.Zero(t, capturedArgs.MaxResults)
	})

	t.Run("returns snapshot metadata error", func(t *testing.T) {
		wantErr := errors.New("metadata failed")
		getSnapshotMetadata = func(ctx context.Context, args iterator.Args) error {
			return wantErr
		}

		service := &ServiceImpl{
			logger:       logrus.New(),
			clientConfig: &rest.Config{Host: "https://example.com"},
		}

		err := service.GetChangedBlocks(t.Context(), "snap-2", "snap-1", func([]Range) error { return nil })

		require.ErrorIs(t, err, wantErr)
	})
}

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
		{name: "driver true, policy unset", driver: ptr.To(true), wantRetain: true, wantSource: RetentionDecidedByDriver},
		{name: "driver true, policy true", driver: ptr.To(true), policy: ptr.To(true), wantRetain: true, wantSource: RetentionDecidedByDriver},
		{name: "driver true, policy false", driver: ptr.To(true), policy: ptr.To(false), wantRetain: true, wantSource: RetentionDecidedByDriver, wantPolicyIgnored: true},
		{name: "driver false, policy unset", driver: ptr.To(false), wantRetain: false, wantSource: RetentionDecidedByDriver},
		{name: "driver false, policy false", driver: ptr.To(false), policy: ptr.To(false), wantRetain: false, wantSource: RetentionDecidedByDriver},
		{name: "driver false, policy true", driver: ptr.To(false), policy: ptr.To(true), wantRetain: false, wantSource: RetentionDecidedByDriver, wantPolicyIgnored: true},
		{name: "driver unset, policy true", policy: ptr.To(true), wantRetain: true, wantSource: RetentionDecidedByPolicy},
		{name: "driver unset, policy false", policy: ptr.To(false), wantRetain: false, wantSource: RetentionDecidedByPolicy},
		{name: "driver unset, policy unset", wantRetain: false, wantSource: RetentionDecidedByDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			retain, source, policyIgnored := DecideBaseSnapshotRetention(tc.driver, tc.policy)
			assert.Equal(t, tc.wantRetain, retain)
			assert.Equal(t, tc.wantSource, source)
			assert.Equal(t, tc.wantPolicyIgnored, policyIgnored)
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

			assert.Equal(t, tc.want, DriverRequiresBaseSnapshotForDelta(t.Context(), c, smsTestDriver, logger))
			warned := false
			for _, entry := range hook.AllEntries() {
				warned = warned || entry.Level == logrus.WarnLevel
			}
			assert.Equal(t, tc.wantWarn, warned)
		})
	}
}
