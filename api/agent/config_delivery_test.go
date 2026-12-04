package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/AnixOps/anix-agent/v5/internal/legacyforwarding"
	agentcontrol "github.com/AnixOps/anix-control/sdk/agentcontrol"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
	"github.com/stretchr/testify/require"
)

type configDeliveryMesh struct{}

func (configDeliveryMesh) MeshSession(bool) {}

func TestConfigDeliveryFencesStaleOrReplacedAuthority(t *testing.T) {
	ctx := context.Background()
	plane := &DataPlane{
		ctx: ctx, now: time.Now, config: DataPlaneConfig{Mesh: configDeliveryMesh{}},
		session: DataPlaneSession{ID: "current"}, controlEpoch: 8, meshForwarding: true,
		configArrived: make(chan struct{}), streamUntil: make(map[string]time.Time),
	}
	makeSnapshot := func(revision uint64, document string) *agentv1pb.ConfigSnapshot {
		sum := sha256.Sum256([]byte(document))
		return &agentv1pb.ConfigSnapshot{
			ConfigRevision: revision, ConfigHash: hex.EncodeToString(sum[:]), ConfigJson: []byte(document),
			Format: ConfigFormatNodeConfigV1,
		}
	}

	first := makeSnapshot(10, "{\"mesh\":{\"networks\":[]}}")
	plane.receiveConfig("old", first)
	require.Nil(t, plane.pendingConfig.Snapshot())

	plane.receiveConfig("current", first)
	delivery, err := plane.TakeConfigDelivery(ctx)
	require.NoError(t, err)
	firstApply := delivery.ApplyContext(ctx)
	live, verified, epoch, forwarding := LiveConfigDelivery(firstApply)
	require.NotNil(t, live)
	require.Equal(t, first.GetConfigHash(), verified.GetConfigHash())
	require.Equal(t, uint64(8), epoch)
	require.True(t, forwarding)

	plane.receiveConfig("current", makeSnapshot(9, "{}"))
	plane.receiveConfig("current", makeSnapshot(10, "{}"))
	require.Nil(t, plane.pendingConfig.Snapshot())
	require.NoError(t, live.Err())

	plane.receiveConfig("current", makeSnapshot(11, "{}"))
	_, verified, _, _ = LiveConfigDelivery(firstApply)
	require.Nil(t, verified)
	delivery, err = plane.TakeConfigDelivery(ctx)
	require.NoError(t, err)

	nextApply := delivery.ApplyContext(ctx)
	_, verified, epoch, forwarding = LiveConfigDelivery(nextApply)
	require.Equal(t, uint64(11), verified.GetConfigRevision())
	require.Equal(t, uint64(8), epoch)
	require.True(t, forwarding)

	plane.sessionEnded("old")
	_, verified, _, _ = LiveConfigDelivery(nextApply)
	require.NotNil(t, verified)
	plane.sessionEnded("current")
	_, verified, _, _ = LiveConfigDelivery(nextApply)
	require.Nil(t, verified)
}

type sameConfigDeliveryRecorder struct {
	full, same int
	negotiated bool
}

func (r *sameConfigDeliveryRecorder) ApplyConfig(context.Context, *agentv1pb.ConfigSnapshot) error {
	r.full++
	return nil
}

func (r *sameConfigDeliveryRecorder) ApplySameConfig(ctx context.Context, _ *agentv1pb.ConfigSnapshot) error {
	r.same++
	_, _, _, r.negotiated = LiveConfigDelivery(ctx)
	return nil
}

func TestSameConfigPassesCurrentCapabilityLossWithoutReloadingOrdinaryConfig(t *testing.T) {
	document := []byte("{\"mesh\":{\"networks\":[]}}")
	sum := sha256.Sum256(document)
	snapshot := &agentv1pb.ConfigSnapshot{
		ConfigRevision: 10, ConfigHash: hex.EncodeToString(sum[:]), ConfigJson: document, Format: ConfigFormatNodeConfigV1,
	}
	recorder := &sameConfigDeliveryRecorder{}
	plane := &DataPlane{
		ctx: context.Background(), session: DataPlaneSession{ID: "replacement"}, controlEpoch: 11, active: true,
		config: DataPlaneConfig{Mesh: configDeliveryMesh{}, Config: recorder}, appliedConfig: snapshot,
		configArrived: make(chan struct{}),
	}
	plane.receiveConfig("replacement", snapshot)
	plane.applyPendingConfig()
	require.Equal(t, 1, recorder.same)
	require.Zero(t, recorder.full)
	require.False(t, recorder.negotiated)
}

func TestHelloForwardingFollowsCurrentKernelEligibility(t *testing.T) {
	eligible := false
	client := &Client{
		config: Config{Capabilities: []*agentv1pb.Capability{
			{Name: CapabilityMesh, Version: agentcontrol.CapabilityVersionV1},
			{Name: agentcontrol.CapabilityConfig, Version: agentcontrol.CapabilityVersionV1},
			{Name: agentcontrol.CapabilityPackageReports, Version: agentcontrol.CapabilityVersionV1},
			{Name: legacyforwarding.Feature, Version: agentcontrol.CapabilityVersionV1},
		}},
		dataPlane: &DataPlane{config: DataPlaneConfig{
			Mesh: configDeliveryMesh{}, Config: &sameConfigDeliveryRecorder{},
			MeshForwardingSupported: func() bool { return eligible },
		}},
	}
	offered := func() bool {
		return agentcontrol.HasCapabilityVersion(client.sessionCapabilities(), legacyforwarding.Feature, agentcontrol.CapabilityVersionV1)
	}
	require.False(t, offered(), "the static capability list cannot enable forwarding")
	eligible = true
	require.True(t, offered(), "the next Hello sees an eligible kernel")
	eligible = false
	require.False(t, offered(), "a reconnect drops the previous offer when kernel eligibility is lost")
}
