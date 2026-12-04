package agent

import (
	"context"

	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
)

// ConfigDelivery binds the verified snapshot to its live Control session.
// Taking an ordinary persisted configuration never creates a delivery.
type ConfigDelivery struct {
	snapshot *agentv1pb.ConfigSnapshot
	proof    *configDeliveryProof
}

type configDeliveryProof struct {
	live       context.Context
	snapshot   *agentv1pb.ConfigSnapshot
	revision   uint64
	hash       string
	epoch      uint64
	forwarding bool
}

type configDeliveryKey struct{}

// Snapshot returns the configuration supplied by the Control stream.
func (d ConfigDelivery) Snapshot() *agentv1pb.ConfigSnapshot { return d.snapshot }

// ApplyContext carries the verified delivery through the regular apply path.
// The ordinary configuration can still be applied after transport loss.
func (d ConfigDelivery) ApplyContext(ctx context.Context) context.Context {
	if d.proof == nil {
		return ctx
	}
	return context.WithValue(ctx, configDeliveryKey{}, d.proof)
}

// LiveConfigDelivery returns the exact Control delivery, its process-local
// session generation, and the R30 opt-in for the active session. Its context
// is canceled if a new snapshot supersedes it or that session ends.
func LiveConfigDelivery(ctx context.Context) (live context.Context, snapshot *agentv1pb.ConfigSnapshot, epoch uint64, forwarding bool) {
	proof, ok := ctx.Value(configDeliveryKey{}).(*configDeliveryProof)
	if !ok || proof.live.Err() != nil || ctx.Err() != nil ||
		proof.revision != proof.snapshot.GetConfigRevision() || proof.hash != proof.snapshot.GetConfigHash() {
		return nil, nil, 0, false
	}
	return proof.live, proof.snapshot, proof.epoch, proof.forwarding
}

// SameConfigApplier can revalidate forwarding on a new live delivery of
// already applied ordinary configuration without restarting other services.
type SameConfigApplier interface {
	ApplySameConfig(ctx context.Context, snapshot *agentv1pb.ConfigSnapshot) error
}
