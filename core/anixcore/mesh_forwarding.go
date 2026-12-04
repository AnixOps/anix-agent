package anixcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"slices"

	agentapi "github.com/AnixOps/anix-agent/v5/api/agent"
	"github.com/AnixOps/anix-agent/v5/api/agent/state"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	"github.com/AnixOps/anix-agent/v5/internal/legacyforwarding"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
)

// meshForwardingSession identifies one live authenticated Control session and
// one running kernel. The eventual caller must allocate fresh local epochs
// when either endpoint changes.
type meshForwardingSession struct {
	control, kernel uint64
}

type meshForwardingCapabilities struct {
	session meshForwardingSession
	agent   []string // features explicitly negotiated on this Control session
	kernel  []string // features from this kernel's current /v1/status
}

type acceptedMeshSnapshot struct {
	// Set only by the live Control path, after the ordinary snapshot checks.
	controlSession uint64
	snapshot       *agentv1pb.ConfigSnapshot
}

// meshForwardingRevision is local compare-and-apply metadata. An acknowledgement
// of ordinary membership alone cannot advance it.
type meshForwardingRevision struct {
	generation uint64
	revision   uint64
	hash       string
}

type meshForwardingRequest struct {
	session  meshForwardingSession
	revision meshForwardingRevision
	method   string
	path     string
	body     json.RawMessage
	hasGrant bool
}

// assembleMeshForwardingRequest stages one whole PUT. The caller must supply
// the current session, its latest accepted Control snapshot, and the final
// ordinary network and region inputs under the same apply guard. For a hold,
// submitted and region must be the currently running ordinary configuration.
// Only a successful kernel apply could acknowledge the returned generation.
func assembleMeshForwardingRequest(
	current meshForwardingSession,
	capabilities meshForwardingCapabilities,
	accepted acceptedMeshSnapshot,
	last meshForwardingRevision,
	generation uint64,
	submitted []panel.MeshNetwork,
	take meshSections,
	region json.RawMessage,
	takeRegion bool,
) (meshForwardingRequest, error) {
	if current.control == 0 || current.kernel == 0 || capabilities.session != current ||
		!slices.Contains(capabilities.agent, legacyforwarding.Feature) ||
		!slices.Contains(capabilities.kernel, legacyforwarding.Feature) ||
		!slices.Contains(capabilities.kernel, meshFeature) ||
		!slices.Contains(capabilities.kernel, meshNativeKeysFeature) || !take.nativeKeys {
		return meshForwardingRequest{}, errors.New("current sessions do not support legacy forwarding")
	}

	snapshot := accepted.snapshot
	if snapshot == nil || accepted.controlSession != current.control || snapshot.GetConfigRevision() == 0 || !state.HashMatches(snapshot) {
		return meshForwardingRequest{}, errors.New("legacy forwarding requires the current authenticated Control snapshot")
	}
	revision := meshForwardingRevision{generation: generation, revision: snapshot.GetConfigRevision(), hash: snapshot.GetConfigHash()}
	if generation <= last.generation || revision.revision < last.revision ||
		(revision.revision == last.revision && revision.hash != last.hash) {
		return meshForwardingRequest{}, errors.New("stale legacy forwarding generation or Control revision")
	}

	document := snapshot.GetConfigJson()
	member, err := panel.ParseMesh(document)
	if err != nil {
		return meshForwardingRequest{}, errors.New("invalid legacy forwarding mesh member")
	}
	var original []panel.MeshNetwork
	if member != nil {
		original = member.Networks
	}
	var plan *legacyforwarding.Plan
	// A hold withdraws forwarding and ignores the delivered grant, even if
	// that grant would be invalid in an ordinary replacement.
	if member == nil || !member.Hold {
		plan, err = legacyforwarding.Parse(document, original)
		if err != nil {
			return meshForwardingRequest{}, err
		}
	}
	if plan != nil {
		if err := plan.Bind(original, submitted); err != nil {
			return meshForwardingRequest{}, err
		}
	}

	section, err := plan.CanonicalSection()
	if err != nil {
		return meshForwardingRequest{}, err
	}
	inputs := meshPutInputs{networks: submitted, region: region, take: take, takeRegion: takeRegion}
	encoded, err := forwardingBody(inputs, section)
	if err != nil {
		return meshForwardingRequest{}, err
	}
	return meshForwardingRequest{session: current, revision: revision, method: http.MethodPut,
		path: meshConfigPath, body: encoded, hasGrant: plan != nil}, nil
}

// meshForwardingState carries only local operation metadata. The kernel
// owns its active grants, and no grant is retained for replay.
type meshForwardingState struct {
	mayBeActive bool
	unsettled   bool                   // an upstream handler could still be applying the last PUT
	last        meshForwardingRevision // last definite apply
	issued      meshForwardingRevision // also fences an ambiguous exchange
}

var _ vCore.MeshForwardingApplier = (*Core)(nil)

// ApplyMeshForwarding owns the kernel selection, ordinary body, and result
// under the same guard as ordinary ApplyMesh and supervised restart.
func (c *Core) ApplyMeshForwarding(ctx context.Context, networks []panel.MeshNetwork, region json.RawMessage, mode vCore.MeshForwardingMode) (bool, error) {
	live, snapshot, control, negotiated := agentapi.LiveConfigDelivery(ctx)
	delivery := meshForwardingDelivery{live: live, snapshot: snapshot, control: control, negotiated: negotiated}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applyMeshForwardingLocked(ctx, networks, region, mode, delivery)
}

type meshForwardingDelivery struct {
	live       context.Context
	snapshot   *agentv1pb.ConfigSnapshot
	control    uint64
	negotiated bool
}

func (c *Core) applyMeshForwardingLocked(ctx context.Context, networks []panel.MeshNetwork, region json.RawMessage,
	mode vCore.MeshForwardingMode, delivery meshForwardingDelivery) (bool, error) {
	if c.meshForwarding.unsettled {
		return true, errors.New("anixcore mesh: the current kernel has an unsettled forwarding transaction")
	}
	features := c.forwardingFeaturesLocked()
	active := c.meshForwarding.mayBeActive
	if len(features) == 0 {
		if active {
			return true, errors.New("anixcore mesh: cannot confirm forwarding withdrawal on the current kernel")
		}
		return false, nil
	}

	if delivery.live == nil || delivery.live.Err() != nil || ctx.Err() != nil {
		if !active {
			return false, nil
		}
		// The selected kernel can continue enforcing its installed plan
		// during a Control outage. A local retry cannot replace that
		// configuration without authenticated replacement authority.
		if mode == vCore.MeshForwardingUnchanged && c.meshForwarding.last == c.meshForwarding.issued {
			return true, nil
		}
		if mode == vCore.MeshForwardingReplace && c.meshApplied != nil && c.meshForwarding.last == c.meshForwarding.issued &&
			reflect.DeepEqual(c.meshApplied.body(), c.meshPutInputs(networks, region).body()) {
			return true, nil
		}
		return true, errors.New("anixcore mesh: forwarding replacement awaits a live configuration")
	}
	if !active && (!delivery.negotiated || mode == vCore.MeshForwardingHold) {
		return false, nil
	}
	if delivery.control == 0 || delivery.snapshot == nil || delivery.snapshot.GetConfigRevision() == 0 || !state.HashMatches(delivery.snapshot) {
		return active, errors.New("anixcore mesh: forwarding configuration has no verified authority")
	}

	inputs := c.meshPutInputs(networks, region)
	if mode != vCore.MeshForwardingReplace {
		if c.meshApplied == nil {
			if active {
				return true, errors.New("anixcore mesh: the running networks are unconfirmed")
			}
			return false, nil
		}
		inputs = *c.meshApplied
	}

	current := meshForwardingSession{control: delivery.control, kernel: c.meshKernelEpoch}
	forwarding := &c.meshForwarding
	revision := meshForwardingRevision{
		generation: forwarding.issued.generation + 1, revision: delivery.snapshot.GetConfigRevision(), hash: delivery.snapshot.GetConfigHash(),
	}
	if revision.generation == 0 || revision.revision < forwarding.issued.revision ||
		(revision.revision == forwarding.issued.revision && revision.hash != forwarding.issued.hash) {
		return true, errors.New("anixcore mesh: stale forwarding configuration")
	}
	request, err := c.meshForwardingRequest(current, features, delivery.snapshot, inputs, mode, delivery.negotiated, revision)
	if err != nil {
		return active, err
	}
	if !active && !request.hasGrant {
		return false, nil
	}
	if delivery.live.Err() != nil || ctx.Err() != nil {
		return active, errors.New("anixcore mesh: forwarding configuration was superseded")
	}
	ordinaryKnown := c.meshApplied != nil && reflect.DeepEqual(c.meshApplied.body(), inputs.body())

	// A failed exchange can still have committed remotely. Keep the prior
	// forwarding state conservative until a new compound apply succeeds.
	forwarding.issued = request.revision
	forwarding.mayBeActive = active || request.hasGrant
	// After accepting this live delivery, let the one synchronous exchange
	// finish. The stream ending should not turn a definite result into a
	// timeout, and a newer delivery is still serialized behind this one.
	call, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer cancel()
	if err := c.client.sendMeshForwarding(call, request); err != nil {
		var response *apiError
		received := errors.As(err, &response)
		if received && response.Status == http.StatusBadRequest {
			// Core guarantees the entire body was refused on 400. Keep
			// the acknowledged networks and recover an ordered withdrawal
			// from them if a replacement could not run.
			forwarding.mayBeActive = active
			if !active {
				return false, nil
			}
			if mode == vCore.MeshForwardingReplace && c.meshApplied != nil {
				_, clearErr := c.applyMeshForwardingLocked(ctx, nil, nil, vCore.MeshForwardingHold, delivery)
				err = errors.Join(err, clearErr)
			}
			return true, fmt.Errorf("anixcore mesh forwarding: %w", err)
		}
		// Other statuses do not carry the documented whole-body refusal
		// guarantee. Fence until a supervised kernel generation changes.
		forwarding.unsettled = true
		if !ordinaryKnown {
			c.meshApplied = nil
		}
		return true, fmt.Errorf("anixcore mesh forwarding: %w", err)
	}
	c.meshApplied = &inputs
	c.mesh, c.meshRegion = inputs.networks, inputs.region
	forwarding.last = request.revision
	forwarding.mayBeActive = request.hasGrant
	return true, nil
}

// MeshForwardingSupported reports eligibility of the currently selected
// supervised kernel for the next Control Hello.
func (c *Core) MeshForwardingSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.forwardingFeaturesLocked()) != 0
}

func (c *Core) forwardingFeaturesLocked() []string {
	if !c.meshLegacyForwarding || runtime.GOOS != "linux" || c.meshKernelEpoch == 0 || c.client == nil || c.exited == nil {
		return nil
	}
	select {
	case <-c.exited:
		return nil
	default:
	}
	features := c.client.meshFeatures.Load()
	if features == nil || !slices.Contains(*features, legacyforwarding.Feature) ||
		!slices.Contains(*features, meshFeature) || !slices.Contains(*features, meshNativeKeysFeature) {
		return nil
	}
	return *features
}

func (c *Core) meshForwardingRequest(current meshForwardingSession, features []string, snapshot *agentv1pb.ConfigSnapshot,
	inputs meshPutInputs, mode vCore.MeshForwardingMode, negotiated bool, revision meshForwardingRevision) (meshForwardingRequest, error) {
	if negotiated && mode != vCore.MeshForwardingHold {
		capabilities := meshForwardingCapabilities{session: current, agent: []string{legacyforwarding.Feature}, kernel: features}
		accepted := acceptedMeshSnapshot{controlSession: current.control, snapshot: snapshot}
		request, err := assembleMeshForwardingRequest(current, capabilities, accepted, c.meshForwarding.last, revision.generation,
			inputs.networks, inputs.take, inputs.region, inputs.takeRegion)
		if err == nil {
			return request, nil
		}
		// An unbindable plan is ineligible. If a previous plan could be
		// running, the successor PUT carries an explicit empty replacement.
		if !c.meshForwarding.mayBeActive {
			return meshForwardingRequest{}, nil
		}
	}
	var plan *legacyforwarding.Plan
	section, err := plan.CanonicalSection()
	if err != nil {
		return meshForwardingRequest{}, err
	}
	body, err := forwardingBody(inputs, section)
	return meshForwardingRequest{session: current, revision: revision, method: http.MethodPut, path: meshConfigPath, body: body}, err
}

func forwardingBody(inputs meshPutInputs, section json.RawMessage) (json.RawMessage, error) {
	body := inputs.body()
	body["legacy_forwarding"] = section
	return json.Marshal(body)
}
