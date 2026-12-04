package anixcore

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/AnixOps/anix-agent/v5/api/agent/state"
	"github.com/AnixOps/anix-agent/v5/api/panel"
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
}

// assembleMeshForwardingRequest stages one whole PUT. The caller must supply
// the current session, its latest accepted Control snapshot, and the final
// ordinary network and region inputs under the same apply guard. For a hold,
// submitted and region must be the currently running ordinary configuration.
// Only a successful kernel apply could acknowledge the returned generation.
//
// This staged function has no live sender. The normal apply and replay paths
// continue to build only ordinary mesh requests.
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
	body := meshPutBody(submitted, take, region, takeRegion)
	body["legacy_forwarding"] = section
	encoded, err := json.Marshal(body)
	if err != nil {
		return meshForwardingRequest{}, err
	}
	return meshForwardingRequest{session: current, revision: revision, method: http.MethodPut, path: meshConfigPath, body: encoded}, nil
}
