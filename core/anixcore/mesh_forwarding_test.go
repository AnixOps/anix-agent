package anixcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	"github.com/AnixOps/anix-agent/v5/internal/legacyforwarding"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
	"github.com/stretchr/testify/require"
)

func forwardingRequestFixture(t *testing.T) (section json.RawMessage, networks []panel.MeshNetwork) {
	t.Helper()
	data, err := os.ReadFile("../../contracts/agent/v1/mesh-legacy-forwarding.json")
	require.NoError(t, err)
	var fixture struct {
		Valid []struct {
			Section json.RawMessage
		}
	}
	require.NoError(t, json.Unmarshal(data, &fixture))
	require.NotEmpty(t, fixture.Valid)
	key := base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012"))
	return fixture.Valid[0].Section, []panel.MeshNetwork{
		{ID: "cn", Name: "mesh-cn", Secret: "test", Kind: panel.MeshKindManaged, SecureMode: true, Role: "full",
			Address: "10.150.0.5/16", NativeKeys: json.RawMessage("[\"" + key + "\"]")},
		{ID: "old", Name: "mesh-old", Secret: "test", Kind: panel.MeshKindLegacy, Role: "full", Address: "10.80.0.5/24"},
	}
}

func forwardingSnapshot(t *testing.T, session, revision uint64, networks []panel.MeshNetwork, section json.RawMessage, hold bool) acceptedMeshSnapshot {
	t.Helper()
	member := map[string]any{"networks": networks, "hold": hold}
	if section != nil {
		member["legacy_forwarding"] = section
	}
	document, err := json.Marshal(map[string]any{"mesh": member})
	require.NoError(t, err)
	digest := sha256.Sum256(document)
	return acceptedMeshSnapshot{controlSession: session, snapshot: &agentv1pb.ConfigSnapshot{
		ConfigRevision: revision, ConfigHash: hex.EncodeToString(digest[:]), ConfigJson: document, Format: "anixops.nodeconfig/v1",
	}}
}

func forwardingCapabilities(session meshForwardingSession) meshForwardingCapabilities {
	return meshForwardingCapabilities{
		session: session,
		agent:   []string{legacyforwarding.Feature},
		kernel:  []string{meshFeature, meshNativeKeysFeature, legacyforwarding.Feature},
	}
}

func assertForwardingRequest(t *testing.T, request meshForwardingRequest, expectedSection string, networks []panel.MeshNetwork, take meshSections, region json.RawMessage) {
	t.Helper()
	require.Equal(t, http.MethodPut, request.method)
	require.Equal(t, "/v1/mesh", request.path)
	var body map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(request.body, &body))
	require.JSONEq(t, expectedSection, string(body["legacy_forwarding"]))
	delete(body, "legacy_forwarding")
	ordinary, err := json.Marshal(body)
	require.NoError(t, err)
	expected, err := json.Marshal(meshPutBody(networks, take, region, true))
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(ordinary))
}

func TestAssembleLegacyForwardingAndRevokeWithUnchangedNetworks(t *testing.T) {
	section, networks := forwardingRequestFixture(t)
	current := meshForwardingSession{control: 3, kernel: 7}
	capabilities := forwardingCapabilities(current)
	take := meshSections{nativeKeys: true}
	region := json.RawMessage("{\"code\":\"cn\"}")
	accepted := forwardingSnapshot(t, current.control, 9, networks, section, false)
	// An unrelated retained local network may remain. Its own reserved field
	// must not leak into the ordinary network item or become a grant.
	submitted := append(slices.Clone(networks), panel.MeshNetwork{ID: "local", Kind: panel.MeshKindLegacy,
		Layered: json.RawMessage("{\"config_version\":1,\"legacy_forwarding\":{\"version\":1,\"pairs\":[]}}")})
	request, err := assembleMeshForwardingRequest(current, capabilities, accepted, meshForwardingRevision{}, 11, submitted, take, region, true)
	require.NoError(t, err)
	assertForwardingRequest(t, request, string(section), submitted, take, region)
	require.Equal(t, current, request.session)
	require.Equal(t, meshForwardingRevision{generation: 11, revision: 9, hash: accepted.snapshot.GetConfigHash()}, request.revision)
	require.Equal(t, 1, strings.Count(string(request.body), "\"legacy_forwarding\""))

	for _, test := range []struct {
		name          string
		section       json.RawMessage
		hold          bool
		controlRoster []panel.MeshNetwork
	}{
		{name: "omitted plan", controlRoster: networks},
		{name: "null plan", section: json.RawMessage("null"), controlRoster: networks},
		{name: "empty plan", section: json.RawMessage("{\"version\":1,\"pairs\":[]}"), controlRoster: networks},
		{name: "hold overrides delivered plan and roster", section: section, hold: true},
		{name: "hold ignores invalid optional plan", section: json.RawMessage("{\"version\":99}"), hold: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			replacement := forwardingSnapshot(t, current.control, 10, test.controlRoster, test.section, test.hold)
			revoke, err := assembleMeshForwardingRequest(current, capabilities, replacement, request.revision, 12, submitted, take, region, true)
			require.NoError(t, err)
			assertForwardingRequest(t, revoke, "{\"version\":1,\"pairs\":[]}", submitted, take, region)
			require.Equal(t, meshForwardingRevision{generation: 12, revision: 10, hash: replacement.snapshot.GetConfigHash()}, revoke.revision)
		})
	}
}

func TestAssembleLegacyForwardingRejectsUnprovenInputs(t *testing.T) {
	section, networks := forwardingRequestFixture(t)
	current := meshForwardingSession{control: 3, kernel: 7}
	for _, name := range []string{
		"Agent feature absent", "kernel feature absent", "stale Control capability", "stale kernel capability",
		"no live Control", "cached snapshot", "different Control", "changed authenticated body", "zero revision",
		"old revision", "conflicting revision", "same forwarding generation", "native keys held",
		"retained local endpoint", "missing endpoint", "changed final network", "wrong digest",
	} {
		t.Run(name, func(t *testing.T) {
			session := current
			capabilities := forwardingCapabilities(current)
			accepted := forwardingSnapshot(t, current.control, 9, networks, section, false)
			last := meshForwardingRevision{generation: 10, revision: 8, hash: "earlier"}
			next := uint64(11)
			submitted := slices.Clone(networks)
			take := meshSections{nativeKeys: true}
			switch name {
			case "Agent feature absent":
				capabilities.agent = []string{meshFeature}
			case "kernel feature absent":
				capabilities.kernel = []string{meshFeature, meshNativeKeysFeature}
			case "stale Control capability":
				capabilities.session.control++
			case "stale kernel capability":
				capabilities.session.kernel++
			case "no live Control":
				session.control = 0
			case "cached snapshot":
				accepted.controlSession = 0
			case "different Control":
				accepted.controlSession++
			case "changed authenticated body":
				accepted.snapshot.ConfigJson = []byte("{\"mesh\":{\"networks\":[]}}")
			case "zero revision":
				accepted.snapshot.ConfigRevision = 0
			case "old revision":
				last.revision = 10
			case "conflicting revision":
				last.revision = 9
			case "same forwarding generation":
				next = last.generation
			case "native keys held":
				take.nativeKeys = false
			case "retained local endpoint":
				submitted[1].Layered = json.RawMessage("{\"config_version\":1}")
			case "missing endpoint":
				submitted = submitted[:1]
			case "changed final network":
				submitted[1].Address = "10.80.0.6/24"
			case "wrong digest":
				invalid := json.RawMessage(strings.Replace(string(section), "\"bridge-9\"", "\"bridge-8\"", 1))
				accepted = forwardingSnapshot(t, current.control, 9, networks, invalid, false)
			}
			request, err := assembleMeshForwardingRequest(session, capabilities, accepted, last, next, submitted, take, nil, false)
			require.Error(t, err)
			require.Equal(t, meshForwardingRequest{}, request)
		})
	}
}

func TestLiveForwardingApplyAndHoldPreserveOrdinaryBody(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the managed forwarding applier is Linux only")
	}
	api, server := newFakeAPI(t)
	api.features = []string{meshFeature, meshNativeKeysFeature, meshRegionProbeFeature, legacyforwarding.Feature}
	kernel := externalCore(t, server)
	section, networks := forwardingRequestFixture(t)
	region := json.RawMessage("{\"code\":\"cn\"}")
	ctx := context.Background()
	live := meshForwardingDelivery{
		live: ctx, snapshot: forwardingSnapshot(t, 8, 10, networks, section, false).snapshot, control: 8, negotiated: true,
	}
	apply := func(mode vCore.MeshForwardingMode, source meshForwardingDelivery) (bool, error) {
		kernel.mu.Lock()
		defer kernel.mu.Unlock()
		return kernel.applyMeshForwardingLocked(ctx, networks, region, mode, source)
	}

	handled, err := apply(vCore.MeshForwardingReplace, live)
	require.False(t, handled, "an externally supervised kernel has no trusted boot epoch")
	require.NoError(t, err)
	require.Empty(t, api.mesh)

	// Model a managed client generation against the synthetic endpoint.
	kernel.meshKernelEpoch = 2
	kernel.exited = make(chan struct{})
	require.False(t, kernel.MeshForwardingSupported())
	handled, err = apply(vCore.MeshForwardingReplace, live)
	require.False(t, handled, "a supporting kernel still requires the launch opt-in")
	require.NoError(t, err)
	require.Empty(t, api.mesh)

	kernel.meshLegacyForwarding = true
	require.True(t, kernel.MeshForwardingSupported())
	withoutOptIn := live
	withoutOptIn.negotiated = false
	handled, err = apply(vCore.MeshForwardingReplace, withoutOptIn)
	require.False(t, handled)
	require.NoError(t, err)
	require.Empty(t, api.mesh)

	handled, err = apply(vCore.MeshForwardingReplace, live)
	require.True(t, handled)
	require.NoError(t, err)
	require.Len(t, api.mesh, 1)
	positive := api.mesh[0]
	wire, err := json.Marshal(positive["legacy_forwarding"])
	require.NoError(t, err)
	require.JSONEq(t, string(section), string(wire))
	require.True(t, kernel.meshForwarding.mayBeActive)
	require.Equal(t, uint64(1), kernel.meshForwarding.last.generation)

	handled, err = apply(vCore.MeshForwardingUnchanged, meshForwardingDelivery{})
	require.True(t, handled)
	require.NoError(t, err)
	require.Len(t, api.mesh, 1, "Control outage preserves the installed plan")

	handled, err = apply(vCore.MeshForwardingUnchanged, withoutOptIn)
	require.True(t, handled)
	require.NoError(t, err)
	require.Len(t, api.mesh, 2)
	wire, err = json.Marshal(api.mesh[1]["legacy_forwarding"])
	require.NoError(t, err)
	require.JSONEq(t, "{\"version\":1,\"pairs\":[]}", string(wire))
	require.False(t, kernel.meshForwarding.mayBeActive)

	handled, err = apply(vCore.MeshForwardingUnchanged, live)
	require.True(t, handled)
	require.NoError(t, err)
	require.Len(t, api.mesh, 3)
	require.True(t, kernel.meshForwarding.mayBeActive)

	hold := meshForwardingDelivery{
		live: ctx, snapshot: forwardingSnapshot(t, 8, 11, nil, json.RawMessage("{\"version\":99}"), true).snapshot,
		control: 8, negotiated: true,
	}
	api.mu.Lock()
	api.meshResponseStatus = []int{http.StatusBadRequest}
	api.mu.Unlock()
	handled, err = apply(vCore.MeshForwardingHold, hold)
	require.True(t, handled)
	require.Error(t, err)
	require.True(t, kernel.meshForwarding.mayBeActive)
	require.Equal(t, uint64(3), kernel.meshForwarding.last.generation)
	require.Error(t, kernel.ApplyMesh(nil), "ordinary fallback could discard the earlier active grant")
	require.Len(t, api.mesh, 4)

	api.mu.Lock()
	api.meshResponseStatus = nil
	api.mu.Unlock()
	handled, err = apply(vCore.MeshForwardingHold, hold)
	require.True(t, handled)
	require.NoError(t, err)
	require.Len(t, api.mesh, 5)
	revoked := api.mesh[4]
	wire, err = json.Marshal(revoked["legacy_forwarding"])
	require.NoError(t, err)
	require.JSONEq(t, "{\"version\":1,\"pairs\":[]}", string(wire))
	require.Equal(t, positive["networks"], revoked["networks"])
	require.Equal(t, positive["region"], revoked["region"])
	require.False(t, kernel.meshForwarding.mayBeActive)
	require.Equal(t, uint64(5), kernel.meshForwarding.last.generation)

	require.NoError(t, kernel.replay())
	require.Len(t, api.mesh, 6)
	require.NotContains(t, api.mesh[5], "legacy_forwarding", "ordinary replay never restores a plan")
}

func TestLiveForwardingUnexpectedAckFencesLaterPut(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the managed forwarding applier is Linux only")
	}
	api, server := newFakeAPI(t)
	api.features = []string{meshFeature, meshNativeKeysFeature, legacyforwarding.Feature}
	kernel := externalCore(t, server)
	kernel.meshKernelEpoch = 1
	kernel.exited = make(chan struct{})
	kernel.meshLegacyForwarding = true

	ctx := context.Background()
	section, networks := forwardingRequestFixture(t)
	apply := func(revision uint64, section json.RawMessage) (bool, error) {
		kernel.mu.Lock()
		defer kernel.mu.Unlock()
		source := meshForwardingDelivery{
			live: ctx, snapshot: forwardingSnapshot(t, 8, revision, networks, section, false).snapshot,
			control: 8, negotiated: true,
		}
		return kernel.applyMeshForwardingLocked(ctx, networks, nil, vCore.MeshForwardingReplace, source)
	}
	api.mu.Lock()
	api.meshResponseStatus = []int{http.StatusAccepted}
	api.mu.Unlock()
	handled, err := apply(10, section)
	require.True(t, handled)
	require.Error(t, err)
	require.True(t, kernel.meshForwarding.unsettled)
	require.True(t, kernel.meshForwarding.mayBeActive)
	require.Zero(t, kernel.meshForwarding.last.generation)

	api.mu.Lock()
	api.meshResponseStatus = nil
	api.mu.Unlock()
	handled, err = apply(11, nil)
	require.True(t, handled)
	require.ErrorContains(t, err, "unsettled")
	require.Error(t, kernel.ApplyMesh(networks))
	require.Len(t, api.mesh, 1, "an ordered revoke cannot be confirmed on the current generation")
}

func TestLiveForwardingRejectedOrdinaryReplacementWithdrawsOverAcknowledgedBody(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the managed forwarding applier is Linux only")
	}
	api, server := newFakeAPI(t)
	api.features = []string{meshFeature, meshNativeKeysFeature, legacyforwarding.Feature}
	kernel := externalCore(t, server)
	kernel.meshKernelEpoch = 1
	kernel.exited = make(chan struct{})
	kernel.meshLegacyForwarding = true
	ctx := context.Background()
	section, networks := forwardingRequestFixture(t)
	apply := func(revision uint64, submitted []panel.MeshNetwork, section json.RawMessage) (bool, error) {
		kernel.mu.Lock()
		defer kernel.mu.Unlock()
		source := meshForwardingDelivery{
			live: ctx, snapshot: forwardingSnapshot(t, 8, revision, networks, section, false).snapshot,
			control: 8, negotiated: true,
		}
		return kernel.applyMeshForwardingLocked(ctx, submitted, nil, vCore.MeshForwardingReplace, source)
	}

	api.mu.Lock()
	api.meshResponseStatus = []int{http.StatusBadRequest}
	api.mu.Unlock()
	handled, err := apply(8, networks, section)
	require.NoError(t, err)
	require.False(t, handled, "ordinary fallback can proceed after definite refusal with no prior grant")
	require.False(t, kernel.meshForwarding.mayBeActive)

	handled, err = apply(9, networks, section)
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, kernel.meshForwarding.mayBeActive)

	badLocal := panel.MeshNetwork{ID: "local", Kind: panel.MeshKindLegacy,
		Layered: json.RawMessage("{\"config_version\":99}")}
	api.mu.Lock()
	api.meshResponseStatus = []int{http.StatusBadRequest}
	api.mu.Unlock()
	handled, err = apply(10, append(slices.Clone(networks), badLocal), nil)
	require.Error(t, err, "the ordinary replacement is still refused")
	require.True(t, handled)
	require.False(t, kernel.meshForwarding.mayBeActive)
	require.False(t, kernel.meshForwarding.unsettled)
	require.Len(t, api.mesh, 4)
	require.Equal(t, api.mesh[1]["networks"], api.mesh[3]["networks"])
	wire, err := json.Marshal(api.mesh[3]["legacy_forwarding"])
	require.NoError(t, err)
	require.JSONEq(t, "{\"version\":1,\"pairs\":[]}", string(wire))
}

func TestLiveForwardingFailedRecoveryFencesKernelGeneration(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the managed forwarding applier is Linux only")
	}
	for _, status := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			api, server := newFakeAPI(t)
			api.features = []string{meshFeature, meshNativeKeysFeature, legacyforwarding.Feature}
			kernel := externalCore(t, server)
			kernel.meshKernelEpoch = 1
			kernel.exited = make(chan struct{})
			kernel.meshLegacyForwarding = true
			ctx := context.Background()
			section, networks := forwardingRequestFixture(t)
			apply := func(revision uint64, section json.RawMessage) (bool, error) {
				kernel.mu.Lock()
				defer kernel.mu.Unlock()
				delivery := meshForwardingDelivery{
					live: ctx, snapshot: forwardingSnapshot(t, 8, revision, networks, section, false).snapshot,
					control: 8, negotiated: true,
				}
				return kernel.applyMeshForwardingLocked(ctx, networks, nil, vCore.MeshForwardingReplace, delivery)
			}

			handled, err := apply(9, section)
			require.NoError(t, err)
			require.True(t, handled)
			api.mu.Lock()
			api.meshResponseStatus = []int{http.StatusBadRequest, status}
			api.mu.Unlock()
			handled, err = apply(10, nil)
			require.Error(t, err)
			require.True(t, handled)
			require.Len(t, api.mesh, 3)
			require.True(t, kernel.meshForwarding.mayBeActive)
			require.True(t, kernel.meshForwarding.unsettled)
			require.Equal(t, uint64(9), kernel.meshForwarding.last.revision)

			handled, err = apply(11, nil)
			require.True(t, handled)
			require.ErrorContains(t, err, "unsettled")
			require.Error(t, kernel.ApplyMesh(networks))
			require.Len(t, api.mesh, 3, "failed withdrawal cannot permit another PUT")
		})
	}
}

func TestAssembleLegacyForwardingKeepsManagedGatewayRows(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/agent/v1/r30-managed-gateways-v1.json")
	require.NoError(t, err)
	var fixture struct {
		Vectors []struct {
			Name    string
			Request struct {
				Networks []struct {
					Network struct {
						NativeKeys json.RawMessage `json:"native_keys"`
					}
				}
				Section json.RawMessage `json:"legacy_forwarding"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.Len(t, fixture.Vectors, 6)

	current := meshForwardingSession{control: 3, kernel: 7}
	for _, vector := range fixture.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			_, networks := forwardingRequestFixture(t)
			// Match the native key bytes recovered from the accepted snapshot.
			var keys bytes.Buffer
			require.NoError(t, json.Compact(&keys, vector.Request.Networks[0].Network.NativeKeys))
			networks[0].NativeKeys = keys.Bytes()
			accepted := forwardingSnapshot(t, current.control, 9, networks, vector.Request.Section, false)
			request, err := assembleMeshForwardingRequest(current, forwardingCapabilities(current), accepted,
				meshForwardingRevision{}, 11, networks, meshSections{nativeKeys: true}, nil, false)
			require.NoError(t, err)

			type section struct {
				Pairs []struct {
					Digest   string
					Gateways []map[string]string `json:"managed_gateways"`
				}
			}
			var want section
			var got struct {
				Section section `json:"legacy_forwarding"`
			}
			require.NoError(t, json.Unmarshal(vector.Request.Section, &want))
			require.NoError(t, json.Unmarshal(request.body, &got))
			require.Len(t, got.Section.Pairs, 1)
			require.Equal(t, want.Pairs[0].Digest, got.Section.Pairs[0].Digest)
			require.ElementsMatch(t, want.Pairs[0].Gateways, got.Section.Pairs[0].Gateways)
		})
	}
}
