package anixcore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/AnixOps/anix-agent/v5/api/panel"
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
