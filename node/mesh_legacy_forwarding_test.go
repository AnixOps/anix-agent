package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/internal/legacyforwarding"
)

type legacyForwardingFixture struct {
	Name    string          `json:"name"`
	Section json.RawMessage `json:"section"`
}

func loadLegacyForwardingFixtures(t *testing.T) (json.RawMessage, []legacyForwardingFixture) {
	t.Helper()
	data, err := os.ReadFile("../contracts/agent/v1/mesh-legacy-forwarding.json")
	require.NoError(t, err)
	var fixtures struct {
		Empty json.RawMessage           `json:"empty"`
		Valid []legacyForwardingFixture `json:"valid"`
	}
	require.NoError(t, json.Unmarshal(data, &fixtures))
	require.Len(t, fixtures.Valid, 2)
	return fixtures.Empty, fixtures.Valid
}

func legacyForwardingNetworks(dualStack bool) []panel.MeshNetwork {
	key := base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012"))
	networks := []panel.MeshNetwork{
		{ID: "cn", Name: "mesh-cn", Secret: "one", Kind: panel.MeshKindManaged, SecureMode: true, Role: "full",
			Address: "10.150.0.5/16", NativeKeys: json.RawMessage(`["` + key + `"]`)},
		{ID: "old", Name: "old-node", Secret: "two", Kind: panel.MeshKindLegacy, Role: "full", Address: "10.80.0.5/24"},
	}
	if dualStack {
		networks[0].AddressV6 = "fd00:150::5/48"
		networks[1].AddressV6 = "fd00:80::5/48"
	}
	return networks
}

func TestLegacyForwardingCandidateDoesNotChangeMeshApply(t *testing.T) {
	_, fixtures := loadLegacyForwardingFixtures(t)
	const mockFailure = "configuration rejected by fake kernel"
	makeMember := func(networks []panel.MeshNetwork, section json.RawMessage) string {
		t.Helper()
		member, err := json.Marshal(map[string]any{"networks": networks, "legacy_forwarding": section})
		require.NoError(t, err)
		return `,"mesh":` + string(member)
	}
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	c.MeshSession(true)
	networks := legacyForwardingNetworks(false)
	valid := fixtures[0].Section
	invalid := json.RawMessage(strings.Replace(string(valid), `"bridge-9"`, `"bridge-8"`, 1))
	require.NoError(t, c.applySnapshot(meshSnapshot(makeMember(networks, valid)), true))
	require.Equal(t, [][]panel.MeshNetwork{networks}, kernel.applied)
	require.NoError(t, c.applySnapshot(meshSnapshot(makeMember(networks, invalid)), true))
	require.Len(t, kernel.applied, 1, "grant-only changes cannot reload networks")
	require.NoError(t, c.applySnapshot(meshSnapshot(`,"mesh":{"hold":true,"networks":[],"legacy_forwarding":`+string(valid)+`}`), true))
	c.retry()
	require.True(t, c.hold)
	require.Len(t, kernel.applied, 1, "hold preserves both previously applied memberships")

	changed := legacyForwardingNetworks(false)
	changed[1].Address = "10.80.0.6/24"
	kernel.applyErr = errors.New(mockFailure)
	require.ErrorContains(t, c.applySnapshot(meshSnapshot(makeMember(changed, valid)), true), mockFailure)
	require.Equal(t, [][]panel.MeshNetwork{networks}, kernel.applied)
	status, _, _ := c.status(context.Background())
	require.NotContains(t, status.Features, legacyforwarding.Feature)

	restored := &fakeMesh{supported: true}
	require.NoError(t, testMeshComponent(t, restored, nil).apply(meshSnapshot(makeMember(networks, invalid))))
	require.Equal(t, [][]panel.MeshNetwork{networks}, restored.applied)
}
