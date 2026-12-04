package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentapi "github.com/AnixOps/anix-agent/v5/api/agent"
	"github.com/AnixOps/anix-agent/v5/api/agent/agenttest"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/conf"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	"github.com/AnixOps/anix-agent/v5/internal/legacyforwarding"
	"github.com/AnixOps/anix-control/sdk/agentcontrol"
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

type compoundForwardingMesh struct {
	*fakeMesh
	modes   []vCore.MeshForwardingMode
	handled bool
	err     error
	holds   []forwardingHoldCall
}

type forwardingHoldCall struct {
	revision uint64
	networks []panel.MeshNetwork
	region   json.RawMessage
}

func (f *compoundForwardingMesh) ApplyMeshForwarding(ctx context.Context, networks []panel.MeshNetwork, region json.RawMessage, mode vCore.MeshForwardingMode) (bool, error) {
	f.modes = append(f.modes, mode)
	if mode == vCore.MeshForwardingHold {
		_, snapshot, _, _ := agentapi.LiveConfigDelivery(ctx)
		f.holds = append(f.holds, forwardingHoldCall{snapshot.GetConfigRevision(), networks, region})
	}
	return f.handled, f.err
}

func TestMeshRoutesReplacementEqualityAndHoldToCompoundApplier(t *testing.T) {
	if meshPlatform != "linux" {
		t.Skip("compound forwarding is Linux only")
	}
	ordinary := &fakeMesh{supported: true}
	kernel := &compoundForwardingMesh{fakeMesh: ordinary}
	component := testMeshComponent(t, ordinary, nil)
	component.core = kernel

	networks := legacyForwardingNetworks(false)
	member, err := json.Marshal(map[string]any{"networks": networks})
	require.NoError(t, err)
	snapshot := meshSnapshot(",\"mesh\":" + string(member))

	require.NoError(t, component.applySnapshot(snapshot, true))
	require.Equal(t, []vCore.MeshForwardingMode{vCore.MeshForwardingReplace}, kernel.modes)
	require.Equal(t, [][]panel.MeshNetwork{networks}, ordinary.applied)

	kernel.handled = true
	require.NoError(t, component.applySnapshot(snapshot, true))
	require.Equal(t, vCore.MeshForwardingUnchanged, kernel.modes[1])
	require.Len(t, ordinary.applied, 1)

	kernel.err = errors.New("withdrawal unconfirmed")
	held := meshSnapshot(",\"mesh\":{\"hold\":true,\"networks\":[]}")
	require.ErrorIs(t, component.applySnapshot(held, true), kernel.err)
	require.Equal(t, vCore.MeshForwardingHold, kernel.modes[2])
	require.Len(t, ordinary.applied, 1, "an uncertain shutdown cannot trigger an ordinary PUT")
	component.retry()
	require.Len(t, kernel.modes, 3, "a hold without a live receipt cannot retry")
}

func TestMeshRetriesFailedWithdrawalOnlyWhileHoldDeliveryIsLive(t *testing.T) {
	if meshPlatform != "linux" {
		t.Skip("compound forwarding is Linux only")
	}
	fixture := newStreamNodeFixture(t, agenttest.ModeRequired, agentcontrol.CapabilityConfig, agentcontrol.CapabilityUsers)
	ordinary := &fakeMesh{supported: true}
	kernel := &compoundForwardingMesh{fakeMesh: ordinary}
	core := struct {
		*recordingCore
		*compoundForwardingMesh
	}{fixture.core, kernel}
	networks := legacyForwardingNetworks(false)
	initial := proxyDocument(443)
	initial["mesh"] = map[string]any{"networks": networks}
	fixture.control.SetDesiredConfig(agenttest.Snapshot(3, initial), false)
	node := New()
	require.NoError(t, node.Start([]conf.NodeConfig{fixture.nodeConfig(t)}, core))
	t.Cleanup(node.Close)
	plane := node.dataPlanes[0]
	component := plane.mesh
	withdrawalErr := errors.New("withdrawal unconfirmed")
	push := func(revision uint64, mesh any) {
		t.Helper()
		document := proxyDocument(443)
		document["mesh"] = mesh
		fixture.control.SetDesiredConfig(agenttest.Snapshot(revision, document), true)
		require.Eventually(t, func() bool {
			status := lastStatus(fixture.control)
			return status != nil && status.ConfigRevision == revision && !status.Applied
		}, 5*time.Second, 10*time.Millisecond)
	}
	hold := map[string]any{
		"hold": true, "networks": []any{},
		"region":            map[string]string{"code": "eu"},
		"legacy_forwarding": map[string]any{"version": 1, "pairs": []string{"ignored"}},
	}
	failWithdrawal := func() {
		component.runMu.Lock()
		defer component.runMu.Unlock()
		kernel.handled, kernel.err = true, withdrawalErr
	}
	check := func(revisions ...uint64) {
		t.Helper()
		component.runMu.Lock()
		defer component.runMu.Unlock()
		require.True(t, component.hold)
		require.Equal(t, [][]panel.MeshNetwork{networks}, ordinary.applied)
		require.Len(t, kernel.modes, 1+len(revisions))
		require.Len(t, kernel.holds, len(revisions))
		for i, revision := range revisions {
			require.Equal(t, forwardingHoldCall{revision: revision}, kernel.holds[i])
		}
	}

	failWithdrawal()
	push(4, hold)
	require.Contains(t, lastStatus(fixture.control).GetError(), withdrawalErr.Error())
	check(4)

	component.runMu.Lock()
	kernel.err = nil
	component.runMu.Unlock()
	component.retry()
	component.retry()
	check(4, 4)

	failWithdrawal()
	push(5, hold)
	push(6, "invalid mesh member")
	component.retry()
	check(4, 4, 5)

	push(7, hold)
	fixture.control.RefuseStreams(true)
	require.Eventually(t, func() bool {
		return plane.mode(agentcontrol.CapabilityConfig) != agentapi.DataPlaneStream
	}, 5*time.Second, 10*time.Millisecond)
	component.retry()
	check(4, 4, 5, 7)
}
