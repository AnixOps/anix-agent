package legacyforwarding

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type gatewayFixture struct {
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

func loadGatewayFixtures(t *testing.T) []gatewayFixture {
	t.Helper()
	raw, err := os.ReadFile("../../contracts/agent/v1/r30-managed-gateways-v1.json")
	require.NoError(t, err)
	var fixture struct{ Vectors []gatewayFixture }
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.Len(t, fixture.Vectors, 6)
	return fixture.Vectors
}

func TestManagedGatewaySharedVectors(t *testing.T) {
	for _, fixture := range loadGatewayFixtures(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			plan, err := Parse(legacyForwardingDocument(fixture.Request.Section), nil)
			require.NoError(t, err)
			require.Len(t, plan.pairs, 1)
			networks := legacyForwardingNetworks(false)
			networks[0].NativeKeys = fixture.Request.Networks[0].Network.NativeKeys
			require.NoError(t, plan.Bind(networks, networks))

			canonical, err := plan.CanonicalSection()
			require.NoError(t, err)
			reparsed, err := Parse(legacyForwardingDocument(canonical), nil)
			require.NoError(t, err)
			require.ElementsMatch(t, plan.pairs[0].ManagedGateways, reparsed.pairs[0].ManagedGateways)
			require.Equal(t, plan.pairs[0].Digest, reparsed.pairs[0].Digest)

			slices.Reverse(plan.pairs[0].ManagedGateways)
			permuted, err := json.Marshal(legacyForwardingSection{Version: legacyForwardingVersion, Pairs: plan.pairs})
			require.NoError(t, err)
			plan, err = Parse(legacyForwardingDocument(permuted), nil)
			require.NoError(t, err)
			result, err := plan.CanonicalSection()
			require.NoError(t, err)
			require.Equal(t, canonical, result)
		})
	}
}

func TestManagedGatewayStrictWire(t *testing.T) {
	fixtures := loadGatewayFixtures(t)
	absent := string(fixtures[0].Request.Section)
	empty := strings.Replace(absent, "\"digest\":", "\"managed_gateways\":[],\"digest\":", 1)
	plan, err := Parse(legacyForwardingDocument([]byte(empty)), nil)
	require.NoError(t, err)
	canonical, err := plan.CanonicalSection()
	require.NoError(t, err)
	require.JSONEq(t, absent, string(canonical))

	var compact bytes.Buffer
	require.NoError(t, json.Compact(&compact, fixtures[1].Request.Section))
	valid := compact.String()
	for name, candidate := range map[string]string{
		"null":            strings.Replace(absent, "\"digest\":", "\"managed_gateways\":null,\"digest\":", 1),
		"object":          strings.Replace(absent, "\"digest\":", "\"managed_gateways\":{},\"digest\":", 1),
		"unknown field":   strings.Replace(valid, "\"kind\":\"remote_region\"", "\"extra\":true,\"kind\":\"remote_region\"", 1),
		"duplicate field": strings.Replace(valid, "\"kind\":\"remote_region\"", "\"kind\":\"remote_region\",\"kind\":\"remote_region\"", 1),
		"field casing":    strings.Replace(valid, "\"kind\":\"remote_region\"", "\"Kind\":\"remote_region\"", 1),
		"missing field":   strings.Replace(valid, "\"kind\":\"remote_region\",", "", 1),
		"duplicate list":  strings.Replace(valid, "\"managed_gateways\":", "\"managed_gateways\":[],\"managed_gateways\":", 1),
	} {
		t.Run(name, func(t *testing.T) {
			decoded, err := Parse(legacyForwardingDocument([]byte(candidate)), nil)
			require.Nil(t, decoded)
			require.Error(t, err)
		})
	}
}

func TestManagedGatewayAuthorizationAndBinding(t *testing.T) {
	fixtures := loadGatewayFixtures(t)
	fixture := fixtures[3].Request
	plan, err := Parse(legacyForwardingDocument(fixture.Section), nil)
	require.NoError(t, err)
	pair := plan.pairs[0]
	remote, group := pair.ManagedGateways[0], pair.ManagedGateways[1]
	require.Equal(t, gatewayRemoteRegion, remote.Kind)
	require.Equal(t, gatewayHostGroup, group.Kind)

	for _, test := range []struct {
		name string
		rows managedGateways
	}{
		{name: "duplicate", rows: managedGateways{remote, remote}},
		{name: "ambiguous group allocation", rows: managedGateways{group, {Kind: group.Kind, ID: group.ID, CIDR: "10.127.3.0/24", Key: remote.Key}}},
		{name: "ungranted remote range", rows: managedGateways{{Kind: remote.Kind, ID: remote.ID, CIDR: "10.152.0.0/16", Key: remote.Key}}},
		{name: "uncovered group", rows: managedGateways{{Kind: group.Kind, ID: group.ID, CIDR: "10.126.3.0/24", Key: group.Key}}},
		{name: "host bits", rows: managedGateways{{Kind: group.Kind, ID: group.ID, CIDR: "10.127.3.5/24", Key: group.Key}}},
		{name: "home identity", rows: managedGateways{{Kind: remote.Kind, ID: pair.Managed.ID, CIDR: remote.CIDR, Key: remote.Key}}},
		{name: "typed identity", rows: managedGateways{{Kind: remote.Kind, ID: group.ID, CIDR: remote.CIDR, Key: remote.Key}}},
		{name: "all-zero key", rows: managedGateways{{Kind: remote.Kind, ID: remote.ID, CIDR: remote.CIDR, Key: strings.Repeat("A", 43) + "="}}},
		{name: "unpadded key", rows: managedGateways{{Kind: remote.Kind, ID: remote.ID, CIDR: remote.CIDR, Key: strings.TrimSuffix(remote.Key, "=")}}},
		{name: "oversized array", rows: slices.Repeat(managedGateways{remote}, maxManagedGateways+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutated := pair
			mutated.ManagedGateways = test.rows
			mutated.Digest = legacyForwardingDigest(mutated)
			raw, err := json.Marshal(legacyForwardingSection{Version: legacyForwardingVersion, Pairs: []legacyForwardingPair{mutated}})
			require.NoError(t, err)
			result, err := Parse(legacyForwardingDocument(raw), nil)
			require.Nil(t, result)
			require.Error(t, err)
		})
	}

	overTotal := &Plan{pairs: []legacyForwardingPair{pair, pair}}
	overTotal.pairs[0].ManagedGateways = slices.Repeat(managedGateways{remote}, maxManagedGateways/2)
	overTotal.pairs[1].ManagedGateways = slices.Repeat(managedGateways{group}, maxManagedGateways/2+1)
	require.ErrorContains(t, overTotal.validate(), "managed gateway limit")

	otherKey := legacyForwardingNetworks(false)
	require.ErrorContains(t, plan.Bind(otherKey, otherKey), "absent from the home network")
	managed := legacyForwardingNetworks(false)
	managed[0].NativeKeys = fixture.Networks[0].Network.NativeKeys
	mutated := pair
	remote.CIDR = "10.150.0.0/16"
	mutated.ManagedGateways = managedGateways{remote}
	mutated.Digest = legacyForwardingDigest(mutated)
	raw, err := json.Marshal(legacyForwardingSection{Version: legacyForwardingVersion, Pairs: []legacyForwardingPair{mutated}})
	require.NoError(t, err)
	plan, err = Parse(legacyForwardingDocument(raw), nil)
	require.NoError(t, err)
	require.ErrorContains(t, plan.Bind(managed, managed), "matches the home network")
}
