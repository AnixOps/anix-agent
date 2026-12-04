package legacyforwarding

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

type legacyForwardingFixture struct {
	Name    string          `json:"name"`
	Section json.RawMessage `json:"section"`
}

func loadLegacyForwardingFixtures(t *testing.T) (json.RawMessage, []legacyForwardingFixture) {
	t.Helper()
	data, err := os.ReadFile("../../contracts/agent/v1/mesh-legacy-forwarding.json")
	require.NoError(t, err)
	var fixtures struct {
		Empty json.RawMessage           `json:"empty"`
		Valid []legacyForwardingFixture `json:"valid"`
	}
	require.NoError(t, json.Unmarshal(data, &fixtures))
	require.Len(t, fixtures.Valid, 2)
	return fixtures.Empty, fixtures.Valid
}

func legacyForwardingDocument(section []byte) []byte {
	return []byte(`{"mesh":{"legacy_forwarding":` + string(section) + `}}`)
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

func TestLegacyForwardingContract(t *testing.T) {
	empty, fixtures := loadLegacyForwardingFixtures(t)
	for _, fixture := range fixtures {
		t.Run(fixture.Name, func(t *testing.T) {
			plan, err := Parse(legacyForwardingDocument(fixture.Section), nil)
			require.NoError(t, err)
			require.Len(t, plan.pairs, 1)
			networks := legacyForwardingNetworks(fixture.Name == "dual-stack")
			require.NoError(t, plan.Bind(networks, networks))
			slices.Reverse(plan.pairs[0].ToManaged)
			slices.Reverse(plan.pairs[0].ToLegacy)
			permuted, err := json.Marshal(legacyForwardingSection{Version: legacyForwardingVersion, Pairs: plan.pairs})
			require.NoError(t, err)
			verified, err := Parse(legacyForwardingDocument(permuted), nil)
			require.NoError(t, err)
			require.Equal(t, plan.pairs[0].Digest, verified.pairs[0].Digest)

			section, err := verified.CanonicalSection()
			require.NoError(t, err)
			require.JSONEq(t, string(fixture.Section), string(section))
			require.Equal(t, plan.pairs[0].ToManaged, verified.pairs[0].ToManaged, "encoding keeps the candidate unchanged")
		})
	}
	for name, input := range map[string][]byte{
		"absent":       []byte(`{"mesh":{"networks":[]}}`),
		"null":         legacyForwardingDocument([]byte(`null`)),
		"empty":        legacyForwardingDocument(empty),
		"outside mesh": []byte(`{"legacy_forwarding":` + string(fixtures[0].Section) + `}`),
		"nested item":  []byte(`{"mesh":{"networks":[{"legacy_forwarding":` + string(fixtures[0].Section) + `}]}}`),
	} {
		t.Run(name, func(t *testing.T) {
			plan, err := Parse(input, nil)
			require.NoError(t, err)
			require.Nil(t, plan)
		})
	}
}

func TestLegacyForwardingRejectsInvalidWire(t *testing.T) {
	_, fixtures := loadLegacyForwardingFixtures(t)
	valid := string(fixtures[0].Section)
	for name, section := range map[string]string{
		"digest":              strings.Replace(valid, `"bridge-9"`, `"bridge-8"`, 1),
		"duplicate field":     strings.Replace(valid, `"bridge_id": "bridge-9"`, `"bridge_id":"bridge-9","bridge_id":"bridge-9"`, 1),
		"unknown field":       strings.Replace(valid, `"version": 1`, `"version":1,"unknown":false`, 1),
		"host bits":           strings.Replace(valid, `"10.80.0.0/24"`, `"10.80.0.1/24"`, 1),
		"typed identity":      strings.Replace(valid, `"bridge-9"`, `"bridge-09"`, 1),
		"prefix direction":    strings.Replace(valid, `"legacy_subnet"`, `"region"`, 1),
		"absent pair array":   `{"version":1}`,
		"null pair array":     `{"version":1,"pairs":null}`,
		"oversized":           `{"version":1,"pairs":[` + strings.Repeat(" ", maxLegacyForwardingBytes) + `]}`,
		"unsupported version": `{"version":2,"pairs":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			plan, err := Parse(legacyForwardingDocument([]byte(section)), nil)
			require.Nil(t, plan)
			require.Error(t, err)
		})
	}
	for _, name := range []string{`legacy_forwarding`, `legacy\u005fforwarding`} {
		duplicate := []byte(`{"mesh":{"legacy_forwarding":null,"` + name + `":` + valid + `}}`)
		plan, err := Parse(duplicate, nil)
		require.Nil(t, plan)
		require.Error(t, err)
	}
	ambiguousOrigin := []byte(`{"mesh":{"networks":[{"kind":"legacy","kind":"managed"}],"legacy_forwarding":` + valid + `}}`)
	plan, err := Parse(ambiguousOrigin, nil)
	require.Nil(t, plan)
	require.Error(t, err)

	caseAlias := []byte(`{"mesh":{"networks":[{"kind":"managed","Kind":"legacy"}],"legacy_forwarding":` + valid + `}}`)
	plan, err = Parse(caseAlias, []panel.MeshNetwork{{Kind: panel.MeshKindLegacy}})
	require.Nil(t, plan)
	require.ErrorContains(t, err, "ambiguous legacy forwarding network source")
}

func TestLegacyForwardingBindsOnlyDeliveredControlNetworks(t *testing.T) {
	_, fixtures := loadLegacyForwardingFixtures(t)
	plan, err := Parse(legacyForwardingDocument(fixtures[0].Section), nil)
	require.NoError(t, err)
	original := legacyForwardingNetworks(false)
	require.Error(t, plan.Bind(original, original[1:]), "managed item held by the selected kernel")
	require.Error(t, plan.Bind(original, original[:1]), "legacy item dropped by the merge")

	kept := slices.Clone(original)
	kept[1].Layered = json.RawMessage(`{"config_version":1}`)
	require.Error(t, plan.Bind(original, kept), "a local network cannot satisfy a Control tag")
	require.Error(t, plan.Bind(kept, kept), "a local origin cannot be authorized")
	require.Error(t, plan.Bind(original, append(slices.Clone(original), kept[1])), "ambiguous tag after merge")

	changed := slices.Clone(original)
	changed[1].Address = "10.81.0.5/24"
	require.Error(t, plan.Bind(original, changed), "a changed final network cannot satisfy the old candidate")
	require.Error(t, plan.Bind(changed, changed), "exact virtual CIDR must match")
	changed[0].Kind = ""
	require.Error(t, plan.Bind(changed, changed), "managed kind must be explicit")
}

func TestCanonicalSectionOrdersPairsByNumericIdentity(t *testing.T) {
	_, fixtures := loadLegacyForwardingFixtures(t)
	plan, err := Parse(legacyForwardingDocument(fixtures[0].Section), nil)
	require.NoError(t, err)
	next := plan.pairs[0]
	next.BridgeID = "bridge-10"
	next.Legacy = legacyForwardingEndpoint{ID: "legacy-10", Tag: "mesh-old-two"}
	next.ToManaged = []legacyForwardingPrefix{
		{Class: legacyForwardingVirtual, CIDR: "10.81.0.0/24"},
		{Class: legacyForwardingSubnet, CIDR: "172.20.41.0/24"},
	}
	next.Digest = legacyForwardingDigest(next)
	plan.pairs = append([]legacyForwardingPair{next}, plan.pairs...)
	require.NoError(t, plan.validate())

	encoded, err := plan.CanonicalSection()
	require.NoError(t, err)
	var canonical legacyForwardingSection
	require.NoError(t, json.Unmarshal(encoded, &canonical))
	require.Len(t, canonical.Pairs, 2)
	require.Equal(t, "legacy-7", canonical.Pairs[0].Legacy.ID)
	require.Equal(t, "legacy-10", canonical.Pairs[1].Legacy.ID)
	require.Equal(t, "legacy-10", plan.pairs[0].Legacy.ID, "canonical sorting does not mutate the candidate")
}
