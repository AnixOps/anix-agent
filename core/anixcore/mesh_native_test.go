package anixcore

import (
	"encoding/json"
	"testing"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/stretchr/testify/require"
)

func TestMeshBodyNative(t *testing.T) {
	section := json.RawMessage(`{"state":"active","network_id":"0b8335b0359dc29cc2842ac14cd4d418"}`)
	network := panel.MeshNetwork{ID: "cn", Name: "n", Secret: "s", Kind: panel.MeshKindManaged, Address: "10.150.0.5/16", Native: section}
	plain := network
	plain.Native = nil

	body := func(n panel.MeshNetwork, take meshSections) string {
		raw, err := json.Marshal(meshBody([]panel.MeshNetwork{n}, take))
		require.NoError(t, err)
		return string(raw)
	}
	require.Contains(t, body(network, meshSections{nativeKeys: true, native: true}), `"native":`+string(section))
	// A kernel without it gets no active network, and any other one as before.
	require.Equal(t, `{"networks":[]}`, body(network, meshSections{nativeKeys: true}))
	network.Native = json.RawMessage(`{"state":"preparing","network_id":"0b8335b0359dc29cc2842ac14cd4d418"}`)
	require.Equal(t, body(plain, meshSections{nativeKeys: true}), body(network, meshSections{nativeKeys: true}))
}
