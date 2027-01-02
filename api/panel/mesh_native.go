package panel

import "encoding/json"

// The member "native" of a managed network (anix-control
// docs/design/mesh-regions/agent-contract.md section 7). The Agent passes it,
// and the certificates, requests and graph data, between Control and the
// kernel without reading them.

// MeshFeatureNative: the Agent relays the section native, certificates and
// network graphs.
const MeshFeatureNative = "mesh_native"

// MeshAlertNativeUnsupported: the network runs the native protocol and the
// kernel does not take it, so the Agent holds it back.
const MeshAlertNativeUnsupported = "native_unsupported"

// The states of a native section.
const (
	MeshNativeOff       = "off"
	MeshNativePreparing = "preparing"
	MeshNativeActive    = "active"
)

// MeshNativeSection is what the Agent itself uses of a native section.
type MeshNativeSection struct {
	State     string `json:"state"`
	NetworkID string `json:"network_id"`
}

// NativeSection reads the network's native section; zero without one.
func (n MeshNetwork) NativeSection() MeshNativeSection {
	var section MeshNativeSection
	if len(n.Native) == 0 || json.Unmarshal(n.Native, &section) != nil {
		return MeshNativeSection{}
	}
	return section
}

// MeshNativeParameters are Control's values for one enrollment or renewal
// request, as the kernel takes them.
type MeshNativeParameters struct {
	NetworkID       string `json:"network_id"`
	CAKeyHash       string `json:"ca_key_hash"`
	MinGraphVersion uint64 `json:"min_graph_version"`
	RefTime         uint64 `json:"ref_time"`
	CredentialID    string `json:"credential_id"`
	PanelNonce      string `json:"panel_nonce"`
}

// MeshNativeDelivery is the kernel's answer to a certificate.
type MeshNativeDelivery struct {
	Generation uint64 `json:"generation"`
	InUse      bool   `json:"in_use"`
}

// MeshNativeGraph is what the kernel holds of a network graph and misses.
type MeshNativeGraph struct {
	Adopted struct {
		Version      uint64  `json:"version"`
		ManifestHash *string `json:"manifest_hash"`
	} `json:"adopted"`
	Pending *uint64  `json:"pending"`
	Wanted  []string `json:"wanted"`
}
