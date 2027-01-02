package panel

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// Mesh is the member "mesh" of a configuration document (anix-control
// docs/design/mesh-regions/agent-contract.md): the intranet mesh networks
// the node joins, one per region, and the existing mesh program the Agent
// takes over before joining (requirement R12). A document without the
// member runs no mesh.
type Mesh struct {
	Networks []MeshNetwork `json:"networks"`
	// Region is the node's region state, passed on unchanged as the
	// top-level region of the kernel's mesh configuration, and only to a
	// kernel that takes it. The Agent checks only that it is an object or
	// null (DropInvalidRegion); the kernel validates the rest.
	Region json.RawMessage `json:"region,omitempty"`
	// Takeover is deployment data the panel keeps; nil for none.
	Takeover *MeshTakeover `json:"takeover,omitempty"`
	// Hold asks the Agent to keep the networks it runs and ignore this
	// delivery's networks, region and takeover. The panel sends it only to
	// an Agent that lists the feature mesh_hold.
	Hold bool `json:"hold,omitempty"`
}

// MeshNetwork is one network of the member, flat: without ID it is the
// core's mesh configuration (config_version 1) with the network and node
// layers inlined. The Agent passes the nested parts through; the core
// validates them.
type MeshNetwork struct {
	// ID is the region code (cn, apac, eu, na, ...).
	ID         string `json:"id"`
	Name       string `json:"name"`
	Secret     string `json:"secret"`
	SecureMode bool   `json:"secure_mode"`
	Cipher     string `json:"cipher,omitempty"`
	// Kind (managed or legacy) and NativeKeys, the static keys of the
	// operator's own nodes in this network, belong to the kernel's network
	// layer; a managed network needs NativeKeys.
	Kind       string          `json:"kind,omitempty"`
	NativeKeys json.RawMessage `json:"native_keys,omitempty"`
	Address    string          `json:"address"`
	AddressV6  string          `json:"address_v6,omitempty"`
	Role       string          `json:"role,omitempty"`
	Listen     json.RawMessage `json:"listen,omitempty"`
	// WaypointRelay asks this node to serve as a waypoint of other nodes'
	// custom paths (the node layer's waypoint_relay). Absent or false: off.
	// The Agent passes it only when true, only on a full node and only to a
	// kernel that lists mesh_paths.
	WaypointRelay bool            `json:"waypoint_relay,omitempty"`
	Peers         json.RawMessage `json:"peers,omitempty"`
	Subnets       json.RawMessage `json:"subnets,omitempty"`
	Routing       json.RawMessage `json:"routing,omitempty"`
	// DNS is the network's intranet names (enabled, suffix, names) and
	// HostGroups its host groups (cidr, gateway, backup_gateway, the
	// gateways by instance id). Control always sends both; the Agent
	// passes each only to a kernel that takes it (its kernel rejects
	// unknown fields), so an older kernel runs the network without them.
	DNS        json.RawMessage `json:"dns,omitempty"`
	HostGroups json.RawMessage `json:"host_groups,omitempty"`
	// ExternalBridge is the external network bridge (R36: interface,
	// routes, allow), only on a bridge node; it goes only to a kernel
	// that takes it.
	ExternalBridge json.RawMessage `json:"external_bridge,omitempty"`
	// RegionRequest is the state of the node's latest region change
	// request (appendix D.7 item 3: null, or id, region, state pending or
	// rejected, reason, reject_reason), on its home network only; it goes
	// only to a kernel that takes it, which then holds back its region
	// change suggestion while the request is pending.
	RegionRequest json.RawMessage `json:"region_request,omitempty"`
	// RegionInfo is the region display information (null, or code,
	// directory and border_addresses); the Agent passes it on verbatim,
	// only to a kernel that lists mesh_region_info, which would refuse the
	// whole configuration for an unknown field.
	RegionInfo json.RawMessage `json:"region_info,omitempty"`
	// AddressAllocations contains expiring observations for display on a
	// managed network. The Agent leaves interpretation to the kernel.
	AddressAllocations json.RawMessage `json:"address_allocations,omitempty"`
	// Native is the native protocol section, on a managed network only; it
	// goes only to a kernel that lists mesh_native_protocol_v1.
	Native json.RawMessage `json:"native,omitempty"`
	// Layered is a network kept from the node's local configuration: the
	// kernel's layered configuration, sent as it is under the tag of ID.
	// It never comes from the panel, and the flat fields above are then
	// not used but Kind, Name and ID.
	Layered json.RawMessage `json:"-"`
}

// MeshTakeover names the existing mesh program on the node: its system
// services, process names and configuration files. The names are data
// from the panel, never part of the Agent.
type MeshTakeover struct {
	ProcessNames []string `json:"process_names,omitempty"`
	ServiceNames []string `json:"service_names,omitempty"`
	ConfigPaths  []string `json:"config_paths,omitempty"`
}

// Empty tells whether the takeover names nothing.
func (t *MeshTakeover) Empty() bool {
	return t == nil || len(t.ProcessNames)+len(t.ServiceNames)+len(t.ConfigPaths) == 0
}

// ParseMesh reads the member "mesh" of a configuration document; nil when
// the document has none.
func ParseMesh(document []byte) (*Mesh, error) {
	var holder struct {
		Mesh *Mesh `json:"mesh"`
	}
	if err := json.Unmarshal(document, &holder); err != nil {
		return nil, fmt.Errorf("decode the mesh member: %w", err)
	}
	if holder.Mesh == nil {
		return nil, nil
	}
	if err := holder.Mesh.Validate(); err != nil {
		return nil, fmt.Errorf("mesh: %w", err)
	}
	return holder.Mesh, nil
}

// DropInvalidRegion drops a Region that is neither a JSON object nor null
// and tells whether it did.
func (m *Mesh) DropInvalidRegion() bool {
	if len(m.Region) == 0 {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(m.Region, &fields) == nil {
		return false
	}
	m.Region = nil
	return true
}

// Validate checks what the Agent itself uses: the ids (they name the
// core's networks) and the takeover names (they reach systemctl and
// /proc). The core checks the rest.
func (m *Mesh) Validate() error {
	ids, names := map[string]bool{}, map[string]bool{}
	for _, network := range m.Networks {
		if !meshID(network.ID) || ids[network.ID] {
			return fmt.Errorf("network id %q is invalid or repeated", network.ID)
		}
		ids[network.ID] = true
		if network.Name == "" || network.Secret == "" || network.Address == "" {
			return fmt.Errorf("network %s: name, secret and address are required", network.ID)
		}
		// The kernel names its networks' static keys by name.
		if names[network.Name] {
			return fmt.Errorf("network %s: name %q is repeated", network.ID, network.Name)
		}
		names[network.Name] = true
	}
	if m.Takeover == nil {
		return nil
	}
	for _, name := range append(append([]string(nil), m.Takeover.ProcessNames...), m.Takeover.ServiceNames...) {
		if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, "/\x00") || len(name) > 255 {
			return fmt.Errorf("takeover: invalid name %q", name)
		}
	}
	for _, path := range m.Takeover.ConfigPaths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("takeover: config path %q is not a clean absolute path", path)
		}
	}
	return nil
}

// Check applies to one network the per-network rules of Mesh.Validate:
// a valid id, and a name, secret and address.
func (n MeshNetwork) Check() error {
	if !meshID(n.ID) {
		return fmt.Errorf("network id %q is invalid", n.ID)
	}
	if n.Name == "" || n.Secret == "" || n.Address == "" {
		return fmt.Errorf("network %s: name, secret and address are required", n.ID)
	}
	return nil
}

// meshID tells whether id is 1-32 lowercase letters, digits or dashes.
func meshID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// MeshStatus is the payload of the PackageReport plugin_id "mesh", kind
// "mesh.status", version "v1".
type MeshStatus struct {
	// InstanceID is the kernel's mesh instance id (self.id of its mesh
	// status), empty until the kernel answers a valid one. Control names
	// host group gateways by it.
	InstanceID string              `json:"instance_id,omitempty"`
	Networks   []MeshNetworkStatus `json:"networks"`
	Takeover   *MeshTakeoverResult `json:"takeover,omitempty"`
	// RegionProbe is the kernel's region_probe (null or an object), passed
	// on unchanged; left out when the kernel does not give it.
	RegionProbe json.RawMessage `json:"region_probe,omitempty"`
	// Platform is the node's operating system as Go names it (runtime.GOOS:
	// linux, windows, darwin, ...), so the panel can tell which nodes may
	// bridge a legacy network.
	Platform string `json:"platform,omitempty"`
	// Features are the capabilities of this Agent, by name; left out when
	// it has none.
	Features []string `json:"features,omitempty"`
	// KernelFeatures are the mesh capabilities the kernel lists in its
	// status (mesh and mesh_*), as the kernel names them: deduplicated,
	// sorted, at most MeshKernelFeaturesMax of MeshKernelFeatureLen bytes
	// each. They are never part of Features; left out when there are none.
	KernelFeatures []string `json:"kernel_features,omitempty"`
	// Held: the Agent honours a delivery with hold and keeps the networks
	// it ran before; left out otherwise.
	Held bool `json:"held,omitempty"`
}

// MeshFeatureLegacyKeep: the Agent keeps a node's local legacy network and
// retires one the panel stops delivering.
const MeshFeatureLegacyKeep = "mesh_legacy_keep"

// Bounds of MeshStatus.KernelFeatures: entries, and bytes of one entry.
const (
	MeshKernelFeaturesMax = 64
	MeshKernelFeatureLen  = 64
)

// MeshFeatureHold: the Agent honours a member with hold (every platform).
const MeshFeatureHold = "mesh_hold"

// MeshNetworkStatus is one network as the core runs it. The core answers
// it with Tag; the report carries ID.
type MeshNetworkStatus struct {
	ID string `json:"id,omitempty"`
	// Name is set only on a network the Agent kept from the node's local
	// configuration: the legacy network's name, never the secret.
	Name                   string           `json:"name,omitempty"`
	Tag                    string           `json:"tag,omitempty"`
	Running                bool             `json:"running"`
	Error                  string           `json:"error,omitempty"`
	Address                string           `json:"address,omitempty"`
	ForwardSecrecy         bool             `json:"forward_secrecy"`
	Peers                  []MeshPeerStatus `json:"peers"`
	RejectedAdvertisements int              `json:"rejected_advertisements"`
	// Failure is why the kernel does not run the network ({code,
	// detail}, such as native_keys_pending); the report carries it as an
	// alert instead.
	Failure *MeshFailure `json:"failure,omitempty"`
	// StaticKey is this node's static public key in the network (the
	// kernel's static_keys), from which Control builds native_keys;
	// empty for a network without one.
	StaticKey string      `json:"static_key,omitempty"`
	Overlaps  []string    `json:"overlaps,omitempty"`
	Alerts    []MeshAlert `json:"alerts,omitempty"`
	// ExternalBridge is the digest of the bridge the kernel applies now
	// (externalBridge: allowDigest, routesDigest, allowCount, appliedAt),
	// passed on as the kernel gives it, an explicit null (no bridge runs)
	// included. Control confirms its allow list by it. A kernel read just
	// now that does not take external_bridge runs no bridge: every
	// network then reports null. Otherwise left out (nil) whenever the
	// Agent does not know the kernel's bridge: the network is held, the
	// apply failed or the kernel could not be read; Control never takes
	// that as no bridge.
	ExternalBridge json.RawMessage `json:"externalBridge,omitempty"`
	// Paths is the kernel's custom path state (networks[].paths[]: id,
	// target, via, state, unreachable, reason), passed on unchanged; the
	// Agent does not read it.
	Paths json.RawMessage `json:"paths,omitempty"`
	// Native is the kernel's native protocol status (networks[].native),
	// passed on; left out when the kernel gives none.
	Native json.RawMessage `json:"native,omitempty"`
	// HostGroups is the kernel's host group state (networks[].hostGroups[]:
	// cidr, role, advertising, withheld), passed on unchanged; the Agent
	// does not read it. Left out when the kernel gives none.
	HostGroups json.RawMessage `json:"hostGroups,omitempty"`
}

// MeshFailure is why the kernel does not run a network.
type MeshFailure struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// Managed tells whether the network is managed (the default kind):
// a region network that admits only the native_keys. Any kind but legacy
// counts as managed, so an unknown one is never run open.
func (n MeshNetwork) Managed() bool {
	return n.Kind != MeshKindLegacy
}

// MeshHold is why a network is not given to the kernel: an alert code
// and its detail, or "" to give it.
func (n MeshNetwork) MeshHold(nativeKeys, native bool) (code, detail string) {
	switch {
	case n.Kind != "" && n.Kind != MeshKindManaged && n.Kind != MeshKindLegacy:
		return MeshAlertInvalidKind, fmt.Sprintf("network kind %q is neither managed nor legacy", n.Kind)
	case n.Managed() && !nativeKeys:
		return MeshAlertNativeKeysUnsupported, "the kernel does not take native_keys, so it cannot keep this managed network to the operator's own nodes; update it"
	case n.Managed() && !native && n.NativeSection().State == MeshNativeActive:
		return MeshAlertNativeUnsupported, "the network runs the native protocol and the kernel does not take it; update it"
	}
	return "", ""
}

// The network kinds.
const (
	MeshKindManaged = "managed"
	MeshKindLegacy  = "legacy"
)

// MeshPeerStatus is one peer of a network.
type MeshPeerStatus struct {
	Address        string   `json:"address"`
	Subnets        []string `json:"subnets,omitempty"`
	Via            []string `json:"via,omitempty"`
	Hops           int      `json:"hops"`
	LatencyMs      int      `json:"latency_ms"`
	ForwardSecrecy bool     `json:"forward_secrecy"`
}

// Mesh alert codes. The core raises the address ones (requirement R29),
// start_refused (R12), external_bridge_lock_held, external_bridge_cleanup_failed, and the code of a network it holds back
// (failure, such as native_keys_pending); the Agent raises unsupported,
// takeover_pending, native_keys_unsupported, invalid_kind,
// external_bridge_unsupported, external_bridge_downgrade_residue,
// paths_unsupported and legacy_network_unmanaged.
const (
	MeshAlertTakeoverPending  = "takeover_pending"
	MeshAlertAddressConflict  = "address_conflict"
	MeshAlertAddressUnmanaged = "address_unmanaged"
	MeshAlertUnsupported      = "unsupported"
	MeshAlertStartRefused     = "start_refused"
	// MeshAlertNativeKeysUnsupported: the kernel does not take
	// native_keys, so the Agent holds the managed network back.
	MeshAlertNativeKeysUnsupported = "native_keys_unsupported"
	// MeshAlertInvalidKind: the network's kind is neither managed nor
	// legacy, so the Agent holds it back.
	MeshAlertInvalidKind = "invalid_kind"
	// MeshAlertExternalBridgeUnsupported: the kernel does not take
	// external_bridge, so the network runs without its bridge.
	MeshAlertExternalBridgeUnsupported = "external_bridge_unsupported"
	// MeshAlertExternalBridgeDowngradeResidue: the node bridged the
	// network on a kernel that takes external_bridge and now runs one
	// that does not, which leaves the newer kernel's bridge rules alone.
	MeshAlertExternalBridgeDowngradeResidue = "external_bridge_downgrade_residue"
	// MeshAlertExternalBridgeLockHeld: raised by the kernel, which could
	// not take the host's bridge lock (another process on the host runs
	// a bridge) and so does not list mesh_external_bridge.
	MeshAlertExternalBridgeLockHeld = "external_bridge_lock_held"
	// MeshAlertExternalBridgeCleanupFailed: raised by the kernel, whose
	// start-up cleanup of the bridge failed, so it does not list
	// mesh_external_bridge while earlier rules may still apply. The Agent
	// treats it like MeshAlertExternalBridgeLockHeld.
	MeshAlertExternalBridgeCleanupFailed = "external_bridge_cleanup_failed"
	// MeshAlertPathsUnsupported: the kernel does not list mesh_paths, so
	// the network runs on default routing without its custom paths.
	MeshAlertPathsUnsupported = "paths_unsupported"
	// MeshAlertLegacyNetworkUnmanaged: the network is a legacy one the
	// Agent kept from the node's local configuration because the panel does
	// not deliver it; also raised on a panel network that clashes with it
	// (same name or id, which is then not applied), and on every panel
	// network while that local configuration cannot be used, or listens on
	// a port the kept network uses (reason port_conflict).
	MeshAlertLegacyNetworkUnmanaged = "legacy_network_unmanaged"
)

// MeshAlert is one alert of a network.
type MeshAlert struct {
	Code    string `json:"code"`
	Address string `json:"address,omitempty"`
	Peer    string `json:"peer,omitempty"`
	Detail  string `json:"detail,omitempty"`
	// Reason is a machine-readable sub-code; set only for
	// legacy_network_unmanaged (the MeshLegacyReason constants).
	Reason string `json:"reason,omitempty"`
}

// Reasons of a legacy_network_unmanaged alert.
const (
	MeshLegacyReasonConfigPermission = "config_permission"
	MeshLegacyReasonConfigInvalid    = "config_invalid"
	MeshLegacyReasonConfigIO         = "config_io"
	MeshLegacyReasonNameTaken        = "name_taken"
	MeshLegacyReasonKept             = "kept"
	MeshLegacyReasonKernelRefused    = "kernel_refused"
	// MeshLegacyReasonPortConflict: the panel network listens on a port a
	// kept local legacy network uses, so it is not applied until the port
	// differs.
	MeshLegacyReasonPortConflict = "port_conflict"
)

// MeshTakeoverResult says what the takeover found and stopped.
type MeshTakeoverResult struct {
	Found   bool     `json:"found"`
	Stopped []string `json:"stopped,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// MeshState is what the kernel answers on GET /v1/mesh: its instance id,
// the networks it runs, and the region requests the node owner made on the
// node (the kernel command mesh_request_region) that wait to go to
// Control.
type MeshState struct {
	InstanceID string `json:"instance_id,omitempty"`
	// StaticKeys are the node's static public keys, one per secure-mode
	// network, by the network's name.
	StaticKeys     []MeshStaticKey     `json:"static_keys,omitempty"`
	Networks       []MeshNetworkStatus `json:"networks"`
	RegionRequests []MeshRegionRequest `json:"region_requests,omitempty"`
	// Alerts are the kernel's node-level alerts (optional): the kernel
	// repeats external_bridge_lock_held and external_bridge_cleanup_failed here, so it shows while the kernel
	// runs no network.
	Alerts []MeshAlert `json:"alerts,omitempty"`
	// RegionProbe is region_probe (null or an object), raw.
	RegionProbe json.RawMessage `json:"region_probe,omitempty"`
}

// MeshInstanceID tells whether id is a valid instance id: 1-64 letters,
// digits or dashes, starting with a letter or digit (so it never reads as
// a command-line option).
func MeshInstanceID(id string) bool {
	if id == "" || len(id) > 64 || id[0] == '-' {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// MeshRegionRequest is one region request the kernel holds: ID names it to
// the kernel, Network is the name (network.name) of the network it was
// made on.
type MeshRegionRequest struct {
	ID      string `json:"id"`
	Network string `json:"network,omitempty"`
	Region  string `json:"region"`
	Reason  string `json:"reason,omitempty"`
	// Withdraw marks the withdrawal of the node's pending request; Region
	// and Reason are then empty.
	Withdraw bool `json:"withdraw,omitempty"`
}

// MeshRegionRequestReasonMax bounds the reason, in characters.
const MeshRegionRequestReasonMax = 500

// MeshRegionRequestReport is the payload of the PackageReport plugin_id
// "mesh", kind "mesh.region_request", version "v1".
type MeshRegionRequestReport struct {
	Region   string `json:"region,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Withdraw bool   `json:"withdraw,omitempty"`
}

// Report is the request as Control takes it (a withdrawal as {"withdraw": true}): the region must be a region
// code; a longer reason is cut to MeshRegionRequestReasonMax characters.
func (r MeshRegionRequest) Report() (MeshRegionRequestReport, error) {
	if r.Withdraw {
		return MeshRegionRequestReport{Withdraw: true}, nil
	}
	if !meshID(r.Region) {
		return MeshRegionRequestReport{}, fmt.Errorf("region %q is not a region code", r.Region)
	}
	reason := strings.TrimSpace(strings.ToValidUTF8(r.Reason, ""))
	if runes := []rune(reason); len(runes) > MeshRegionRequestReasonMax {
		reason = string(runes[:MeshRegionRequestReasonMax])
	}
	return MeshRegionRequestReport{Region: r.Region, Reason: reason}, nil
}

// MeshStaticKey is the node's static public key in one network: Network
// is the network's name (network.name), StaticKey the 32-byte X25519 key
// in standard base64 with padding.
type MeshStaticKey struct {
	Network   string `json:"network"`
	StaticKey string `json:"static_key"`
}

// MeshStaticKeyValid tells whether key is a 32-byte key in standard base64
// with padding (44 characters).
func MeshStaticKeyValid(key string) bool {
	if len(key) != 44 {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(key)
	return err == nil && len(raw) == 32
}
