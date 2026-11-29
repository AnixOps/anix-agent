package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/common/layout"
)

// The local legacy network (docs/mesh.md): a node the standalone installer
// took over holds its legacy network in a local configuration file. Before
// its first apply the Agent reads that file once; a legacy network the
// panel does not deliver is kept in a record of the Agent's own and
// submitted together with the panel's networks, so the switch to the Agent
// never drops it silently. A panel network of the same name replaces it.

// defaultLegacySource is the standalone installer's configuration.
const defaultLegacySource = "/etc/anixops-mesh/mesh.json"

// legacySourceLimit bounds the local configuration that is read.
const legacySourceLimit = 1 << 20

// legacyPreferredID is the id a kept network gets, unless a panel network
// has it.
const legacyPreferredID = "legacy-local"

// legacyKeeping: the standalone installer's configuration exists on Linux only.
var legacyKeeping = runtime.GOOS == "linux"

// errLegacyUnreadable holds the mesh back while the local configuration
// cannot be read: applying only the panel's networks would drop the local
// one.
var errLegacyUnreadable = errors.New("the local mesh configuration could not be read")

// legacyDetailUnreadable is the alert detail while it cannot be read.
const legacyDetailUnreadable = "local configuration unreadable"

// legacyDetailKept is the alert detail of a kept network.
const legacyDetailKept = "kept from the local installer configuration; the panel does not deliver this legacy network"

// legacyRecord is the file legacyFile holds. Its existence means the local
// configuration was scanned; the list may be empty.
type legacyRecord struct {
	Version  int                 `json:"version"`
	Networks []panel.MeshNetwork `json:"networks"`
}

func (c *meshComponent) legacySourceFile() string {
	if c.legacySource != "" {
		return c.legacySource
	}
	return defaultLegacySource
}

func (c *meshComponent) legacyFile() string {
	if c.legacyPath != "" {
		return c.legacyPath
	}
	return filepath.Join(layout.StateDir, "mesh", "legacy-kept.json")
}

// mergeLegacy answers the networks to submit: the panel's, then each kept
// local network the panel does not deliver by name, with the ids of the
// kept ones. A kept network the panel now delivers leaves the record for
// good. The panel's slice is never changed. On an error the networks are
// the panel's, to report but not to apply.
func (c *meshComponent) mergeLegacy(panelNetworks []panel.MeshNetwork) ([]panel.MeshNetwork, map[string]bool, error) {
	if !legacyKeeping {
		return panelNetworks, nil, nil
	}
	kept, err := c.loadLegacy()
	if err != nil {
		if text := err.Error(); text != c.legacyWarned {
			c.legacyWarned = text
			c.logger().WithError(err).Warn("Holding the mesh back: the local mesh configuration cannot be used")
		}
		return panelNetworks, nil, errLegacyUnreadable
	}
	c.legacyWarned = ""
	names := make(map[string]bool, len(panelNetworks))
	ids := make(map[string]bool, len(panelNetworks))
	for _, network := range panelNetworks {
		names[network.Name] = true
		ids[network.ID] = true
	}
	var rest []panel.MeshNetwork
	for _, item := range kept {
		if !names[item.Name] {
			rest = append(rest, item)
		}
	}
	if len(rest) != len(kept) {
		if err := c.writeLegacy(rest); err != nil {
			c.logger().WithError(err).Warn("Cannot update the record of the kept local mesh networks")
		} else {
			c.logger().Info("The panel delivers a kept local mesh network now; the panel's replaces it")
		}
	}
	if len(rest) == 0 {
		return panelNetworks, nil, nil
	}
	merged := append(make([]panel.MeshNetwork, 0, len(panelNetworks)+len(rest)), panelNetworks...)
	keptIDs := make(map[string]bool, len(rest))
	for _, item := range rest {
		if names[item.Name] {
			continue
		}
		names[item.Name] = true
		item.ID = freeLegacyID(item.ID, ids)
		ids[item.ID] = true
		keptIDs[item.ID] = true
		merged = append(merged, item)
	}
	return merged, keptIDs, nil
}

// freeLegacyID is id, or id-2, id-3, ... the first one not in used.
func freeLegacyID(id string, used map[string]bool) string {
	if !used[id] {
		return id
	}
	for n := 2; ; n++ {
		if candidate := id + "-" + strconv.Itoa(n); !used[candidate] {
			return candidate
		}
	}
}

// loadLegacy reads the record, scanning the local configuration first when
// there is none. Any failure leaves the record as it was.
func (c *meshComponent) loadLegacy() ([]panel.MeshNetwork, error) {
	data, err := os.ReadFile(c.legacyFile()) // #nosec G304 -- the Agent's own state file.
	switch {
	case err == nil:
		var record legacyRecord
		if err := json.Unmarshal(data, &record); err != nil {
			return nil, fmt.Errorf("decode the record of kept mesh networks: %w", err)
		}
		for _, item := range record.Networks {
			if err := item.Check(); err != nil {
				return nil, fmt.Errorf("the record of kept mesh networks: %w", err)
			}
		}
		return record.Networks, nil
	case !os.IsNotExist(err):
		return nil, err
	}
	kept, err := c.scanLegacy()
	if err != nil {
		return nil, err
	}
	if err := c.writeLegacy(kept); err != nil {
		c.logger().WithError(err).Warn("Cannot record the kept local mesh networks")
	}
	return kept, nil
}

// scanLegacy reads the local configuration: nil for none or a network that
// is not a legacy one, else that network.
func (c *meshComponent) scanLegacy() ([]panel.MeshNetwork, error) {
	path := c.legacySourceFile()
	file, err := os.Open(path) // #nosec G304 -- the standalone installer's configuration.
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, legacySourceLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > legacySourceLimit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, legacySourceLimit)
	}
	item, err := legacyFromLayered(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if item == nil {
		return nil, nil
	}
	return []panel.MeshNetwork{*item}, nil
}

// layeredMesh is the kernel's layered mesh configuration (config_version 1),
// the inverse of what the kernel interface sends.
type layeredMesh struct {
	Type          string `json:"type"`
	ConfigVersion int    `json:"config_version"`
	Network       struct {
		Name       string `json:"name"`
		Secret     string `json:"secret"`
		SecureMode bool   `json:"secure_mode"`
		Cipher     string `json:"cipher"`
		Kind       string `json:"kind"`
	} `json:"network"`
	Node struct {
		Address   string          `json:"address"`
		AddressV6 string          `json:"address_v6"`
		Role      string          `json:"role"`
		Listen    json.RawMessage `json:"listen"`
	} `json:"node"`
	Peers          json.RawMessage `json:"peers"`
	Subnets        json.RawMessage `json:"subnets"`
	Routing        json.RawMessage `json:"routing"`
	DNS            json.RawMessage `json:"dns"`
	HostGroups     json.RawMessage `json:"host_groups"`
	ExternalBridge json.RawMessage `json:"external_bridge"`
}

// legacyFromLayered converts a layered configuration into a flat network.
// Only an explicit legacy kind is kept (nil otherwise); native_keys and the
// region request are not taken. The kept network is invalid when it lacks a
// name, secret or address.
func legacyFromLayered(data []byte) (*panel.MeshNetwork, error) {
	var in layeredMesh
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("decode the mesh configuration: %w", err)
	}
	if in.Type != "mesh" {
		return nil, errors.New("not a mesh configuration")
	}
	if in.Network.Kind != panel.MeshKindLegacy {
		return nil, nil
	}
	out := panel.MeshNetwork{
		ID: legacyPreferredID, Name: in.Network.Name, Secret: in.Network.Secret,
		SecureMode: in.Network.SecureMode, Cipher: in.Network.Cipher, Kind: panel.MeshKindLegacy,
		Address: in.Node.Address, AddressV6: in.Node.AddressV6, Role: in.Node.Role,
		Listen: layeredSection(in.Node.Listen), Peers: layeredSection(in.Peers),
		Subnets: layeredSection(in.Subnets), Routing: layeredSection(in.Routing),
		DNS: layeredSection(in.DNS), HostGroups: layeredSection(in.HostGroups),
		ExternalBridge: layeredSection(in.ExternalBridge),
	}
	if err := out.Check(); err != nil {
		return nil, err
	}
	return &out, nil
}

// layeredSection drops a section that is empty or null.
func layeredSection(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return raw
}

// writeLegacy writes the record, an empty list included: the file marks
// the local configuration as scanned.
func (c *meshComponent) writeLegacy(networks []panel.MeshNetwork) error {
	if networks == nil {
		networks = []panel.MeshNetwork{}
	}
	data, err := json.Marshal(legacyRecord{Version: 1, Networks: networks})
	if err != nil {
		return err
	}
	return writeAtomic(c.legacyFile(), ".legacy-kept-*.json", data)
}
