package anixcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	log "github.com/sirupsen/logrus"
)

// regionInfoDropLogged holds the ids of the networks whose region_info was
// dropped for their kind, so it is logged once per network id.
var regionInfoDropLogged sync.Map

// The intranet mesh (anix-agent docs/mesh.md "Kernel interface"): anixcore
// with the feature meshFeature runs the networks of PUT /v1/mesh, each a
// "type": "mesh" configuration (config_version 1) tagged meshTagPrefix +
// id, and answers their state on GET /v1/mesh. {"networks": []} stops
// them. The sections dns and host_groups go only to a kernel that lists
// meshDNSFeature and meshHostGroupsFeature: the kernel rejects unknown
// fields, and dns.resolver_address goes only to one that also lists
// meshResolverAddressFeature; external_bridge only to one that lists
// meshExternalBridgeFeature. routing.paths goes as it is only to a kernel that
// lists meshPathsFeature; any other kernel gets "paths": []. A network's
// region_request goes only to a kernel that lists
// meshRegionRequestStateFeature. A kernel that lists meshRegionRequestsFeature holds the node
// owner's region requests in the GET answer until
// DELETE /v1/mesh/region_requests/{id}. The top-level region of the body
// goes only to a kernel that lists meshRegionProbeFeature, which then also
// answers region_probe.

// The anixcore features of the mesh.
const (
	meshFeature                = "mesh"
	meshDNSFeature             = "mesh_dns"
	meshResolverAddressFeature = "mesh_resolver_address"
	meshHostGroupsFeature      = "mesh_host_groups"
	meshExternalBridgeFeature  = "mesh_external_bridge"
	meshPathsFeature           = "mesh_paths"
	meshRegionRequestsFeature  = "mesh_region_requests"
	meshRegionProbeFeature     = "mesh_region_probe"
	// meshRegionRequestStateFeature: a network's configuration takes
	// region_request.
	meshRegionRequestStateFeature = "mesh_region_request_state"
	meshNativeKeysFeature         = "mesh_native_keys"
	// meshRegionInfoFeature: a network's configuration takes region_info.
	meshRegionInfoFeature         = "mesh_region_info"
	meshAddressAllocationsFeature = "mesh_address_allocations"
)

// meshTagPrefix starts the kernel tag of a mesh network.
const meshTagPrefix = "mesh-"
const meshConfigPath = "/v1/mesh"

var _ vCore.MeshApplier = (*Core)(nil)

// MeshRegionProbeSupported implements vCore.MeshApplier.
func (c *Core) MeshRegionProbeSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client != nil && c.client.meshRegionProbe.Load()
}

// SetMeshRegion implements vCore.MeshApplier. The region is kept, so a
// restarted anixcore gets it again.
func (c *Core) SetMeshRegion(region json.RawMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.meshRegion = region
}

// MeshKernelFeatures implements vCore.MeshApplier. It is the list of the
// last status answer, which is read again whenever the support is.
func (c *Core) MeshKernelFeatures() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		return nil
	}
	list := c.client.meshFeatures.Load()
	if list == nil {
		return nil
	}
	return slices.Clone(*list)
}

// meshKernelFeatures are the mesh capabilities (mesh and mesh_*) among the
// kernel's features, as it names them: deduplicated and sorted, an entry
// longer than panel.MeshKernelFeatureLen bytes left out, at most
// panel.MeshKernelFeaturesMax of them. It is nil when there are none.
func meshKernelFeatures(features []string) []string {
	var out []string
	for _, name := range features {
		if name != meshFeature && !strings.HasPrefix(name, meshFeature+"_") {
			continue
		}
		if len(name) > panel.MeshKernelFeatureLen {
			continue
		}
		out = append(out, name)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > panel.MeshKernelFeaturesMax {
		out = out[:panel.MeshKernelFeaturesMax]
	}
	return out
}

// MeshNativeKeysSupported implements vCore.MeshApplier.
func (c *Core) MeshNativeKeysSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client != nil && c.client.meshNativeKeys.Load()
}

// MeshExternalBridgeSupported implements vCore.MeshApplier.
func (c *Core) MeshExternalBridgeSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client != nil && c.client.meshExternalBridge.Load()
}

// MeshPathsSupported implements vCore.MeshApplier.
func (c *Core) MeshPathsSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client != nil && c.client.meshPaths.Load()
}

// MeshSupported implements vCore.MeshApplier.
func (c *Core) MeshSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client != nil && c.client.mesh.Load()
}

// ApplyMesh implements vCore.MeshApplier. The networks are kept, so a
// restarted anixcore gets them again.
func (c *Core) ApplyMesh(networks []panel.MeshNetwork) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		return errors.New("anixcore: the core is not started")
	}
	if c.meshForwarding.mayBeActive {
		return errors.New("anixcore mesh: forwarding requires a compound apply")
	}
	if !c.client.mesh.Load() {
		c.mesh = nil
		if len(networks) == 0 {
			return nil
		}
		return vCore.ErrMeshUnsupported
	}
	c.mesh = append([]panel.MeshNetwork{}, networks...)
	return c.putMesh()
}

// putMesh sends c.mesh; c.mu is held.
func (c *Core) putMesh() error {
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	inputs := c.meshPutInputs(c.mesh, c.meshRegion)
	if err := c.client.do(ctx, http.MethodPut, meshConfigPath, inputs.body(), nil); err != nil {
		c.meshApplied = nil
		return fmt.Errorf("anixcore mesh: %w", err)
	}
	c.meshApplied = &inputs
	return nil
}

type meshPutInputs struct {
	networks   []panel.MeshNetwork
	region     json.RawMessage
	take       meshSections
	takeRegion bool
}

// meshPutInputs captures the ordinary sections while c.mu selects the client.
func (c *Core) meshPutInputs(networks []panel.MeshNetwork, region json.RawMessage) meshPutInputs {
	return meshPutInputs{networks: slices.Clone(networks), region: slices.Clone(region),
		take: meshSections{
			dns: c.client.meshDNS.Load(), dnsResolver: c.client.meshResolverAddress.Load(),
			hostGroups: c.client.meshHostGroups.Load(), externalBridge: c.client.meshExternalBridge.Load(),
			nativeKeys: c.client.meshNativeKeys.Load(), paths: c.client.meshPaths.Load(),
			regionRequest:      c.client.meshRegionRequestState.Load(),
			regionInfo:         c.client.meshRegionInfo.Load(),
			addressAllocations: c.client.meshAddressAllocations.Load(),
			native:             c.client.meshNative.Load(),
		},
		takeRegion: c.client.meshRegionProbe.Load(),
	}
}

func (inputs meshPutInputs) body() map[string]any {
	return meshPutBody(inputs.networks, inputs.take, inputs.region, inputs.takeRegion)
}

func meshPutBody(networks []panel.MeshNetwork, take meshSections, region json.RawMessage, takeRegion bool) map[string]any {
	body := meshBody(networks, take)
	// An older kernel refuses the whole body with an unsupported region.
	if takeRegion && present(region) {
		body["region"] = region
	}
	return body
}

// replayMesh gives a fresh anixcore the networks; c.mu is held.
func (c *Core) replayMesh() error {
	if c.mesh == nil || !c.client.mesh.Load() || c.meshForwarding.mayBeActive {
		return nil
	}
	return c.putMesh()
}

// MeshStatus implements vCore.MeshApplier. An instance id that is not
// 1-64 letters, digits or dashes is left out, as is a static key that is
// not 32 bytes in standard base64, as are region requests
// without an id that fits a path segment the same way, and every region
// request of a kernel without meshRegionRequestsFeature.
func (c *Core) MeshStatus(ctx context.Context) (panel.MeshState, error) {
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	if client == nil || !client.mesh.Load() {
		return panel.MeshState{}, vCore.ErrMeshUnsupported
	}
	var answer panel.MeshState
	if err := client.do(ctx, http.MethodGet, "/v1/mesh", nil, &answer); err != nil {
		return panel.MeshState{}, fmt.Errorf("anixcore mesh status: %w", err)
	}
	if !panel.MeshInstanceID(answer.InstanceID) {
		answer.InstanceID = ""
	}
	keys := answer.StaticKeys[:0]
	for _, key := range answer.StaticKeys {
		if key.Network != "" && panel.MeshStaticKeyValid(key.StaticKey) {
			keys = append(keys, key)
		}
	}
	answer.StaticKeys = keys
	if len(keys) == 0 {
		answer.StaticKeys = nil
	}
	// region_probe is null or an object, passed on as it is; without the
	// feature (or with anything else) it is left out.
	if !client.meshRegionProbe.Load() || !jsonObjectOrNull(answer.RegionProbe) {
		answer.RegionProbe = nil
	}
	for i := range answer.Networks {
		answer.Networks[i].ID = strings.TrimPrefix(answer.Networks[i].Tag, meshTagPrefix)
		answer.Networks[i].Tag = ""
		// externalBridge has three states, all passed on: a digest, an
		// explicit null (the kernel runs no bridge on this network, so
		// Control may release its addresses), or no key (unknown: never
		// read as no bridge).
		if len(answer.Networks[i].ExternalBridge) == 0 {
			answer.Networks[i].ExternalBridge = nil
		}
	}
	requests := answer.RegionRequests[:0]
	if client.meshRegionRequests.Load() {
		for _, request := range answer.RegionRequests {
			if panel.MeshInstanceID(request.ID) {
				requests = append(requests, request)
			}
		}
	}
	answer.RegionRequests = requests
	if len(answer.RegionRequests) == 0 {
		answer.RegionRequests = nil
	}
	return answer, nil
}

// DoneMeshRegionRequest implements vCore.MeshApplier.
func (c *Core) DoneMeshRegionRequest(ctx context.Context, id string) error {
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	if client == nil || !client.meshRegionRequests.Load() {
		return vCore.ErrMeshUnsupported
	}
	if !panel.MeshInstanceID(id) {
		return fmt.Errorf("anixcore mesh: region request id %q is invalid", id)
	}
	err := client.do(ctx, http.MethodDelete, "/v1/mesh/region_requests/"+id, nil, nil)
	if err != nil && !isStatus(err, http.StatusNotFound) {
		return fmt.Errorf("anixcore mesh region request: %w", err)
	}
	return nil
}

// meshSections are the optional parts of a network the kernel takes.
type meshSections struct {
	dns, dnsResolver, hostGroups, externalBridge, nativeKeys, paths, regionRequest, regionInfo bool
	addressAllocations, native                                                                 bool
}

// meshBody is the PUT /v1/mesh body of networks: each flat network of the
// panel in the kernel's layered configuration, with dns, host_groups and
// native_keys only when the kernel takes them (dns.resolver_address only
// with mesh_resolver_address, region_info only with mesh_region_info and only on a managed network). routing.paths goes only with mesh_paths, else
// as an empty list (meshRouting). A network the kernel must
// not run (MeshHold: a managed one on a kernel without native_keys, which
// would run it open to any node, or one of an unknown kind) is left out
// here too, so a restarted, older kernel never gets it on replay; the
// key list is dropped only from legacy networks, where it only names the
// members' implementation. A network with Layered goes as it is, with its
// tag, and none of the above applies to its sections.
func meshBody(networks []panel.MeshNetwork, take meshSections) map[string]any {
	out := make([]map[string]any, 0, len(networks))
	for _, n := range networks {
		if code, _ := n.MeshHold(take.nativeKeys, take.native); code != "" {
			continue
		}
		// A network kept from the node's local configuration goes as it
		// is, under its tag.
		if n.Layered != nil {
			var config map[string]json.RawMessage
			if json.Unmarshal(n.Layered, &config) != nil || config == nil {
				continue
			}
			layered := make(map[string]any, len(config)+2)
			for key, value := range config {
				if key == "address_allocations" || key == "legacy_forwarding" || key == "native" {
					// These optional fields belong to Control's configuration.
					continue
				}
				layered[key] = value
			}
			layered["tag"], layered["type"] = meshTagPrefix+n.ID, "mesh"
			out = append(out, layered)
			continue
		}
		network := map[string]any{"name": n.Name, "secret": n.Secret, "secure_mode": n.SecureMode}
		if n.Cipher != "" {
			network["cipher"] = n.Cipher
		}
		if n.Kind != "" {
			network["kind"] = n.Kind
		}
		if take.nativeKeys && present(n.NativeKeys) {
			network["native_keys"] = n.NativeKeys
		}
		node := map[string]any{"address": n.Address}
		if n.AddressV6 != "" {
			node["address_v6"] = n.AddressV6
		}
		if n.Role != "" {
			node["role"] = n.Role
		}
		if len(n.Listen) > 0 {
			node["listen"] = n.Listen
		}
		// waypoint_relay goes only when true, with mesh_paths, and not on an
		// access node (which the kernel refuses with it).
		if n.WaypointRelay && take.paths && n.Role != "access" {
			node["waypoint_relay"] = true
		}
		config := map[string]any{
			"tag": meshTagPrefix + n.ID, "type": "mesh", "config_version": 1,
			"network": network, "node": node, "peers": n.Peers,
		}
		if len(n.Peers) == 0 {
			config["peers"] = []any{}
		}
		if len(n.Subnets) > 0 {
			config["subnets"] = n.Subnets
		}
		if len(n.Routing) > 0 {
			config["routing"] = n.Routing
			if !take.paths {
				config["routing"] = meshRouting(n.Routing)
			}
		}
		if take.dns && present(n.DNS) {
			config["dns"] = meshDNS(n.DNS, take.dnsResolver)
		}
		if take.hostGroups && present(n.HostGroups) {
			config["host_groups"] = n.HostGroups
		}
		if take.externalBridge && present(n.ExternalBridge) {
			config["external_bridge"] = n.ExternalBridge
		}
		// null is no request: left out, as an older kernel refuses the key.
		if take.regionRequest && present(n.RegionRequest) {
			config["region_request"] = n.RegionRequest
		}
		// region_info goes as the panel gave it, only to a kernel that
		// lists mesh_region_info; null is none.
		// Only a managed network (kind managed or unset) takes it: the
		// kernel refuses a non-null region_info on any other kind, and
		// with it the whole configuration.
		if take.regionInfo && present(n.RegionInfo) {
			if n.Kind == "" || n.Kind == panel.MeshKindManaged {
				config["region_info"] = n.RegionInfo
			} else if _, seen := regionInfoDropLogged.LoadOrStore(n.ID, true); !seen {
				log.WithField("core", coreType).WithField("network", n.ID).WithField("kind", n.Kind).
					Debug("dropping region_info: the kernel takes it only on a managed network")
			}
		}
		if take.addressAllocations && n.Kind == panel.MeshKindManaged && present(n.AddressAllocations) {
			config["address_allocations"] = n.AddressAllocations
		}
		// Only a managed network of a kernel that lists it takes native.
		if take.native && present(n.Native) && (n.Kind == "" || n.Kind == panel.MeshKindManaged) {
			config["native"] = n.Native
		}
		out = append(out, config)
	}
	return map[string]any{"networks": out}
}

// meshDNS is the dns section for the kernel: without resolver it drops
// resolver_address, which an older kernel rejects as an unknown field
// (and with it the whole configuration). A section that is not an object
// goes as it is, for the kernel to refuse.
func meshDNS(dns json.RawMessage, resolver bool) json.RawMessage {
	if resolver {
		return dns
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(dns, &fields) != nil || fields == nil {
		return dns
	}
	if _, ok := fields["resolver_address"]; !ok {
		return dns
	}
	delete(fields, "resolver_address")
	out, err := json.Marshal(fields)
	if err != nil {
		return dns
	}
	return out
}

// meshRouting is the routing section for a kernel without mesh_paths: it
// replaces a non-empty paths list with [], which that kernel takes as no
// custom paths. Anything else goes as it is: a section that is not an
// object, one without paths, and paths that is not a list (null, an
// object, ...), which every kernel then refuses alike, as a kernel with
// mesh_paths does.
func meshRouting(routing json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(routing, &fields) != nil || fields == nil {
		return routing
	}
	var list []json.RawMessage
	if json.Unmarshal(fields["paths"], &list) != nil || len(list) == 0 {
		return routing
	}
	fields["paths"] = json.RawMessage(`[]`)
	out, err := json.Marshal(fields)
	if err != nil {
		return routing
	}
	return out
}

// jsonObjectOrNull tells whether raw is a JSON object or null.
func jsonObjectOrNull(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var fields map[string]json.RawMessage
	return json.Unmarshal(raw, &fields) == nil
}

// present tells whether a section was sent, not empty nor null.
func present(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null"
}
