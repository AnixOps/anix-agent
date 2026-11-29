package node

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

// Listen endpoints of mesh networks (docs/mesh.md, the port conflict).
// The kernel's node.listen is a list whose entries are
// {"transport": "tcp"|"udp", "port": N, "address": "<ip>"} (objects only):
// no transport means tcp, no port the default port, no address every
// address (a wildcard). Port 0 is refused by the kernel, so such an entry
// is unreadable and skipped, as is any entry that is not an object. A
// network without a listen list, or with an empty one, does not listen, so
// it never counts as a conflict.

// meshDefaultPort is the port of a listen entry that names none.
const meshDefaultPort = 11010

// Detail of the port_conflict alert: the port only, never a secret.
const legacyDetailPortConflict = "port %d is also used by a kept local legacy network; the panel's network is not applied until its port differs"

// listenEndpoint is one protocol, port and address a network listens on;
// addr is "" for every address.
type listenEndpoint struct {
	proto string
	port  int
	addr  string
}

// listenAddress normalizes a listen address: "" for a wildcard.
func listenAddress(host string) string {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	}
	return host
}

// listenPort reads a port given as a number: none is the default port; 0,
// a fraction, a negative or a number above 65535 (or not a number) is
// invalid, ok false.
func listenPort(value any) (port int, ok bool) {
	switch v := value.(type) {
	case nil:
		return meshDefaultPort, true
	case float64:
		port = int(v)
		if float64(port) != v || port < 1 || port > 65535 {
			return 0, false
		}
		return port, true
	}
	return 0, false
}

// listenEndpoints reads a node.listen list; entries it cannot read are
// skipped (the kernel refuses them itself).
func listenEndpoints(raw json.RawMessage) []listenEndpoint {
	var entries []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &entries) != nil {
		return nil
	}
	var out []listenEndpoint
	for _, entry := range entries {
		var object struct {
			Transport *string `json:"transport"`
			Port      any     `json:"port"`
			Address   string  `json:"address"`
		}
		if json.Unmarshal(entry, &object) != nil {
			continue
		}
		port, ok := listenPort(object.Port)
		if !ok {
			continue
		}
		proto := "tcp"
		if object.Transport != nil {
			proto = strings.ToLower(strings.TrimSpace(*object.Transport))
		}
		out = append(out, listenEndpoint{proto: proto, port: port, addr: listenAddress(object.Address)})
	}
	return out
}

// networkEndpoints is where network listens: a kept network's layered
// node.listen, a panel network's listen.
func networkEndpoints(network panel.MeshNetwork) []listenEndpoint {
	if network.Layered == nil {
		return listenEndpoints(network.Listen)
	}
	var config struct {
		Node struct {
			Listen json.RawMessage `json:"listen"`
		} `json:"node"`
	}
	if json.Unmarshal(network.Layered, &config) != nil {
		return nil
	}
	return listenEndpoints(config.Node.Listen)
}

// overlaps tells whether two endpoints take the same socket: the same
// protocol and port, and addresses where one is a wildcard or both equal.
func (e listenEndpoint) overlaps(other listenEndpoint) bool {
	return e.proto == other.proto && e.port == other.port && (e.addr == "" || other.addr == "" || e.addr == other.addr)
}

// conflictPort answers the lowest port on which an endpoint of a overlaps
// one of b.
func conflictPort(a, b []listenEndpoint) (port int, ok bool) {
	for _, x := range a {
		for _, y := range b {
			if x.overlaps(y) && (!ok || x.port < port) {
				port, ok = x.port, true
			}
		}
	}
	return port, ok
}

// holdPortConflicts holds back each panel network (not yet dropped) that
// listens where a kept network does: the kept one keeps running, the panel's
// is not submitted and reports legacy_network_unmanaged with reason
// port_conflict. It runs again on every delivery, so a changed port frees
// the network. Panel networks among themselves are not checked. The change
// is logged once.
func (c *meshComponent) holdPortConflicts(plan *legacyPlan, panelNetworks, kept []panel.MeshNetwork) {
	var keptEndpoints []listenEndpoint
	for _, network := range kept {
		keptEndpoints = append(keptEndpoints, networkEndpoints(network)...)
	}
	var state []string
	if len(keptEndpoints) > 0 {
		for _, network := range panelNetworks {
			if _, dropped := plan.dropped[network.ID]; dropped {
				continue
			}
			port, ok := conflictPort(networkEndpoints(network), keptEndpoints)
			if !ok {
				continue
			}
			if plan.droppedReason == nil {
				plan.droppedReason = map[string]string{}
			}
			plan.dropped[network.ID] = fmt.Sprintf(legacyDetailPortConflict, port)
			plan.droppedReason[network.ID] = panel.MeshLegacyReasonPortConflict
			state = append(state, network.ID+":"+strconv.Itoa(port))
		}
	}
	slices.Sort(state)
	text := strings.Join(state, ",")
	if text == c.portWarned {
		return
	}
	previous := c.portWarned
	c.portWarned = text
	if text != "" {
		c.logger().WithField("networks", text).Warn("A panel network listens on a port a kept local legacy network uses; the kept one keeps running and the panel's network is not applied until its port differs")
	} else if previous != "" {
		c.logger().Info("No panel network listens on a port a kept local legacy network uses any more")
	}
}
