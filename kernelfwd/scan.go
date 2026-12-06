package kernelfwd

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
)

// MaxForeignDNAT caps the DNAT rules ScanForeignDNAT and
// ParseForeignDNAT answer.
const MaxForeignDNAT = 256

// ForeignDNAT is a DNAT rule of a table the Agent does not own: what the
// host already forwards by itself. It is read only; the Agent never
// changes such a table.
type ForeignDNAT struct {
	Table    string `json:"table"`
	Family   string `json:"family"`
	Protocol string `json:"protocol"` // "tcp" or "udp"
	DPort    uint16 `json:"dport"`
	ToAddr   string `json:"to_addr"`
	ToPort   uint16 `json:"to_port"` // the dport when the rule keeps the port
}

// ScanForeignDNAT lists the DNAT rules of the host's other nftables tables
// (`nft -j list ruleset`, read only).
func (m *Manager) ScanForeignDNAT() ([]ForeignDNAT, error) {
	out, err := m.nft("", "-j", "list", "ruleset")
	if err != nil {
		return nil, err
	}
	return ParseForeignDNAT(out), nil
}

// ParseForeignDNAT reads `nft -j list ruleset` output and answers the DNAT
// rules of the tables other than the Agent's, in the order the ruleset
// lists them, at most MaxForeignDNAT. A rule it cannot read (a range, a
// map, a set of addresses, an unknown match) is skipped; so is a document
// that is not nft's.
func ParseForeignDNAT(data []byte) []ForeignDNAT {
	var listed struct {
		Nftables []struct {
			Rule *struct {
				Family string            `json:"family"`
				Table  string            `json:"table"`
				Expr   []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(data, &listed) != nil {
		return nil
	}
	var out []ForeignDNAT
	for _, item := range listed.Nftables {
		rule := item.Rule
		if rule == nil || rule.Table == Table {
			continue
		}
		for _, found := range parseDNATRule(rule.Family, rule.Table, rule.Expr) {
			if len(out) >= MaxForeignDNAT {
				return out
			}
			out = append(out, found)
		}
	}
	return out
}

// parseDNATRule reads one rule's expressions: the protocol and destination
// port matches before a dnat statement.
func parseDNATRule(family, table string, exprs []json.RawMessage) []ForeignDNAT {
	var protocols []string
	var ports []uint16
	for _, raw := range exprs {
		var expr map[string]json.RawMessage
		if json.Unmarshal(raw, &expr) != nil {
			continue
		}
		if match, ok := expr["match"]; ok {
			protocols, ports = readMatch(match, protocols, ports)
			continue
		}
		dnat, ok := expr["dnat"]
		if !ok {
			continue
		}
		var statement struct {
			Addr json.RawMessage `json:"addr"`
			Port json.RawMessage `json:"port"`
		}
		if json.Unmarshal(dnat, &statement) != nil || len(ports) == 0 || len(protocols) == 0 {
			return nil
		}
		var addr string
		if json.Unmarshal(statement.Addr, &addr) != nil {
			return nil
		}
		parsed, err := netip.ParseAddr(addr)
		if err != nil {
			return nil
		}
		addr = parsed.Unmap().String()
		var found []ForeignDNAT
		for _, protocol := range protocols {
			for _, dport := range ports {
				to := dport
				if len(statement.Port) > 0 {
					var n uint16
					if json.Unmarshal(statement.Port, &n) != nil || n == 0 {
						return nil
					}
					to = n
				}
				found = append(found, ForeignDNAT{Table: table, Family: family, Protocol: protocol, DPort: dport, ToAddr: addr, ToPort: to})
			}
		}
		return found
	}
	return nil
}

// readMatch adds a match's protocol (meta l4proto, or tcp / udp payload)
// and destination ports (`dport` of tcp, udp or th) to what was read.
func readMatch(raw json.RawMessage, protocols []string, ports []uint16) ([]string, []uint16) {
	var match struct {
		Op   string `json:"op"`
		Left struct {
			Payload *struct {
				Protocol string `json:"protocol"`
				Field    string `json:"field"`
			} `json:"payload"`
			Meta *struct {
				Key string `json:"key"`
			} `json:"meta"`
		} `json:"left"`
		Right json.RawMessage `json:"right"`
	}
	if json.Unmarshal(raw, &match) != nil || (match.Op != "" && match.Op != "==") {
		return protocols, ports
	}
	switch {
	case match.Left.Meta != nil && match.Left.Meta.Key == "l4proto":
		var names []string
		for _, name := range stringsOf(match.Right) {
			if name == "tcp" || name == "udp" {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			protocols = names
		}
	case match.Left.Payload != nil && match.Left.Payload.Field == "dport":
		switch match.Left.Payload.Protocol {
		case "tcp", "udp":
			protocols = []string{match.Left.Payload.Protocol}
		case "th":
			if len(protocols) == 0 {
				// No l4proto match: the rule applies to both.
				protocols = []string{"tcp", "udp"}
			}
		default:
			return protocols, ports
		}
		ports = portsOf(match.Right)
	}
	return protocols, ports
}

// stringsOf reads a string or a set of strings.
func stringsOf(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var set struct {
		Set []string `json:"set"`
	}
	if json.Unmarshal(raw, &set) == nil {
		return set.Set
	}
	return nil
}

// portsOf reads a port or a set of ports; ranges are left out.
func portsOf(raw json.RawMessage) []uint16 {
	var one uint16
	if json.Unmarshal(raw, &one) == nil && one != 0 {
		return []uint16{one}
	}
	var set struct {
		Set []json.RawMessage `json:"set"`
	}
	if json.Unmarshal(raw, &set) != nil {
		return nil
	}
	var out []uint16
	for _, element := range set.Set {
		var n uint16
		if json.Unmarshal(element, &n) == nil && n != 0 {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// String names a rule for logs and people.
func (f ForeignDNAT) String() string {
	return fmt.Sprintf("%s %s %s dport %d -> %s:%d", f.Family, f.Table, f.Protocol, f.DPort, f.ToAddr, f.ToPort)
}
