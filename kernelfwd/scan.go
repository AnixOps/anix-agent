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

// maxForeignDNATText is the longest table, family or target address a
// ForeignDNAT carries (the panel's limit); a rule with a longer one is
// skipped before MaxForeignDNAT counts it.
const maxForeignDNATText = 255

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
// lists them, at most MaxForeignDNAT.
//
// It is a whitelist, because a rule that is taken over loses every
// condition the parser does not carry. A rule is answered only when it sits
// in a base chain of `type nat hook prerouting` and its expressions are
// exactly: matches of the layer 4 protocol (`meta l4proto` equal to tcp,
// udp or a set of them) and of the destination port (`tcp`, `udp` or `th`
// `dport` equal to a port or a set of ports), optionally a counter, and
// then a dnat statement to one address. Any other expression (a match on
// ip saddr or daddr, iifname, fib, ct, mark, a `!=` or a range, a map, a
// set reference, a jump, goto or verdict, a statement after the dnat) skips
// the whole rule; so does a rule of a regular chain or of any other hook.
//
// The whitelist also holds for the chain as a whole: a rule is read in the
// context of the rules before it (an `iifname != eth0 accept`, an
// `ip saddr != X return` or an `ip saddr 1.2.3.4 drop` ahead of a plain
// dnat narrows who reaches that dnat). Adopting the dnat alone would drop
// those conditions and, at priority -101, forward for everyone. So when ANY
// rule of a prerouting nat base chain is outside the whitelist, nothing is
// answered from that chain; the same for a chain whose policy is not
// accept. Rules of other chains are not affected. ip6 rules are read the
// same way as ip ones (family ip6 or inet, an ip6 address target).
// A document that is not nft's answers nothing.
func ParseForeignDNAT(data []byte) []ForeignDNAT {
	var listed struct {
		Nftables []struct {
			Chain *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
				Type   string `json:"type"`
				Hook   string `json:"hook"`
				Policy string `json:"policy"`
			} `json:"chain"`
			Rule *struct {
				Family string            `json:"family"`
				Table  string            `json:"table"`
				Chain  string            `json:"chain"`
				Expr   []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(data, &listed) != nil {
		return nil
	}
	type chainKey [3]string
	prerouting := map[chainKey]bool{}
	for _, item := range listed.Nftables {
		if c := item.Chain; c != nil && c.Type == "nat" && c.Hook == "prerouting" && (c.Policy == "" || c.Policy == "accept") {
			prerouting[chainKey{c.Family, c.Table, c.Name}] = true
		}
	}
	// Read every rule of the chains first; a chain with one rule outside the
	// whitelist is dirty and answers nothing.
	dirty := map[chainKey]bool{}
	found := map[chainKey][]ForeignDNAT{}
	var order []chainKey
	for _, item := range listed.Nftables {
		rule := item.Rule
		if rule == nil {
			continue
		}
		key := chainKey{rule.Family, rule.Table, rule.Chain}
		if rule.Table == Table || !prerouting[key] || dirty[key] {
			continue
		}
		var rules []ForeignDNAT
		if len(rule.Family) <= maxForeignDNATText && len(rule.Table) <= maxForeignDNATText {
			rules = parseDNATRule(rule.Family, rule.Table, rule.Expr)
		}
		for _, f := range rules {
			if len(f.ToAddr) > maxForeignDNATText {
				rules = nil
				break
			}
		}
		if len(rules) == 0 {
			dirty[key] = true
			continue
		}
		if _, seen := found[key]; !seen {
			order = append(order, key)
		}
		found[key] = append(found[key], rules...)
	}
	var out []ForeignDNAT
	for _, key := range order {
		if dirty[key] {
			continue
		}
		for _, f := range found[key] {
			if len(out) >= MaxForeignDNAT {
				return out
			}
			out = append(out, f)
		}
	}
	return out
}

// parseDNATRule reads one rule's expressions under the whitelist of
// ParseForeignDNAT; it answers nothing for a rule with anything else.
func parseDNATRule(family, table string, exprs []json.RawMessage) []ForeignDNAT {
	var protocols []string
	var ports []uint16
	for i, raw := range exprs {
		var expr map[string]json.RawMessage
		if json.Unmarshal(raw, &expr) != nil || len(expr) != 1 {
			return nil
		}
		if match, ok := expr["match"]; ok {
			var matched bool
			if protocols, ports, matched = readMatch(match, protocols, ports); !matched {
				return nil
			}
			continue
		}
		if _, ok := expr["counter"]; ok {
			continue
		}
		dnat, ok := expr["dnat"]
		if !ok || i != len(exprs)-1 {
			return nil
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

// readMatch adds a match's protocol (`meta l4proto`, or the tcp / udp
// payload) and destination ports (`dport` of tcp, udp or th) to what was
// read. It reports false for any other match, for an operator other than
// `==`, for a value it cannot carry exactly (a range, an unknown protocol),
// and for a second match of the same kind, which would narrow the first.
func readMatch(raw json.RawMessage, protocols []string, ports []uint16) ([]string, []uint16, bool) {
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
	if json.Unmarshal(raw, &match) != nil || match.Op != "==" {
		return nil, nil, false
	}
	switch {
	case match.Left.Meta != nil && match.Left.Meta.Key == "l4proto":
		if len(protocols) > 0 {
			return nil, nil, false
		}
		names := stringsOf(match.Right)
		if len(names) == 0 {
			return nil, nil, false
		}
		for _, name := range names {
			if name != "tcp" && name != "udp" {
				return nil, nil, false
			}
		}
		return names, ports, true
	case match.Left.Payload != nil && match.Left.Payload.Field == "dport":
		if len(ports) > 0 {
			return nil, nil, false
		}
		read, ok := portsOf(match.Right)
		if !ok {
			return nil, nil, false
		}
		switch protocol := match.Left.Payload.Protocol; protocol {
		case "tcp", "udp":
			if len(protocols) > 0 && !hasString(protocols, protocol) {
				return nil, nil, false
			}
			protocols = []string{protocol}
		case "th":
			if len(protocols) == 0 {
				// No l4proto match: the rule applies to both.
				protocols = []string{"tcp", "udp"}
			}
		default:
			return nil, nil, false
		}
		return protocols, read, true
	}
	return nil, nil, false
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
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

// portsOf reads a port or a set of plain ports; a range, a prefix or any
// other element makes it fail.
func portsOf(raw json.RawMessage) ([]uint16, bool) {
	var one uint16
	if json.Unmarshal(raw, &one) == nil && one != 0 {
		return []uint16{one}, true
	}
	var set struct {
		Set []json.RawMessage `json:"set"`
	}
	if json.Unmarshal(raw, &set) != nil || len(set.Set) == 0 {
		return nil, false
	}
	var out []uint16
	for _, element := range set.Set {
		var n uint16
		if json.Unmarshal(element, &n) != nil || n == 0 {
			return nil, false
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, true
}

// String names a rule for logs and people.
func (f ForeignDNAT) String() string {
	return fmt.Sprintf("%s %s %s dport %d -> %s:%d", f.Family, f.Table, f.Protocol, f.DPort, f.ToAddr, f.ToPort)
}
