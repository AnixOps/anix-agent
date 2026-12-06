package kernelfwd

import (
	"fmt"
	"strings"
	"testing"
)

// A ruleset as `nft -j list ruleset` prints it: a table ip nat with two
// forwards, an inet table with the forms of other statements, the Agent's
// own table and rules that cannot be read.
const rulesetFixture = `{"nftables":[
{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},
{"table":{"family":"ip","name":"nat","handle":1}},
{"chain":{"family":"ip","table":"nat","name":"prerouting","handle":1,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
{"rule":{"family":"ip","table":"nat","chain":"prerouting","handle":4,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":10003}},
 {"counter":{"packets":0,"bytes":0}},
 {"dnat":{"addr":"192.0.2.10","port":22222}}]}},
{"rule":{"family":"ip","table":"nat","chain":"prerouting","handle":5,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":10000}},
 {"dnat":{"addr":"198.51.100.7"}}]}},
{"table":{"family":"inet","name":"fw","handle":2}},
{"chain":{"family":"inet","table":"fw","name":"pre","handle":1,"type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
{"rule":{"family":"inet","table":"fw","chain":"pre","handle":3,"expr":[
 {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},
 {"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":8080}},
 {"dnat":{"family":"ip","addr":"203.0.113.5","port":80}}]}},
{"rule":{"family":"inet","table":"fw","chain":"pre","handle":4,"expr":[
 {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},
 {"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":{"set":[5001,5002]}}},
 {"dnat":{"family":"ip6","addr":"2001:db8::7","port":5001}}]}},
{"rule":{"family":"inet","table":"fw","chain":"pre","handle":5,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":7000}},
 {"dnat":{"family":"ip","addr":"192.0.2.77"}}]}},
{"rule":{"family":"ip","table":"nat","chain":"dirty","handle":6,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"range":[1000,2000]}}},
 {"dnat":{"addr":"192.0.2.20"}}]}},
{"rule":{"family":"ip","table":"nat","chain":"dirty","handle":7,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":9000}},
 {"dnat":{"addr":{"map":{"key":{"numgen":{"mode":"inc","mod":2}},"data":{"set":[]}}}}}]}},
{"rule":{"family":"ip","table":"nat","chain":"dirty","handle":8,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":9100}},
 {"redirect":{"port":3128}}]}},
{"chain":{"family":"ip","table":"nat","name":"dirty","handle":2,"type":"nat","hook":"prerouting","prio":-90,"policy":"accept"}},
{"chain":{"family":"inet","table":"edge_nat","name":"prerouting","handle":1,"type":"nat","hook":"prerouting","prio":-101,"policy":"accept"}},
{"rule":{"family":"inet","table":"edge_nat","chain":"prerouting","handle":2,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},
 {"dnat":{"family":"ip","addr":"198.51.100.9","port":8443}}]}},
{"rule":{"family":"ip","table":"nat","chain":"postrouting","handle":9,"expr":[{"masquerade":null}]}}
]}`

func TestParseForeignDNAT(t *testing.T) {
	got := ParseForeignDNAT([]byte(rulesetFixture))
	var lines []string
	for _, f := range got {
		lines = append(lines, f.String())
	}
	want := []string{
		"ip nat tcp dport 10003 -> 192.0.2.10:22222",
		"ip nat udp dport 10000 -> 198.51.100.7:10000",
		"inet fw tcp dport 8080 -> 203.0.113.5:80",
		"inet fw tcp dport 5001 -> 2001:db8::7:5001",
		"inet fw tcp dport 5002 -> 2001:db8::7:5001",
		"inet fw udp dport 5001 -> 2001:db8::7:5001",
		"inet fw udp dport 5002 -> 2001:db8::7:5001",
		"inet fw tcp dport 7000 -> 192.0.2.77:7000",
		"inet fw udp dport 7000 -> 192.0.2.77:7000",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if got[0].Table != "nat" || got[0].Family != "ip" || got[0].DPort != 10003 || got[0].ToPort != 22222 || got[0].ToAddr != "192.0.2.10" {
		t.Fatalf("fields: %+v", got[0])
	}
}

func TestParseForeignDNATToleratesJunk(t *testing.T) {
	for _, in := range []string{"", "not json", "{}", `{"nftables":"x"}`, `{"nftables":[{"rule":{"table":"t","expr":[1,"a",{"dnat":5}]}}]}`} {
		if got := ParseForeignDNAT([]byte(in)); len(got) != 0 {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestParseForeignDNATCapsEntries(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"nftables":[{"chain":{"family":"ip","table":"nat","name":"c","type":"nat","hook":"prerouting"}}`)
	for i := 0; i < MaxForeignDNAT+50; i++ {
		b.WriteString(",")
		fmt.Fprintf(&b, `{"rule":{"family":"ip","table":"nat","chain":"c","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},{"dnat":{"addr":"192.0.2.1"}}]}}`, 1000+i)
	}
	b.WriteString(`]}`)
	if got := ParseForeignDNAT([]byte(b.String())); len(got) != MaxForeignDNAT {
		t.Fatalf("entries: %d", len(got))
	}
}

func TestScanForeignDNATRunsNftReadOnly(t *testing.T) {
	var calls []string
	m := &Manager{NFT: func(stdin string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return []byte(rulesetFixture), nil
	}}
	got, err := m.ScanForeignDNAT()
	if err != nil || len(got) == 0 || len(calls) != 1 || calls[0] != "-j list ruleset" {
		t.Fatalf("%v %v %v", got, err, calls)
	}
}

// natChains declares the chains the rules of the whitelist tests sit in.
const natChains = `{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting","prio":-100}},
{"chain":{"family":"ip","table":"nat","name":"output","type":"nat","hook":"output","prio":-100}},
{"chain":{"family":"ip","table":"nat","name":"postrouting","type":"nat","hook":"postrouting","prio":100}},
{"chain":{"family":"ip","table":"nat","name":"filtering","type":"filter","hook":"prerouting","prio":-150}},
{"chain":{"family":"ip","table":"nat","name":"sub"}},`

const (
	dportMatch = `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}}`
	dnatStmt   = `{"dnat":{"addr":"192.0.2.5","port":22}}`
)

// A rule that has a condition the parser does not carry must be skipped as a
// whole: taking it over would widen what it forwards.
func TestParseForeignDNATSkipsRulesWithOtherConditions(t *testing.T) {
	rule := func(chain string, exprs ...string) string {
		return `{"rule":{"family":"ip","table":"nat","chain":"` + chain + `","expr":[` + strings.Join(exprs, ",") + `]}}`
	}
	cases := map[string]string{
		"ip saddr":      rule("prerouting", `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"198.51.100.0","len":24}}}}`, dportMatch, dnatStmt),
		"ip daddr":      rule("prerouting", `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"203.0.113.1"}}`, dportMatch, dnatStmt),
		"iifname":       rule("prerouting", `{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}}`, dportMatch, dnatStmt),
		"fib":           rule("prerouting", `{"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}}`, dportMatch, dnatStmt),
		"ct state":      rule("prerouting", `{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"new"}}`, dportMatch, dnatStmt),
		"mark":          rule("prerouting", `{"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":1}}`, dportMatch, dnatStmt),
		"negation":      rule("prerouting", `{"match":{"op":"!=","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}}`, dnatStmt),
		"range":         rule("prerouting", `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"range":[20,30]}}}`, dnatStmt),
		"set range":     rule("prerouting", `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[22,{"range":[30,40]}]}}}`, dnatStmt),
		"sport too":     rule("prerouting", `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"sport"}},"right":1000}}`, dportMatch, dnatStmt),
		"icmp":          rule("prerouting", `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"icmp"}}`, dportMatch, dnatStmt),
		"two ports":     rule("prerouting", dportMatch, `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":23}}`, dnatStmt),
		"jump":          rule("prerouting", dportMatch, `{"jump":{"target":"sub"}}`),
		"verdict":       rule("prerouting", dportMatch, `{"accept":null}`, dnatStmt),
		"after":         rule("prerouting", dportMatch, dnatStmt, `{"log":null}`),
		"mark set":      rule("prerouting", dportMatch, `{"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}`, dnatStmt),
		"output":        rule("output", dportMatch, dnatStmt),
		"postrouting":   rule("postrouting", dportMatch, dnatStmt),
		"filter chain":  rule("filtering", dportMatch, dnatStmt),
		"regular chain": rule("sub", dportMatch, dnatStmt),
		"unknown chain": rule("nowhere", dportMatch, dnatStmt),
	}
	for name, one := range cases {
		doc := `{"nftables":[` + natChains + one + `]}`
		if got := ParseForeignDNAT([]byte(doc)); len(got) != 0 {
			t.Errorf("%s: the rule must be skipped, got %v", name, got)
		}
	}
	// The plain forms still parse, with a counter as well.
	plain := []string{
		rule("prerouting", dportMatch, dnatStmt),
		rule("prerouting", dportMatch, `{"counter":{"packets":1,"bytes":60}}`, dnatStmt),
		rule("prerouting", `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}}`, `{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":22}}`, dnatStmt),
	}
	for i, one := range plain {
		doc := `{"nftables":[` + natChains + one + `]}`
		got := ParseForeignDNAT([]byte(doc))
		if len(got) != 1 || got[0].String() != "ip nat tcp dport 22 -> 192.0.2.5:22" {
			t.Errorf("plain rule %d: %v", i, got)
		}
	}
}

// chainDoc builds a ruleset of one table "t" with the given prerouting nat
// chains, each a name, a policy and its rules (expression lists).
func chainDoc(chains map[string][]string, policies map[string]string) string {
	var items []string
	for name, rules := range chains {
		policy := policies[name]
		if policy == "" {
			policy = "accept"
		}
		items = append(items, `{"chain":{"family":"ip","table":"t","name":"`+name+`","type":"nat","hook":"prerouting","prio":-100,"policy":"`+policy+`"}}`)
		for _, r := range rules {
			items = append(items, `{"rule":{"family":"ip","table":"t","chain":"`+name+`","expr":[`+r+`]}}`)
		}
	}
	return `{"nftables":[` + strings.Join(items, ",") + `]}`
}

func plainRule(port int, to string) string {
	return fmt.Sprintf(`{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},{"dnat":{"addr":"%s"}}`, port, to)
}

// A rule before the dnat in the same chain narrows who reaches it; the
// dnat alone would then forward for everyone, so the chain answers nothing.
func TestParseForeignDNATDirtyChainAnswersNothing(t *testing.T) {
	leading := map[string]string{
		"accept": `{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"eth0"}},{"accept":null}`,
		"return": `{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"198.51.100.1"}},{"return":null}`,
		"drop":   `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"1.2.3.4"}},{"drop":null}`,
		"jump":   `{"jump":{"target":"other"}}`,
	}
	for name, lead := range leading {
		doc := chainDoc(map[string][]string{"pre": {lead, plainRule(22, "192.0.2.5")}}, nil)
		if got := ParseForeignDNAT([]byte(doc)); len(got) != 0 {
			t.Errorf("%s: a chain with a leading rule must answer nothing, got %v", name, got)
		}
		// The dirty rule after the plain one taints the chain as well.
		doc = chainDoc(map[string][]string{"pre": {plainRule(22, "192.0.2.5"), lead}}, nil)
		if got := ParseForeignDNAT([]byte(doc)); len(got) != 0 {
			t.Errorf("%s (after): got %v", name, got)
		}
	}
}

func TestParseForeignDNATCleanChainAnswersAll(t *testing.T) {
	doc := chainDoc(map[string][]string{"pre": {plainRule(22, "192.0.2.5"), plainRule(23, "192.0.2.6")}}, nil)
	if got := ParseForeignDNAT([]byte(doc)); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

func TestParseForeignDNATOnlyCleanChainsAreRead(t *testing.T) {
	doc := chainDoc(map[string][]string{
		"clean": {plainRule(22, "192.0.2.5"), plainRule(23, "192.0.2.6")},
		"dirty": {`{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"1.2.3.4"}},{"drop":null}`, plainRule(80, "192.0.2.7")},
	}, nil)
	got := ParseForeignDNAT([]byte(doc))
	if len(got) != 2 || got[0].DPort != 22 || got[1].DPort != 23 {
		t.Fatalf("got %v", got)
	}
}

func TestParseForeignDNATSkipsChainWithPolicyNotAccept(t *testing.T) {
	for _, policy := range []string{"drop", "reject"} {
		doc := chainDoc(map[string][]string{"pre": {plainRule(22, "192.0.2.5")}}, map[string]string{"pre": policy})
		if got := ParseForeignDNAT([]byte(doc)); len(got) != 0 {
			t.Errorf("policy %s: got %v", policy, got)
		}
	}
}

// goto, set references and ip6 rules: goto and set references are outside
// the whitelist; ip6 rules are whitelist-parsed like ip ones.
func TestParseForeignDNATGotoSetsAndIPv6(t *testing.T) {
	negative := map[string]string{
		"goto":          `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"goto":{"target":"sub"}}`,
		"dport set ref": `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"@ports"}},{"dnat":{"addr":"192.0.2.5"}}`,
		"addr set ref":  `{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"dnat":{"addr":"@targets"}}`,
		"saddr set ref": `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@allowed"}},` + plainRule(22, "192.0.2.5"),
	}
	for name, rule := range negative {
		doc := chainDoc(map[string][]string{"pre": {rule}}, nil)
		if got := ParseForeignDNAT([]byte(doc)); len(got) != 0 {
			t.Errorf("%s: got %v", name, got)
		}
	}
	ip6 := `{"nftables":[{"chain":{"family":"ip6","table":"nat6","name":"pre","type":"nat","hook":"prerouting","policy":"accept"}},
{"rule":{"family":"ip6","table":"nat6","chain":"pre","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"dnat":{"addr":"2001:db8::9","port":8443}}]}}]}`
	got := ParseForeignDNAT([]byte(ip6))
	if len(got) != 1 || got[0].String() != "ip6 nat6 tcp dport 443 -> 2001:db8::9:8443" {
		t.Fatalf("ip6 dnat: %v", got)
	}
	ip6Saddr := strings.Replace(ip6, `"expr":[`, `"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"2001:db8::1"}},`, 1)
	if got := ParseForeignDNAT([]byte(ip6Saddr)); len(got) != 0 {
		t.Fatalf("ip6 saddr rule must be skipped: %v", got)
	}
}
