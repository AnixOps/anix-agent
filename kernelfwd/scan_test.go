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
{"rule":{"family":"ip","table":"nat","chain":"prerouting","handle":6,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"range":[1000,2000]}}},
 {"dnat":{"addr":"192.0.2.20"}}]}},
{"rule":{"family":"ip","table":"nat","chain":"prerouting","handle":7,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":9000}},
 {"dnat":{"addr":{"map":{"key":{"numgen":{"mode":"inc","mod":2}},"data":{"set":[]}}}}}]}},
{"rule":{"family":"ip","table":"nat","chain":"prerouting","handle":8,"expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":9100}},
 {"redirect":{"port":3128}}]}},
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
	b.WriteString(`{"nftables":[`)
	for i := 0; i < MaxForeignDNAT+50; i++ {
		if i > 0 {
			b.WriteString(",")
		}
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
