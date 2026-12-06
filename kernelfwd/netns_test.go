//go:build linux

package kernelfwd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	networkv1 "github.com/AnixOps/anix-control/sdk/api/network/v1"
)

// The tests below run the real `nft` and need a network namespace of their
// own: they flush the ruleset. CI runs the compiled test binary as
//
//	sudo unshare -n env ANIX_TEST_NETNS=1 ./kernelfwd.test -test.run TestNetns
//
// Without ANIX_TEST_NETNS=1 they are skipped; with it, they refuse to run in
// the namespace of the host's init.

func netnsManager(t *testing.T) *Manager {
	t.Helper()
	if os.Getenv("ANIX_TEST_NETNS") != "1" {
		t.Skip("set ANIX_TEST_NETNS=1 inside a fresh network namespace (sudo unshare -n) to run the real nft tests")
	}
	own, err1 := os.Readlink("/proc/self/ns/net")
	initNS, err2 := os.Readlink("/proc/1/ns/net")
	if err1 != nil || err2 != nil || own == initNS {
		t.Fatalf("refusing to flush rulesets outside a fresh network namespace (self %q/%v, init %q/%v)", own, err1, initNS, err2)
	}
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "net/ipv4"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Proc: proc, HealEvery: 24 * time.Hour}
	if _, err := m.nft("", "flush", "ruleset"); err != nil {
		t.Fatalf("nft is not usable here: %v", err)
	}
	t.Cleanup(func() { m.Close(); _, _ = m.nft("", "flush", "ruleset") })
	return m
}

// chainsOf lists the base chains `nft -j list ruleset` shows as
// "family table name" to their hook and priority.
func chainsOf(t *testing.T, m *Manager) map[string][2]any {
	t.Helper()
	out, err := m.nft("", "-j", "list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Nftables []struct {
			Chain *struct {
				Family string  `json:"family"`
				Table  string  `json:"table"`
				Name   string  `json:"name"`
				Hook   string  `json:"hook"`
				Prio   float64 `json:"prio"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &listed); err != nil {
		t.Fatal(err)
	}
	chains := map[string][2]any{}
	for _, item := range listed.Nftables {
		if c := item.Chain; c != nil && c.Hook != "" {
			chains[c.Family+" "+c.Table+" "+c.Name] = [2]any{c.Hook, c.Prio}
		}
	}
	return chains
}

func netnsForward() []*networkv1.KernelForward {
	return []*networkv1.KernelForward{{
		Id: "R1", Listen: &networkv1.Endpoint{Address: "0.0.0.0", Port: 20022}, Protocols: []string{"tcp"},
		Targets: []*networkv1.ForwardTarget{{Host: "198.51.100.9", Port: 8443}},
		Policy:  &networkv1.ForwardPolicy{Health: &networkv1.ForwardHealth{Disabled: true}},
	}}
}

func TestNetnsApplyHealAndForeignTable(t *testing.T) {
	m := netnsManager(t)
	if err := m.Apply(netnsForward()); err != nil {
		t.Fatal(err)
	}

	// The table as the kernel holds it.
	out, err := m.nft("", "-j", "list", "table", "inet", Table)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(out), " ", "") // nft prints "key": value
	for _, want := range []string{`"name":"prerouting"`, `"hook":"prerouting"`, `"prio":-101`, `"type":"nat"`, `"198.51.100.9"`, `"port":8443`,
		`"masquerade"`, `"name":"u_R1"`, `"name":"d_R1"`, `"mangle"`} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks %s:\n%s", want, text)
		}
	}
	if rules, err := m.nft("", "list", "table", "inet", Table); err != nil ||
		!strings.Contains(strings.ReplaceAll(string(rules), " ", ""), "ctmark&0x41580000==0x41580000") {
		t.Errorf("masquerade and counters match only our mark: %v\n%s", err, rules)
	}

	// The same table read twice hashes the same, and nothing is healed.
	first, err := m.fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if second, _ := m.fingerprint(); second != first {
		t.Fatal("the fingerprint changes between two reads")
	}
	if restored, err := m.Heal(); restored || err != nil {
		t.Fatalf("an untouched table is left alone: %v %v", restored, err)
	}

	// A hand-written table that forwards the same port, and rules with
	// conditions the parser must not take over.
	foreign := `table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 20022 dnat to 192.0.2.77:2222
		udp dport { 5001, 5002 } counter dnat to 192.0.2.8
	}
	chain conditional {
		type nat hook prerouting priority dstnat + 1; policy accept;
		ip saddr 198.51.100.0/24 tcp dport 22 dnat to 192.0.2.5:22
		iifname "lo" tcp dport 23 dnat to 192.0.2.5:23
		tcp dport != 80 dnat to 192.0.2.5:80
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
	}
}
`
	if _, err := m.nft(foreign, "-f", "-"); err != nil {
		t.Fatal(err)
	}
	chains := chainsOf(t, m)
	ours, theirs := chains["inet edge_nat prerouting"], chains["ip nat prerouting"]
	if ours[0] != "prerouting" || theirs[0] != "prerouting" || ours[1].(float64) != -101 || theirs[1].(float64) != -100 || ours[1].(float64) >= theirs[1].(float64) {
		t.Fatalf("our prerouting chain must run before the operator's: %v %v", ours, theirs)
	}
	// The real output feeds the parser: only the chain made of plain rules is
	// read; the chain with conditional rules answers nothing at all.
	ruleset, err := m.nft("", "-j", "list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, f := range ParseForeignDNAT(ruleset) {
		lines = append(lines, f.String())
	}
	want := "ip nat tcp dport 20022 -> 192.0.2.77:2222\nip nat udp dport 5001 -> 192.0.2.8:5001\nip nat udp dport 5002 -> 192.0.2.8:5002"
	if strings.Join(lines, "\n") != want {
		t.Fatalf("foreign DNAT rules:\n%s\nwant\n%s", strings.Join(lines, "\n"), want)
	}
	if restored, _ := m.Heal(); restored {
		t.Fatal("another table does not change ours")
	}

	// A reload that flushes the whole ruleset.
	if _, err := m.nft("", "flush", "ruleset"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.fingerprint(); err == nil {
		t.Fatal("the table should be gone")
	}
	restored, err := m.Heal()
	if !restored || err != nil {
		t.Fatalf("Heal after a flush: %v %v", restored, err)
	}
	if again, err := m.fingerprint(); err != nil || again != first {
		t.Fatalf("the restored table is the one written before: %v", err)
	}
	if at, count := m.LastRestored(); count != 1 || at.IsZero() {
		t.Fatalf("restore record %v %d", at, count)
	}

	// No forwards delete the table.
	if err := m.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.fingerprint(); err == nil {
		t.Fatal("the table should be deleted")
	}
}
