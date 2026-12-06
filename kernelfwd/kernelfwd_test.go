package kernelfwd

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	networkv1 "github.com/AnixOps/anix-control/sdk/api/network/v1"
)

func forwards() ([]*networkv1.KernelForward, map[string][]*target) {
	addr := netip.MustParseAddr
	list := []*networkv1.KernelForward{
		{Id: "R1", Listen: &networkv1.Endpoint{Address: "::", Port: 20022}, Protocols: []string{"tcp", "udp"},
			Policy: &networkv1.ForwardPolicy{Balance: "ip_hash"}},
		{Id: "R2", Listen: &networkv1.Endpoint{Address: "10.0.0.1", Port: 443}, Protocols: []string{"tcp"}},
	}
	targets := map[string][]*target{
		"R1": {
			{host: "a", port: 30022, weight: 2, addrs: []netip.Addr{addr("203.0.113.1"), addr("2001:db8::1")}},
			{host: "b", port: 30022, weight: 1, addrs: []netip.Addr{addr("203.0.113.2")}},
		},
		"R2": {
			{host: "c", port: 8443, weight: 1, addrs: []netip.Addr{addr("198.51.100.9")}},
			{host: "d", port: 8443, weight: 1, addrs: []netip.Addr{addr("198.51.100.10")},
				health: health{state: networkv1.TargetHealthState_TARGET_HEALTH_STATE_UNHEALTHY}},
		},
	}
	return list, targets
}

func TestRender(t *testing.T) {
	list, targets := forwards()
	rules, v6 := render(list, targets)
	if !v6 {
		t.Fatal("R1 has an IPv6 target")
	}
	for _, want := range []string{
		"meta l4proto { tcp, udp } th dport 20022 fib daddr type local ct mark set ct mark | 0x41580000 dnat ip addr . port to jhash ip saddr mod 3 map { 0 : 203.0.113.1 . 30022, 1 : 203.0.113.1 . 30022, 2 : 203.0.113.2 . 30022 }",
		"meta l4proto { tcp, udp } th dport 20022 fib daddr type local ct mark set ct mark | 0x41580000 dnat ip6 to [2001:db8::1]:30022",
		// The unhealthy target is left out; the listen address is matched.
		"ip daddr 10.0.0.1 meta l4proto tcp th dport 443 fib daddr type local ct mark set ct mark | 0x41580000 dnat ip to 198.51.100.9:8443",
		"meta l4proto tcp ct status dnat ct mark & 0x41580000 == 0x41580000 ct original proto-dst 443 masquerade",
		"meta l4proto tcp ct status dnat ct mark & 0x41580000 == 0x41580000 ct original proto-dst 443 ct direction original counter name u_R2",
		"type nat hook prerouting priority -101; policy accept;",
		"ct mark & 0x41580000 == 0x41580000 ct original proto-dst 20022 ct direction reply counter name d_R1",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q in\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "ip6 daddr") || strings.Count(rules, "dnat ip") != 3 {
		t.Errorf("R2 listens on IPv4 only:\n%s", rules)
	}
	// Every target down: all of them are used.
	targets["R2"][0].health.state = networkv1.TargetHealthState_TARGET_HEALTH_STATE_UNHEALTHY
	if rules, _ := render(list, targets); !strings.Contains(rules, "numgen inc mod 2") {
		t.Errorf("every target is down, so both are used:\n%s", rules)
	}
}

func TestApplyKeepsCountersAndDeletesTheTable(t *testing.T) {
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "net/ipv4"), 0o755); err != nil {
		t.Fatal(err)
	}
	var scripts []string
	var written []string // the scripts given to `nft -f -`
	listed := 0          // reads of the table (the self-heal baseline)
	m := &Manager{Proc: proc, NFT: func(stdin string, args ...string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "-j list counters table inet " + Table:
			return []byte(`{"nftables":[{"metainfo":{}},{"counter":{"family":"inet","name":"u_R2","table":"edge_nat","packets":3,"bytes":700}}]}`), nil
		case "-j list table inet " + Table:
			// The read Apply keeps as the baseline the table is healed to.
			listed++
			return []byte(`{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"edge_nat"}}]}`), nil
		case "-f -":
			written = append(written, stdin)
			scripts = append(scripts, stdin)
		default:
			scripts = append(scripts, strings.Join(args, " "))
		}
		return nil, nil
	}}
	list, _ := forwards()
	list[1].Targets = []*networkv1.ForwardTarget{{Host: "198.51.100.9", Port: 8443}}
	list[1].Policy = &networkv1.ForwardPolicy{Health: &networkv1.ForwardHealth{Disabled: true}}
	if err := m.Apply(list[1:]); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if len(scripts) != 1 || len(written) != 1 || !strings.Contains(written[0], "counter u_R2 { packets 3 bytes 700 }") ||
		!strings.Contains(written[0], "dnat ip to 198.51.100.9:8443") {
		t.Fatalf("exactly one `nft -f -` script and no other write: scripts %q written %q", scripts, written)
	}
	if listed != 1 {
		t.Fatalf("the table is read once after the write, as the self-heal baseline: %d", listed)
	}
	if on, _ := os.ReadFile(filepath.Join(proc, "net/ipv4/ip_forward")); string(on) != "1" {
		t.Fatal("IPv4 forwarding is not on")
	}
	status := m.Status()
	if len(status) != 1 || status[0].GetUpBytes() != 700 || status[0].GetState() != networkv1.ComponentState_COMPONENT_STATE_APPLIED ||
		len(status[0].GetTargets()) != 1 || status[0].GetTargets()[0].GetHost() != "198.51.100.9" {
		t.Fatalf("status: %v", status)
	}
	if err := m.Apply(nil); err != nil || scripts[len(scripts)-1] != "delete table inet "+Table {
		t.Fatalf("no forwards delete the table: %v %q", err, scripts)
	}
}

// fakeHost is an nft that keeps the table the Agent wrote, as the kernel
// would: `-f -` installs it, `delete table` and a flush remove it.
type fakeHost struct {
	table   string
	scripts int
	// extra is a rule added to the table from outside.
	extra bool
}

func (h *fakeHost) run(stdin string, args ...string) ([]byte, error) {
	switch strings.Join(args, " ") {
	case "-f -":
		h.table, h.extra = stdin, false
		h.scripts++
	case "delete table inet " + Table:
		h.table = ""
	case "-j list counters table inet " + Table:
		return []byte(`{"nftables":[{"metainfo":{}}]}`), nil
	case "-j list table inet " + Table:
		if h.table == "" {
			return nil, errors.New("Error: No such file or directory")
		}
		// Handles and the packet counts of rules differ between reads.
		rule := `{"rule":{"family":"inet","table":"edge_nat","chain":"prerouting","handle":%d,"expr":[{"dnat":{"family":"ip","addr":"198.51.100.9","port":8443}}]}}`
		out := `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"edge_nat","handle":` + strconv.Itoa(h.scripts) + `}},` +
			`{"counter":{"family":"inet","table":"edge_nat","name":"u_R2","handle":5,"packets":` + strconv.Itoa(h.scripts*7) + `,"bytes":1}},` +
			fmt.Sprintf(rule, 10+h.scripts)
		if h.extra {
			out += `,{"rule":{"family":"inet","table":"edge_nat","chain":"prerouting","handle":99,"expr":[{"drop":null}]}}`
		}
		return []byte(out + `]}`), nil
	}
	return nil, nil
}

func healManager(t *testing.T) (*Manager, *fakeHost) {
	t.Helper()
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "net/ipv4"), 0o755); err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{}
	m := &Manager{Proc: proc, NFT: host.run, HealEvery: time.Hour}
	list, _ := forwards()
	list[1].Targets = []*networkv1.ForwardTarget{{Host: "198.51.100.9", Port: 8443}}
	list[1].Policy = &networkv1.ForwardPolicy{Health: &networkv1.ForwardHealth{Disabled: true}}
	if err := m.Apply(list[1:]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m, host
}

func TestHealRestoresADeletedTable(t *testing.T) {
	m, host := healManager(t)
	if restored, err := m.Heal(); restored || err != nil || host.scripts != 1 {
		t.Fatalf("an untouched table is left alone (counters and handles move): %v %v %d", restored, err, host.scripts)
	}
	// An operator's reload that flushes the ruleset.
	host.table = ""
	restored, err := m.Heal()
	if !restored || err != nil || host.scripts != 2 || !strings.Contains(host.table, "dnat ip to 198.51.100.9:8443") {
		t.Fatalf("restore: %v %v %d\n%s", restored, err, host.scripts, host.table)
	}
	at, count := m.LastRestored()
	if count != 1 || time.Since(at) > time.Minute {
		t.Fatalf("restore time %v count %d", at, count)
	}
	if restored, _ := m.Heal(); restored || host.scripts != 2 {
		t.Fatal("the restored table is the baseline again")
	}
}

func TestHealRestoresAChangedTable(t *testing.T) {
	m, host := healManager(t)
	host.extra = true
	if restored, err := m.Heal(); !restored || err != nil || host.scripts != 2 || host.extra {
		t.Fatalf("a rule added from outside is replaced: %v %v %d", restored, err, host.scripts)
	}
}

func TestHealDoesNothingWithoutForwards(t *testing.T) {
	m, host := healManager(t)
	if err := m.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if restored, err := m.Heal(); restored || err != nil || host.table != "" {
		t.Fatalf("no forwards, no table to keep: %v %v %q", restored, err, host.table)
	}
	if _, count := m.LastRestored(); count != 0 {
		t.Fatal("nothing was restored")
	}
}

func TestPersistForwardingKeepsAnExistingDropIn(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{SysctlDir: dir}
	m.persistForwarding()
	path := filepath.Join(dir, forwardDropIn)
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "net.ipv4.ip_forward = 1") || strings.Contains(string(data), "ipv6") {
		t.Fatalf("drop-in: %q %v", data, err)
	}
	if err := os.WriteFile(path, []byte("installer\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.persistForwarding()
	if data, _ := os.ReadFile(path); string(data) != "installer\n" {
		t.Fatalf("an existing drop-in is kept: %q", data)
	}
	// Only Proc set (a test): nothing is written.
	other := t.TempDir()
	(&Manager{Proc: t.TempDir()}).persistForwarding()
	if entries, _ := os.ReadDir(other); len(entries) != 0 {
		t.Fatal("unexpected files")
	}
}

func TestApplyWritesTheDropIn(t *testing.T) {
	m, _ := healManager(t)
	m.SysctlDir = t.TempDir()
	m.mu.Lock()
	m.applied = ""
	m.mu.Unlock()
	if err := m.sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.SysctlDir, forwardDropIn)); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.SysctlDir, forwardDropIn)); err != nil {
		t.Fatal("the drop-in stays when no forward is left")
	}
}
