package node

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	vCore "github.com/AnixOps/anix-agent/v5/core"
	"github.com/AnixOps/anix-agent/v5/kernelfwd"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
	"github.com/AnixOps/anix-control/sdk/network"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const hostRuleset = `{"nftables":[
{"chain":{"family":"ip","table":"nat","name":"prerouting","type":"nat","hook":"prerouting"}},
{"rule":{"family":"ip","table":"nat","chain":"prerouting","expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":10003}},
 {"dnat":{"addr":"192.0.2.10","port":22222}}]}},
{"chain":{"family":"inet","table":"edge_nat","name":"prerouting","type":"nat","hook":"prerouting"}},
{"rule":{"family":"inet","table":"edge_nat","chain":"prerouting","expr":[
 {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":20022}},
 {"dnat":{"addr":"198.51.100.9","port":22}}]}}]}`

func fakeFirewall(now *time.Time, scans *int) *hostFirewallReader {
	return &hostFirewallReader{
		boot: func() kernelfwd.Boot {
			return kernelfwd.Boot{Files: []string{"/etc/nftables.conf"}, FlushRuleset: true}
		},
		cloud: func() string { *scans += 1000; return "aliyun" },
		now:   func() time.Time { return *now },
	}
}

func TestKernelForwardsCapabilityDeclared(t *testing.T) {
	withoutRouting(t)
	withNftables(t, true)
	for name, core := range map[string]vCore.Core{
		"no core":   struct{ vCore.Core }{},
		"with core": &fakeNetworkCore{kinds: networkKinds()},
	} {
		component := newNetworkComponent(1, core)
		require.NotNil(t, component, name)
		capability, err := component.HelloCapability()
		require.NoError(t, err, name)
		caps, listed, err := network.DeviceCapabilitiesFromHello([]*agentv1pb.Capability{capability}, "proxy-1")
		require.NoError(t, err, name)
		require.True(t, listed, name)
		assert.True(t, caps.GetKernelForwards(), name)
		if name == "no core" {
			assert.NotNil(t, component.firewall, name)
		} else {
			assert.Nil(t, component.firewall, "a node with a core is not scanned: "+name)
		}
	}
	withNftables(t, false)
	component := newNetworkComponent(1, &fakeNetworkCore{kinds: networkKinds()})
	require.NotNil(t, component)
	assert.False(t, component.caps.GetKernelForwards())
	assert.Nil(t, component.firewall)
}

func TestHostFirewallFilledAndOwnTableExcluded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	scans := 0
	reader := fakeFirewall(&now, &scans)
	kernel := &kernelfwd.Manager{NFT: func(stdin string, args ...string) ([]byte, error) {
		assert.Equal(t, "-j list ruleset", strings.Join(args, " "))
		scans++
		return []byte(hostRuleset), nil
	}}
	got := reader.read(kernel)
	require.NotNil(t, got)
	require.Len(t, got.GetForeignDnats(), 1, "the Agent's own table is not reported")
	rule := got.GetForeignDnats()[0]
	assert.Equal(t, "nat", rule.GetTable())
	assert.Equal(t, "ip", rule.GetFamily())
	assert.Equal(t, "tcp", rule.GetProtocol())
	assert.EqualValues(t, 10003, rule.GetPort())
	assert.Equal(t, "192.0.2.10", rule.GetToHost())
	assert.EqualValues(t, 22222, rule.GetToPort())
	assert.True(t, got.GetFlushRulesetAtBoot())
	assert.Equal(t, "/etc/nftables.conf", got.GetBootConfigPath())
	assert.Equal(t, "aliyun", got.GetCloudProvider())
	assert.Zero(t, got.GetTableRestoredAtUnixMs())
	require.NoError(t, network.CheckHostFirewall(got))

	// Within a minute the ruleset is not read again, nor is the cloud asked.
	before := scans
	now = now.Add(30 * time.Second)
	assert.Same(t, got, reader.read(kernel))
	assert.Equal(t, before, scans)
	now = now.Add(31 * time.Second)
	assert.NotNil(t, reader.read(kernel))
	assert.Equal(t, before+1, scans, "one more ruleset read, no cloud probe")
}

func TestHostFirewallOmittedOnScanError(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	scans := 0
	reader := fakeFirewall(&now, &scans)
	kernel := &kernelfwd.Manager{NFT: func(string, ...string) ([]byte, error) { return nil, errors.New("nft: not permitted") }}
	assert.Nil(t, reader.read(kernel))
	assert.Nil(t, reader.read(kernel), "the failure is kept for the interval too")
}

func TestHostFirewallLimits(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	scans := 0
	reader := fakeFirewall(&now, &scans)
	var b strings.Builder
	long := strings.Repeat("t", 300)
	fmt.Fprintf(&b, `{"nftables":[{"chain":{"family":"ip","table":"%s","name":"c","type":"nat","hook":"prerouting"}}`, long)
	fmt.Fprintf(&b, `,{"rule":{"family":"ip","table":"%s","chain":"c","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":99}},{"dnat":{"addr":"192.0.2.1"}}]}}`, long)
	b.WriteString(`,{"chain":{"family":"ip","table":"nat","name":"c","type":"nat","hook":"prerouting"}}`)
	for i := 0; i < network.MaxForeignDnats+50; i++ {
		fmt.Fprintf(&b, `,{"rule":{"family":"ip","table":"nat","chain":"c","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},{"dnat":{"addr":"192.0.2.1"}}]}}`, 1000+i)
	}
	b.WriteString(`]}`)
	kernel := &kernelfwd.Manager{NFT: func(string, ...string) ([]byte, error) { return []byte(b.String()), nil }}
	got := reader.read(kernel)
	require.NotNil(t, got)
	assert.Len(t, got.GetForeignDnats(), network.MaxForeignDnats)
	for _, rule := range got.GetForeignDnats() {
		assert.Equal(t, "nat", rule.GetTable(), "a table name over 255 bytes is skipped")
	}
	require.NoError(t, network.CheckHostFirewall(got))

	// An unknown cloud id or a too long boot path never reaches the report.
	reader = fakeFirewall(&now, &scans)
	reader.cloud = func() string { return "someone" }
	reader.boot = func() kernelfwd.Boot { return kernelfwd.Boot{Files: []string{strings.Repeat("p", 300)}} }
	got = reader.read(kernel)
	require.NotNil(t, got)
	assert.Empty(t, got.GetCloudProvider())
	assert.Empty(t, got.GetBootConfigPath())
}

func TestHostFirewallNilForNodeWithCore(t *testing.T) {
	withoutRouting(t)
	withNftables(t, true)
	component := newNetworkComponent(1, &fakeNetworkCore{kinds: networkKinds()})
	require.NotNil(t, component)
	assert.Nil(t, component.firewall)
	scans := 0
	component.kernel = &kernelfwd.Manager{NFT: func(string, ...string) ([]byte, error) { scans++; return nil, nil }}
	if component.firewall != nil {
		component.firewall.read(component.kernel)
	}
	assert.Zero(t, scans, "no ruleset scan on a node with a core")
	kernelOnly := newNetworkComponent(1, struct{ vCore.Core }{})
	require.NotNil(t, kernelOnly)
	assert.NotNil(t, kernelOnly.firewall)
}
