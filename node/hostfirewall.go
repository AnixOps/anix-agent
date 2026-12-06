package node

import (
	"sync"
	"time"

	"github.com/AnixOps/anix-agent/v5/kernelfwd"
	networkv1 "github.com/AnixOps/anix-control/sdk/api/network/v1"
	"github.com/AnixOps/anix-control/sdk/network"
	log "github.com/sirupsen/logrus"
)

// hostFirewallEvery spaces out the scans of the host's nftables ruleset
// (the status loop may report more often, on every plan change).
const hostFirewallEvery = 60 * time.Second

// hostFirewallReader builds NetworkStatus.host_firewall: the foreign DNAT
// rules, the boot configuration and the cloud provider of the host. The
// result is kept for hostFirewallEvery; the cloud provider is probed once.
type hostFirewallReader struct {
	// boot, cloud and now are replaced in tests.
	boot  func() kernelfwd.Boot
	cloud func() string
	now   func() time.Time

	cloudOnce sync.Once
	provider  string

	mu      sync.Mutex
	at      time.Time
	scanned bool
	last    *networkv1.HostFirewall
}

// newHostFirewallReader answers the reader of a kernel-less (NetworkOnly)
// host that has nftables, nil for one that has not. A node with a core
// gets none: it is not scanned and reports no host firewall.
func newHostFirewallReader(available bool) *hostFirewallReader {
	if !available {
		return nil
	}
	return &hostFirewallReader{boot: kernelfwd.ScanBoot, cloud: kernelfwd.DetectCloudProvider, now: time.Now}
}

// read answers the host firewall facts, or nil when the ruleset cannot be
// read or the facts do not pass network.CheckHostFirewall: the status is
// then sent without them.
func (r *hostFirewallReader) read(kernel *kernelfwd.Manager) *networkv1.HostFirewall {
	// The cloud probe may take a second: it runs before the lock is taken,
	// once, so that no other reader waits on the mutex for it.
	r.cloudOnce.Do(func() { r.provider = r.cloud() })
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.scanned && now.Sub(r.at) < hostFirewallEvery {
		return r.last
	}
	r.at, r.scanned, r.last = now, true, nil
	rules, err := kernel.ScanForeignDNAT()
	if err != nil {
		log.WithField("component", "agent-network").WithError(err).Debug("Could not read the host's nftables ruleset")
		return nil
	}
	firewall := &networkv1.HostFirewall{}
	for _, rule := range rules {
		if len(firewall.ForeignDnats) >= network.MaxForeignDnats {
			break
		}
		if rule.Table == kernelfwd.Table || len(rule.Table) > network.MaxHostFirewallText ||
			len(rule.Family) > network.MaxHostFirewallText || len(rule.ToAddr) > network.MaxHostFirewallText {
			continue
		}
		firewall.ForeignDnats = append(firewall.ForeignDnats, &networkv1.ForeignDnat{
			Table: rule.Table, Family: rule.Family, Protocol: rule.Protocol,
			Port: uint32(rule.DPort), ToHost: rule.ToAddr, ToPort: uint32(rule.ToPort),
		})
	}
	boot := r.boot()
	firewall.FlushRulesetAtBoot = boot.FlushRuleset
	if len(boot.Files) > 0 && len(boot.Files[0]) <= network.MaxHostFirewallText {
		firewall.BootConfigPath = boot.Files[0]
	}
	if restored, _ := kernel.LastRestored(); !restored.IsZero() {
		firewall.TableRestoredAtUnixMs = restored.UnixMilli()
	}
	if network.KnownCloudProvider(r.provider) {
		firewall.CloudProvider = r.provider
	}
	if err := network.CheckHostFirewall(firewall); err != nil {
		log.WithField("component", "agent-network").WithError(err).Warn("Dropped the host firewall facts of the status")
		return nil
	}
	r.last = firewall
	return firewall
}
