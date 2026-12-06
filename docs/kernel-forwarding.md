# Kernel forwarding (nftables)

A plan's `kernel_forwards` (Control's `ENGINE_NFTABLES` forward hops) are run by
the Agent itself in `kernelfwd/`, with no process listening on the forwarded
port: connections to the port are rewritten in the kernel towards the targets.

## The table

The Agent owns one table, `inet edge_nat`, and touches nothing else: it never
flushes the ruleset and never edits `/etc/nftables.conf` or other tables.

- Prerouting (`type nat`, priority `-101`, which is `dstnat - 1`): DNAT with
  `fib daddr type local` towards the healthy targets (one target, or a map for
  several; `round_robin`, `random`, `ip_hash`, `failover`). The priority is one
  before the usual `dstnat` of other tables, so the panel's rules run first and
  win over an operator's own DNAT on the same port; that rule then never sees
  the connection (a connection is NAT'd once).
- Each DNAT rule first sets the conntrack mark `ct mark set ct mark |
  0x41580000` (the bits are or-ed in, the operator's other mark bits are kept).
  Masquerade and the counters match `ct mark & 0x41580000 == 0x41580000` as
  well as the original port, so only connections our rules rewrote are
  masqueraded and counted. A connection another table DNAT'd on the same port
  keeps its client address and is not counted.
  The bits `0x41580000` of the conntrack mark are reserved for the Agent:
  other tooling (firewalls, policy routing, other tables) must not set them,
  or its connections would be masqueraded and counted as ours.
- Postrouting: masquerade for `ct status dnat` with our mark, per forwarded
  port.
- Forward chain: per-forward byte counters (same mark and port match), kept
  across table replacements.
- The table is replaced whole with one `nft -f` (delete and create in the same
  transaction). A plan with no kernel forwards deletes it.
- `net.ipv4.ip_forward` is set to 1. IPv6 forwarding is the operator's: an IPv6
  target without `net.ipv6.conf.all.forwarding=1` is reported as an error.

## Hosts without a core

A machine that runs only the Agent (no anix core, no anx-node) still runs
kernel forwards. When the core runs no network model and the host is Linux with
the `nft` command, the node still gets the network component:

- It lists the network capability with no kinds (device `proxy-<node id>`).
- It applies only the plan's `kernel_forwards` and reports their
  `PortForwardStatus`.
- Every other part of a plan (lines, ingresses, egresses, transports, port
  forwards, reverse proxies) is not applied to anything; each is reported with
  state `UNSUPPORTED` and the detail "this device runs no core: only kernel
  forwards run here". A plan with kernel forwards and such parts is not
  refused: the kernel forwards apply.

### No kernel installed: `NetworkOnly`

With no `anx-node` on the host, set `"NetworkOnly": true` on the node and
leave `"Cores": []`. When every node is `NetworkOnly` and no core is
configured, the Agent starts no core (the default core selection is skipped, so
a missing `anx-node` is no concern), registers with Control, runs no
inbounds or users for the node, and runs the network component above with
nftables. The Agent's Hello lists the core as `none`.

A host with a core that runs the model behaves as before: kernel forwards stay
with the Agent and the rest of the plan goes to the core.

## Keeping the table

Every 60 seconds the Agent reads its table back (`nft -j list table inet
edge_nat`) and compares a hash of its chains, rules and counter declarations
(handles and counter values left out, so traffic does not change it) with the
hash taken right after it wrote the table. When the table is gone or differs,
for example after `systemctl reload nftables` with a `flush ruleset` in the
configuration, the Agent writes the current forwards again and logs one warning.
`Manager.Heal()` does the same check on demand; `Manager.LastRestored()` answers
the time and number of restores. Counters start from zero after a restore of a
deleted table.

To keep the table across a reload, the host's nftables configuration must not
flush the whole ruleset (`flush ruleset`), or the Agent restores the table at
the next check.

## Forwarding across reboots

When kernel forwards are applied, the Agent writes
`/etc/sysctl.d/90-anixops-forward.conf` with `net.ipv4.ip_forward = 1`, only
when that file does not exist (the installer's drop-in, which has more
settings, is kept). The Agent never removes it, also when no forward is left:
the file may be what the host's other forwarding relies on, and
`ip_forward=1` does no harm to a host that forwards nothing.

## Host scan helpers

Read-only helpers in `kernelfwd` that feed the status report (see "Reporting
to the panel" below):

- `(*Manager).ScanForeignDNAT()` and `ParseForeignDNAT(json)`: DNAT rules of
  tables other than `edge_nat` from `nft -j list ruleset` (table, family,
  protocol, dport, target address and port; at most `MaxForeignDNAT` = 256;
  only rules in a `type nat hook prerouting` base chain whose expressions are
  exactly an l4 protocol match, a destination port match (`==`, a port or a
  set of ports), an optional counter and a `dnat` to an address are read; a
  rule with any other expression (ip saddr/daddr, iifname, fib, ct, mark,
  `!=`, ranges, maps, set references, jumps, goto) is skipped whole).
  The whitelist holds per chain: rules before a dnat in the same chain
  (`iifname != eth0 accept`, `ip saddr != X return`, `ip saddr 1.2.3.4
  drop`) narrow who reaches it, and adopting the dnat alone would forward
  for everyone at priority -101. So if ANY rule of a prerouting nat base
  chain is outside the whitelist, nothing is reported from that whole chain;
  a chain whose policy is not accept is skipped too. Other chains are read on
  their own. ip6 / inet rules with an ip6 address are read the same way.
- `ScanBoot()`: whether `/etc/nftables.conf` or
  `/etc/sysconfig/nftables.conf` (and the files they include, one level)
  contain `flush ruleset`, and `systemctl is-enabled nftables`.
- `DetectCloudProvider()`: asks provider-internal metadata addresses for at
  most one second in all and answers `aliyun`, `tencent`, `huawei`, `baidu`,
  `volcengine`, `ucloud`, `jd`, `ksyun` or `""`. Providers that share
  `169.254.169.254` are told apart by the machine's DMI strings.

## Reporting to the panel

A host with nftables declares `DeviceCapabilities.kernel_forwards = true` in
its Hello capability, with a core and in NetworkOnly mode alike. Only a
NetworkOnly (kernel-less) node scans the host ruleset and carries
`host_firewall` in its `NetworkStatus`; a normal node with a core reports it
as absent and never runs the scan:

- `foreign_dnats`: `ScanForeignDNAT()` without the Agent's `edge_nat` table,
  at most 256, a rule with a string over 255 bytes skipped;
- `flush_ruleset_at_boot` and `boot_config_path` from `ScanBoot()` (the main
  configuration file that was examined);
- `table_restored_at_unix_ms` from `LastRestored()` (0 for never);
- `cloud_provider` from `DetectCloudProvider()`, probed once per process.

The ruleset and boot scan run at most once per 60 seconds (`hostFirewallEvery`
in `node/hostfirewall.go`); reports in between reuse the last result. The
result must pass `network.CheckHostFirewall`; when the ruleset cannot be read
or the check fails, the field is left out and the status is sent without it.

Documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
are used in all examples and tests.
