# Changelog

## Unreleased

### Added

- Mesh: the Agent relays the native protocol settings of managed networks,
  enrollment and renewal of their certificates and their network graphs
  between Control (`mesh-native.v1`) and a kernel that lists
  `mesh_native_protocol_v1`, and reports the kernel's `native` status. Other
  kernels get the same configuration as before; an active network is not
  applied on them (alert `native_unsupported`).

## 5.0.15 - 2026-12-27

### Security

- Build with Go 1.26.12 and `golang.org/x/net` v0.64.0, which fix known
  vulnerabilities in the HTTP/2 and header handling code (GO-2026-7049,
  GO-2026-7051, GO-2026-7052), and `go-jose` v4.1.5 (GO-2026-6812,
  GO-2026-6813).

### Added

- Kernel forwards: a host that runs only the Agent (no core with the network
  model) but has nftables now runs the network plan's `kernel_forwards`: it
  lists the network capability with no kinds, applies the kernel forwards,
  reports their status, and reports every other part of a plan as
  `UNSUPPORTED` instead of refusing the plan. Hosts with a core are unchanged.
- Node option `NetworkOnly`: with every node set and `Cores` empty, the Agent
  starts no core (no `anx-node` needed) and only applies the network plan's
  kernel forwards.
- Kernel forwards: every 60 seconds (and on demand, `Manager.Heal`) the Agent
  checks that its `inet edge_nat` table is still as written and writes it again
  when it was removed or changed from outside, with one warning; the restore
  time is kept (`Manager.LastRestored`).
- Kernel forwards: applying them also writes `/etc/sysctl.d/90-anixops-forward.conf`
  (`net.ipv4.ip_forward = 1`) when no such drop-in exists, so forwarding
  survives a reboot. It is never removed.
- `kernelfwd`: read-only host scan helpers for later status reports
  (`ParseForeignDNAT`, `ScanBoot`, `DetectCloudProvider`); see
  `docs/kernel-forwarding.md`.
- Mesh: pass the node-level `waypoint_relay` from Control to a kernel that
  advertises `mesh_paths`, only when true and not on an access node;
  otherwise it is omitted and the network reports `paths_unsupported`.
- Mesh: pass expiring `address_allocations` from Control to a kernel that
  advertises `mesh_address_allocations`, for explicitly managed networks.
- Mesh: enable legacy forwarding through the local `MeshLegacyForwarding`
  setting on Linux with a supported kernel started by Agent. Agent advertises
  the capability per authenticated Control stream and applies it only after
  negotiation. The setting defaults to off.

### Fixed

- Mesh: retry a failed forwarding withdrawal during a hold while its Control
  configuration is still current on the authenticated stream.

### Changed

- Network plans: private targets are granted per link. The anx-server that
  accepts a transport gets its `Forwarding.private_targets` on that link's
  user (`private_targets` of `AddUsers`), no longer as process flags, and a
  changed set is sent again without restarting the process. A target that is
  not a host name or a private (RFC 1918, ULA, 100.64.0.0/10) address with a
  port is left out with a warning. An anx-server binary that does not take
  them gets none and logs a warning; as before, private targets need
  anx-node 0.1.0-alpha.27 or later on the exit. `contracts/anx` and the management
  client are resynced.

## 5.0.14 - 2026-11-29

### Added

- Mesh: the kernel's per-network `hostGroups[]` status (`cidr`, `role`,
  `advertising`, `withheld`) is passed on to Control unchanged as
  `networks[].hostGroups` in `mesh.status`, and left out when the kernel
  gives none. The Agent does not read it.
- Mesh: a network's `region_info` from the panel is passed to the kernel
  verbatim, only when the kernel lists `mesh_region_info` and only on a
  managed network (otherwise it is dropped, as the kernel refuses unknown
  fields and a non-null `region_info` on a legacy network). `mesh.status` carries
  `kernel_features`, the kernel's `mesh` and `mesh_*` capabilities
  (deduplicated, sorted, at most 64 entries of 64 bytes), kept apart from
  the Agent's own `features`.
- Mesh: the panel may send `"hold": true` in the member `mesh` (only to an
  Agent that lists `mesh_hold`): the Agent keeps the networks it runs and
  ignores that delivery's networks, region and takeover, and `mesh.status`
  carries `held: true` meanwhile. `mesh_hold` is reported in `features` on
  every platform.
- Mesh: `mesh.status` carries a top-level `platform` (the node's operating
  system as Go names it), so the panel can tell which nodes may bridge a
  legacy network.
- Mesh: the `legacy_network_unmanaged` alert carries a machine-readable
  `reason` (`config_permission`, `config_invalid`, `config_io`, `name_taken`,
  `kept`, `kernel_refused`), and a network kept from the node's local
  configuration reports its `name` (never the secret).
- Mesh: `mesh.status` carries `features: ["mesh_legacy_keep"]` on Linux, so
  the panel can tell an Agent that keeps the local legacy network.
- Mesh: a legacy network the panel delivered and then stops delivering is
  retired: its name goes into the kept-network record (`retired`, with
  `delivered` tracking the names across restarts), the installer's local
  copy is no longer kept or merged back, and the Agent logs once that the
  installer's local copy is left in place and ignored. The Agent never
  removes the installer's file (decommissioning is the operator's call), and
  delivering the name again clears the retirement.

- Mesh: a panel network that listens on a protocol and port (addresses
  overlapping) a kept local legacy network uses is held back instead of
  failing the kernel's later start: the kept network keeps running, the
  panel's network reports `legacy_network_unmanaged` with the new reason
  `port_conflict` (the detail names only the port), and it starts by itself
  once a later delivery changes the port.

### Changed

- Mesh: the `kept` alert's `detail` is now only the network name.

### Fixed

- Intranet mesh, external network bridge: the kernel alert
  `external_bridge_cleanup_failed` (its start-up cleanup of the bridge
  failed, and it stops listing `mesh_external_bridge`) is now treated
  exactly like `external_bridge_lock_held`, at node level or on any
  network. No network reports `"externalBridge": null` or
  `external_bridge_unsupported`, and the key is left out (unknown), so
  Control keeps its address reservations while leftover rules may still
  apply. A `null` the kernel reports itself is dropped too.
- Mesh: on Linux the Agent now always reports `mesh.status` with `platform`
  and `features` (`mesh_legacy_keep`), also for a node with no `mesh`
  member or no networks, so the panel, which waits for the feature before
  it delivers, no longer deadlocks. Such a status has empty `networks`.
- Mesh: keeping the local legacy network of an installer-managed node now
  works on real nodes. The standalone installer's `mesh.json` is read as the
  kernel's layered configuration (no `type`/`tag` needed), kept whole, so
  `hostname`, `mtu` and `relay` survive, and sent as it is. `anix-agent mesh
  takeover` (root) reads it before stopping anything and writes
  `mesh/legacy-kept.json` for the non-root Agent; a source it cannot use stops
  the takeover. A local configuration the Agent cannot use no longer holds
  the mesh back: the panel's networks are applied, each with the alert
  `legacy_network_unmanaged` and a fixed detail by cause (permission, invalid,
  other). A kept network is replaced only by a panel `legacy` network of the
  same name, and leaves the record once the kernel runs that one; a panel
  network that clashes with it by name or id is not applied and says so. The
  kept network keeps its stored id, its alert names it, and a kernel refusal
  is reported with a fixed text. The installed standalone installer's service
  and process are always part of the takeover check.
- Mesh: a kept legacy network gives way when a panel network uses its id: it
  is renamed once in the record and both networks run (nothing is withheld by
  id). When the kernel refuses a list with the kept network, the panel's
  networks are applied alone, the kept one carries `legacy_network_unmanaged`,
  and the Agent retries every minute. `mesh takeover` no longer follows a
  linked state directory, gives the record to the state directory's owner
  through open descriptors, and repairs the owner of an existing record. The
  docs now say that the panel's network running does not prove its secret, and
  how to restore the kept item.
- Mesh: the record of the kept legacy network is written through a directory
  handle (`os.OpenRoot`): the temporary file is created, owned, renamed and
  synced inside the checked directory, so swapping the directory for a link
  afterwards changes nothing (`bridged.json` uses the same function). Reading
  or repairing a record that is a link, not a regular file or has more than
  one hard link is refused as invalid. Two kept networks renamed in one round
  never get the same id. When the kernel refuses the kept network, a panel
  network of the same name that it held back is applied with the others, and
  the degrade warning is logged once per distinct state, not every minute.

## 5.0.13 - 2026-11-29

### Added

- Mesh: a node the standalone installer took over keeps its local legacy
  network when it is switched to the Agent. Before the first apply the Agent
  reads `/etc/anixops-mesh/mesh.json` once; a `legacy` network the panel does
  not deliver by name is recorded in `mesh/legacy-kept.json` (0600, under the
  Agent's state directory, never sent to the panel), submitted together with
  the panel's networks and reported with the alert `legacy_network_unmanaged`.
  A panel network of the same name replaces it. A local configuration that
  cannot be read holds the mesh back and is retried every minute. Linux only.

- Agent identity: an Agent that was offline longer than its certificate's
  lifetime renews itself with the expired certificate, up to 90 days after it
  expired, against a Control that supports it (the refusal
  `agent_cert_expired` of an older Control, or of one past the 90 days, drops
  the identity as before); otherwise it needs a new enrollment credential as
  before, and a credential file that is waiting takes precedence. While it
  renews, the control stream stays down. `anix-agent identity status` shows
  such an identity as `expired-renewable`, not `valid` or `renewal-due`.

- Network plans: a transport's `Forwarding.private_targets` (the targets of
  routes that allow private targets, from Control) reach the anx-server that
  accepts it as one `--private-target host:port` each, the union over the
  transports that share the process; a changed set restarts that process.
  An anx-server binary without `--private-target` gets none and logs a
  warning, so those targets stay refused as before.

- Intranet mesh, region: the Agent passes the `region` object of the `mesh`
  member unchanged as the top-level `region` of `PUT /v1/mesh` (and on replay
  after a kernel restart), only to a kernel that lists `mesh_region_probe`;
  a `region` that is neither an object nor null is dropped with a warning.
  The kernel's `region_probe` (null or an object) is passed on unchanged as
  the top-level `region_probe` of `mesh.status`, and left out when the kernel
  does not list the feature or cannot be read. A region request the kernel
  holds with `"withdraw": true` goes to Control as the `mesh.region_request`
  payload `{"withdraw": true}`, then is dropped from the kernel as usual.
- Intranet mesh, custom paths: the Agent passes a network's `routing.paths`
  only to a kernel that lists `mesh_paths`; any other kernel gets
  `paths: []`, and each network that has paths reports the alert
  `paths_unsupported`. A `paths` that is not a list goes to every kernel as
  it is, so old and new kernels refuse it alike. The kernel's
  `networks[].paths[]` status is passed on to Control unchanged.
- Intranet mesh, external network bridge: while the kernel reports the
  alert `external_bridge_lock_held` on any network, another process on the
  host holds the bridge lock. That process may be a hung older instance
  whose rules still apply. In that case no network reports
  `"externalBridge": null` or `external_bridge_unsupported`, and the key is
  left out (unknown), so Control keeps what it holds for the bridge. The
  kernel's alert is passed on. A `null` that the kernel reports itself is
  also dropped while the lock is held, and on a network with
  `external_bridge_downgrade_residue`.
- Intranet mesh, external network bridge: after a downgrade to a kernel
  without `mesh_external_bridge`, each network whose bridge the newer
  kernel reported as applied (an `externalBridge` object) reports the alert
  `external_bridge_downgrade_residue`, because the older kernel leaves the
  newer kernel's bridge rules in place. Such a network reports neither
  `external_bridge_unsupported` nor `"externalBridge": null`; the key is
  left out (unknown), so Control keeps what it holds for the bridge. The
  networks are recorded in `/var/lib/anixops-agent/mesh/bridged.json` (the
  Agent's own state directory, written atomically), so the alert also
  shows after the Agent restarts and after the bridge is deleted. A capable
  kernel reporting `null` for the network, or the operator removing the
  file after clearing the rules, clears it. Linux only.
- Intranet mesh, external network bridge (R36): a network's
  `external_bridge` goes to the kernel only when it lists
  `mesh_external_bridge` (on replay too), and the digest of the bridge
  the kernel applies (`GET /v1/mesh` `networks[].externalBridge`:
  `allowDigest`, `routesDigest`, `allowCount`, `appliedAt`) goes on in
  `mesh.status` as the kernel gives it. An explicit `null` (no bridge
  runs) is reported as `null`; while the Agent does not know the kernel's
  bridge (network held, apply failed, takeover pending, kernel unreadable)
  the key is left out, which Control must not read as no bridge. A
  network whose bridge the kernel does not take runs without it and
  reports the alert `external_bridge_unsupported`.
- Intranet mesh: `dns.resolver_address` (the fixed resolver address) goes
  to the kernel only when it lists `mesh_resolver_address`; otherwise only that
  field is dropped from `dns`, since an older kernel rejects unknown fields
  and with them the whole configuration. A restarted, updated kernel gets
  it.
- Intranet mesh: each network in `mesh.status` carries `static_key`, the
  node's static public key in that network (`GET /v1/mesh` `static_keys`,
  by network name; 32 bytes in standard base64, others left out), from
  which Control builds the network's `native_keys`. The member's `kind` and
  `native_keys` go to the kernel's `network` layer.
- Region relays (`docs/region-relay.md`): the Agent follows the member
  `control_route` of Control's desired configuration without a reinstall.
  New relays are stored (`<AgentStream.StateDir>/control-route-<node>.json`,
  preferred over `GRPCRelays` after a restart) and the session reconnects
  through them; the release caches go to upgrades. No member keeps the
  route; empty relays keep the current ones with a warning (never direct);
  only `"direct": true` drops them. `agentapi.RelaySwitch` and
  `Client.Reconnect` carry the switch. New relays are taken only after a
  TLS handshake with Control (certificate verified) through one of them;
  a list that fails keeps the current route and is retried after 10
  minutes. A stored route yields to a changed configuration (an edit, the
  installer run again), and a stored route that cannot be read with no
  `GRPCRelays` configured stops the node identity instead of going direct.
  So does a stored route with no relays (`{}`, `null`) or relays the Agent
  cannot use; only Control's explicit direct route is stored without
  relays (`"direct": true`). The error points to re-running the group's
  install command, not to removing the file.

- Intranet mesh (`docs/mesh.md`): `mesh.status` carries the kernel's
  `instance_id` (`GET /v1/mesh`, 1-64 letters, digits or dashes; left out
  otherwise), by which Control names host group gateways. The node
  owner's region requests the kernel holds (feature
  `mesh_region_requests`) go to Control as the PackageReport
  `mesh.region_request` v1 (`{"region", "reason"}`, the reason cut to 500
  characters) after each status, and are then deleted from the kernel
  (`DELETE /v1/mesh/region_requests/{id}`); one without a region code is
  dropped unsent.

### Changed

- Intranet mesh: a managed network goes only to a kernel that lists
  `mesh_native_keys`; otherwise it is held back with the alert
  `native_keys_unsupported` and sent once the kernel is updated, and a
  legacy network goes without `native_keys`. Why the kernel holds a
  network (`failure`, such as `native_keys_pending`) is reported as an
  alert. Network names in the member must be unique. A region request's
  `network` is kept as the kernel gives it (the network name). The same
  check applies when the Agent resends the networks to a restarted
  kernel: one that no longer lists `mesh_native_keys` (a downgrade) does
  not get the managed networks again, and they report
  `native_keys_unsupported`. A network whose `kind` is neither `managed`
  nor `legacy` is held back with the alert `invalid_kind`; the others
  run.
- **Release order:** release this Agent only after a kernel that lists
  `mesh_native_keys` is out. With an older kernel every managed (region)
  network is held back.
- Intranet mesh: an instance id or region request id must start with a
  letter or digit (`^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`); others are left out.
- Intranet mesh: the network sections `dns` and `host_groups` reach the
  kernel only when it lists `mesh_dns` and `mesh_host_groups`, since it
  rejects unknown fields; a restarted, updated kernel gets them. A node in
  no region sends no mesh report, which Control would refuse
  (`not_assigned`).

## 5.0.12 - 2026-11-25

### Added

- Intranet mesh (`docs/mesh.md`): the configuration member `mesh` lists
  the region networks the node joins; the Agent sends them to anixcore
  (`PUT /v1/mesh`, only when the kernel lists the `mesh` feature) and
  reports their peers, paths, latency and forward secrecy as the
  PackageReport `mesh.status` (capability `mesh` v1) after each change and
  every minute. Without the feature each network reports `unsupported` and
  starts once the kernel is updated. While the existing mesh program the
  member names still runs, the networks wait (`takeover_pending`);
  `anix-agent mesh takeover` (root) stops it, start at boot first, keeping
  its files, and `anix-agent mesh restore` brings it back.
- Region relays (`docs/region-relay.md`): with `GRPCRelays` (host:port
  list) every connection to Control, the control stream and enrollment,
  goes to a relay that forwards it byte for byte, never to `GRPCHost`;
  the gRPC target and the TLS name stay Control's, so the relay sees no key
  and cannot read the stream. The fastest relay is picked, a clearly faster
  one (30% lower connect time) takes new connections after the 10-minute
  re-measure, and failed relays back off from 5 seconds to 5 minutes.
  `ReleaseCaches` (https base URLs) are asked first for upgrade files by
  SHA-256; a wrong copy falls through to the control connection and the
  release URL, and every file is verified as before.
- `anix-agent join --relay <host:port>` (repeatable) joins through the
  region relays and never dials `--grpc` directly.
- Temporary proxies: Control can ask a node to serve a SOCKS5 proxy for a
  limited time (the configuration member `temporary_proxies`, for example
  15 minutes), so devices of an internal network such as a mesh reach the
  internet through this node. Each one runs as an anixcore `socks` inbound
  (tag `tmp-socks-<id>`) on an internal listen address only (loopback,
  RFC 1918, `100.64.0.0/10`, link-local, IPv6 unique local), with a
  required username and a password of at least 16 bytes, and with its end
  time: anixcore closes it at that time by itself, also when the Agent or
  Control is down. Expired entries are not sent, a restarted anixcore gets
  the ones still running, and an entry that ends more than seven days
  ahead is refused. Needs an anixcore with the `inbound_expiry` feature and
  the `socks` type; an older one fails only a configuration that has
  proxies.

### Fixed

- Region relays: a relay counts as working only once Control answers
  through it (the TLS ServerHello), not when its TCP connection opens, so a
  relay that accepts but cannot reach Control is passed over and the other
  relay takes the stream. The re-measure runs in the background, never
  clears a relay's backoff, and a caller's own cancellation is not a relay
  failure. Release caches of every node identity of the process are used
  together instead of the last one replacing the others; each cache gets at
  most 5 minutes; a node behind relays does not download a release from
  Control's own host directly. A relay that accepts and stays silent is
  given up after 5 seconds; relay connections get TCP_USER_TIMEOUT as gRPC
  sets it on direct ones; a stopped node identity's relay list and caches
  are dropped.

## 5.0.11 - 2026-11-24

Shipped with AnixOps Control 5.0.13 and anx-node 0.1.0-alpha.24. Protocol
revision 3 and the minimum anx-node are unchanged.

### Fixed

- Traffic the Agent could not write to its report spool is no longer lost.
  A window of more than 5000 users is spooled in several batches; when a
  later batch failed (for example a full disk), the rest of the window was
  dropped. The Agent now keeps every entry not spooled in memory and adds
  it to the next window; the batches already spooled keep their ids and
  count once. A window that failed as a whole used to be given back to the
  core, which only the WireGuard core supported (anixcore silently kept
  nothing); it is now kept by the Agent the same way, for every core.
- The report spool writes a new batch before it drops older ones to make
  room, so a batch that cannot be written (for example on a full disk)
  no longer costs an older one. A batch whose file cannot be deleted stays
  pending and counted instead of being forgotten while still on disk; it
  is resent and Control acknowledges it as already counted.
- A node configuration change that needs a TLS certificate the node does
  not have is refused before the running node is removed, so the node
  keeps serving its previous configuration.

### Removed

- The core's `TrafficRollbacker` interface and `RollbackUserTraffic` (the
  Selector's and WireGuard's): the Agent keeps unreported traffic itself.

- The top-level `AnxLine` configuration section and the `anxline` package
  (Control never sent it), and the faketcp rules the Agent installed for
  accepting `anx_line` ends (`table ip anixops_anx_line_net`): anx-server
  handles its own host settings from the release after anx-node
  0.1.0-alpha.24. A leftover `AnxLine` member in config.json is ignored.

## 5.0.10 - 2026-11-23

Shipped with AnixOps Control 5.0.12 and anx-node 0.1.0-alpha.24. Docs and
comments only; behaviour is the same as 5.0.9.

### Changed

- Comments and docs describe ANX only through the names in
  `contracts/anx/BOUNDARY.md`; CI checks public wording
  (`scripts/check_public_wording.sh`). No behaviour change.

## 5.0.9 - 2026-11-22

Shipped with AnixOps Control 5.0.11 and anx-node 0.1.0-alpha.24. First
release under AGPL-3.0.

### Licence

- The Agent is now released under AGPL-3.0 (was MPL-2.0), after the
  clean-room rewrite removed the code derived from the forked project
  (`docs/cleanroom/REPORT.md`). Releases up to 5.0.8 stay available under
  MPL-2.0; earlier commits in the git history keep their MPL-2.0 code.

### Added

- Reachability probe: the `agent.diagnostic` action `reach.probe` (capability
  `reach.probe`) opens a TCP connection to each port of up to 64 targets from
  the node's own network and closes it at once, and answers per port `open`,
  `refused`, `timeout`, `reset` or `unreachable`. A target is reachable when
  any port connects or refuses. Host names resolve with the node's resolver;
  addresses that are not public are refused. Control compares the answers of
  nodes in different regions to tell a node that is down from one that is
  unreachable from some regions only.

### Changed

- The command line is rewritten in a clean room (`docs/cleanroom/cmd.md`),
  replacing the earlier rewrite, whose author had read the forked
  upstream. A config reload replaces the core and the nodes under one
  lock, the current core is closed at exit, and a log file that cannot be
  opened leaves logging on stdout.
- The configuration loader (`conf`) is rewritten in a clean room from a
  functional specification (`docs/cleanroom/conf.md`). Comments and
  trailing commas in `config.json` are now handled by a small stripper
  inside `conf` (`common/json5` is removed). `Options.SendIP` is gone (it
  was ignored); the key in old files is still accepted and ignored.
- Node configuration parsing (`api/panel`) is rewritten in a clean room
  (`docs/cleanroom/panel.md`). The vless/vmess node type is now
  `VLessVMessNode` (`NodeInfo.VLessVMess`); the unused fallback copies of
  TLS/network settings, the Reality time-difference setting and the raw
  DNS member are gone, and parse errors never quote the answer.
- The core registry, interface and selector (`core`) are rewritten in a
  clean room (`docs/cleanroom/core.md`): `Register`, `Core.AddUsers` /
  `DelUsers` / `UserTraffic`, `RollbackUserTraffic`; cores and callers
  follow the new names.
- The node controller's jobs, certificates, traffic report, user diff and
  rate limits are rewritten in a clean room (`docs/cleanroom/node.md`).
  The `limiter` package and the `common/task`, `common/file` and
  `common/format` helpers are gone; each node keeps its own rate table.
  A user's own speed limit (Mbps) is now converted to bytes per second
  before it is compared with the node limit (WireGuard shaping used to
  read it as bytes per second). A report interval of 0 falls back to 60 s.
- Release, CodeQL and Dependabot workflows, the bug report template and
  `.gitignore` are rewritten in a clean room (`docs/cleanroom/repo.md`);
  `.github/build/friendly-filenames.json` (unused) is removed. Release
  assets, `.dgst`, `SHA256SUMS` and signatures keep their names and
  formats. `docs/cleanroom/REPORT.md` records the before/after
  measurements of the whole clean-room rewrite.

### Removed

- `anix-agent synctime` (and its NTP client): hosts keep time with their own
  NTP service.
- The node-derived key mode of `anix-agent x25519`: it now prints a random
  key pair without prompting.
- The V2bX install migration: `scripts/install.sh` no longer reads
  `/etc/V2bX` or `/usr/local/V2bX`, takes over or restores `V2bX.service`,
  falls back to `V2bX-*` release assets, or links the `V2bX` /
  `v2bx-anixops` commands; the release zip no longer carries the `V2bX`
  link, `scripts/V2bX.sh` and the migration guide are gone, and neither
  uninstall (manager script or `anix-agent uninstall`) handles those names.
  Leftover V2bX files on a host are left alone.
- `docs/PROTOCOL_CONFIG_SPECIFICATION.md`: it described the removed REST
  node API and the removed Xray core. `ROADMAP.md` now points to the
  Control roadmap and keeps only current WireGuard notes.

## 5.0.8 - 2026-11-18

Shipped with AnixOps Control 5.0.10 and anx-node 0.1.0-alpha.24.

### Added

- The panel's revoked ANX devices go to anx-node as `license_revoked`, so a
  revoked device is dropped and refused at once instead of when its license
  runs out. Only sent to an anx-node that knows the field (0.1.0-alpha.24+).

## 5.0.7 - 2026-11-15

Shipped with AnixOps Control 5.0.9 and anx-node 0.1.0-alpha.23.

### Added

- Egress relays only accept their source nodes: a relay in the member
  `egress` may carry `allow`, the addresses or host names of the route's
  source nodes, and the Agent then drops every other address on the relay's
  port (TCP and UDP) in the nftables table `inet anixops_egress`, ahead of
  the host's own firewall. Relays without `allow` stay open.

## 5.0.6 - 2026-11-15

Shipped with AnixOps Control 5.0.8 and anx-node 0.1.0-alpha.23.

### Added

- Egress route failover: a route in the configuration member `egress` may
  carry `fallbacks`, backup relays in the order they are tried. The Agent
  validates them and passes them to anixcore, which moves to the next relay
  when one fails to connect (needs anx-node 0.1.0-alpha.23; an older one
  uses only the first relay).

## 5.0.5 - 2026-11-14

Shipped with AnixOps Control 5.0.6 and anx-node 0.1.0-alpha.22.

### Added

- ANX licensing: an ANX node's `license_ca` and
  `require_license` from Control go to the anx-node inbound. Control sends
  them only while ANX licensing is on (off by default); they need an
  anx-node with licensing (anx PR #256).

## 5.0.4 - 2026-11-12

Shipped with AnixOps Control 5.0.4 and anx-node 0.1.0-alpha.19. Protocol
revision 3 (Snell); Snell nodes need a later anx-node release.

### Added

- Snell nodes (protocol revision 3): a panel node of type `snell` becomes an
  anixcore `snell` inbound with the node's `psk`, `version` and, when set,
  `obfs` and `mode`. A panel user's key (the Surge `userkey`) is its UUID, so
  traffic and online IPs stay per user. The inbound always holds one extra
  user whose key nobody has: the kernel's Snell inbound serves anyone who
  holds the PSK while it has no users. Needs the matching Control and an
  anx-node with the snell inbound: it came after anx-node v0.2.0 and is in
  no release yet, so `KernelMinVersion` is unchanged and a released kernel
  refuses the inbound.
- `contracts/agent/v1/protocol-combinations.json`, the same file as in
  anix-control: the protocol, TLS mode and transport combinations Control may
  offer. `TestEveryOfferedCombinationMaps` builds an anixcore inbound from a
  Control-shaped configuration answer for each of them.
- CI step "No third-party engines or GPL modules": `scripts/check_forbidden_deps.sh`
  rejects sing-box (sagernet), metacubex, Xray (xtls), v2fly, Hysteria
  (apernet), Mieru, a mesh program and gost modules in `go.mod` / `go.sum`, and
  go-licenses rejects any restricted or forbidden (GPL / AGPL) licence in the
  `anixcore` build. The Agent already stopped linking these engines in
  5.0.0-rc.22; this keeps it that way.

### Fixed

- Trojan nodes on ws, grpc or httpupgrade read the transport settings Control
  sends (`network_settings`). Only the older `networkSettings` spelling was
  read, so a gRPC Trojan node was refused for its missing service name and a
  WebSocket one listened on `/` instead of its path.

### Removed

- `github.com/juju/ratelimit` (LGPL-3.0) and the unused `Limiter.CheckLimit` /
  `SpeedLimiter` token buckets it backed; they served the removed Xray /
  sing-box cores. anixcore enforces user speed limits itself.

### Changed

- CI: on pull requests and `main` pushes, `release.yml` no longer repeats the
  gofmt, protobuf and full `go test` checks that `ci.yml` runs on the same
  commit (a tag still runs all of them before building); a newer push cancels
  the superseded pull-request run of CI, CodeQL and the build; build packages
  are kept as Actions artifacts for 3 days.
- Docs no longer describe Xray / sing-box cores as present (`docs/features.md`,
  `docs/INSTALL.md`, `docs/anixcore-core.md`).

## 5.0.3 - 2026-11-10

Shipped with AnixOps Control 5.0.3 and anx-node 0.1.0-alpha.19. Every new
option is off until Control sets it.

### Added

- Optional periodic rotation of the anx-server key (`AnxKeyRotation`, off by
  default; `IntervalDays` 30, `GraceDays` 7, `PublishDelaySeconds` 90). When
  due the Agent runs `anx-server rotate-key --key server.key --grace …`,
  waits until every anx-server and anx-node has reloaded the key file (they
  do every 30 s), then reports the new public key to Control, which hands it
  to subscriptions and plans; the previous key stays accepted for the grace
  period. Turning it on only starts the clock. The reverse rendezvous key
  does not rotate. Needs an anx-server with `rotate-key` (anx #211); older ones fail
  the rotation and keep the key.
- The reverse rendezvous (`anx_line.reverse_a2_key`) gets a key file of
  its own, `reverse-a2.key`, made once as a copy of the anx-server key and
  reported to Control as `anx_reverse_a2`, so the anx-server key can rotate
  without affecting l2 reverse links. Nodes running a rendezvous restart
  anx-node once with the new path (same key). Needs the matching Control,
  which hands l2 egresses this key.
- ANX nodes pass `dest_behaviors` (per-dest overrides keyed by an entry of
  the `dest` list) to the anx-node inbound when Control
  sets it, limited to the entries of the current list; the missing site data
  warning now checks each dest on its merged behavior. Needs an anx-node with
  per-dest behavior (anx #208).
- ANX nodes pass `bare_listen_port` to the anx-node inbound when Control
  sets it. Older anx-node releases refuse the key, so Control sends it only
  when set.
- ANX nodes pass `dest_stack` and `dest_behavior` to the anx-node inbound
  when Control sets them. A node with a `dest` whose `dest_behavior` lacks
  `session_tickets` or `flight_records` logs a warning.

### Fixed

- An upgrade download on the control connection that stalls now gets half
  of the operation's time, so the https fallback still runs (a node failed
  the 5.0.2 upgrade with `upgrade_download_failed`).

## 5.0.2 - 2026-11-08

Shipped with AnixOps Control 5.0.2 and anx-node 0.1.0-alpha.17
(`block_cidrs`). Protocol revision 2.

### Added

- Exit nodes can refuse mainland-China destinations when Control turns it
  on for the node (member `exit_policy: {block_mainland: true}`, off by
  default). The Agent sends the mainland address blocks it ships
  (`core/anixcore/mainland_cidrs.txt`, from APNIC's public delegations via
  `scripts/update-mainland-cidrs.sh`) to anx-node as `block_cidrs` in
  `PUT /v1/rules`, and reports the refused connections since the previous
  heartbeat as the metric `agent_dataplane_mainland_blocked` (read from
  `GET /v1/rules/counters?reset=true`). It needs an anx-node with the
  `block_cidrs` feature; an older one gets nothing and one warning is
  logged.
- Protocol revision 2: Shadowsocks 2022 keys issued by Control. When a
  user's users.v1 extras carry `ss2022_key` (32 random bytes, base64), the
  node serves a second kernel user `"<id>.k"` keyed by it next to the
  unchanged legacy user `"<id>"` (key from the UUID), so devices on either
  key keep working. Traffic, online devices and destinations of `"<id>.k"`
  count as the panel user. A newly issued key re-adds the user. No kernel
  change is needed. Kernel-local speed and device limits apply per kernel
  user, so a user on both keys at once gets them twice on that node.

### Fixed

- A node whose first configuration fails to apply (for example a fresh
  node without anx-node) no longer ends the Agent and loops through
  systemd restarts: it reports the failure to Control (`config_apply_failed`),
  stays connected and applies the next configuration Control sends; a
  kernel installed by a kernel-only upgrade restarts it into the
  configuration. A stored configuration that fails at start is dropped the
  same way and Control sends the desired one.

### Removed

- The start-time cleanup of the removed nftables driver (table
  `inet anixops_fwd`, tc qdisc `af00:`) and the `Forward.Nftables` config
  keys (`NFT`, `TC`); every node has run it for several releases.

## 5.0.1 - 2026-11-04

Shipped with AnixOps Control 5.0.1 and anx-node 0.1.0-alpha.16 (config on
stdin). Protocol revision 1.

### Added

- Upgrades download the Agent release and the anx-node package on the
  control connection (`releases.v1`, `AgentArtifacts.DownloadRelease`) when
  Control serves it, resuming a cut stream from the bytes received; the
  operation's https URL is the fallback.
- anx-node gets its configuration on stdin (`run -c -`) when the release
  supports it (`features: config-stdin`), so no file on the node holds it.
- The Agent names its protocol revision (`protocol.revision`, 1) and the
  oldest anx-node it works with (`kernel.anx-node.min`, 0.1.0-alpha.15) in
  its Hello, so Control can judge compatibility now that Control and the
  Agent number their patches independently.
- Kernel forwarding hops (Control `ENGINE_NFTABLES`, network.v1
  `NetworkPlan.kernel_forwards`): the Agent forwards each one in the kernel
  with one nftables table, `inet edge_nat` (DNAT to the targets, masquerade,
  an up and a down counter per route), replaced whole with `nft -f`. No
  process listens on the port. Counters carry over each replacement. TCP
  targets are checked by connecting every health interval (5 s by default);
  failing ones are left out while another is up. Balancing is round robin,
  random, source hash or failover. The Agent turns `net.ipv4.ip_forward` on;
  IPv6 targets need `net.ipv6.conf.all.forwarding=1` from the operator
  (Ansible `services/kernel-forward`). Each kernel forward is reported as
  the route's port forward (state, bytes, target health). It needs `nft`
  (package nftables).

### Changed

- The log writes a node's tag (`[<api host>]-<protocol>:<id>`) as
  `node-<id>`, and the command help no longer lists protocols.
- Release builds add `-buildvcs=false`.
- The installed layout comes from where the binary is (`common/layout`):
  an Agent at `/usr/lib/<name>/<name>` (install.sh `--install-name <name>`) uses
  `/etc/<name>`, `/var/lib/<name>`, `/run/<name>`, the units `<name>` and
  `<name>-updater`, the polkit rule and sysctl drop-in named `<name>`, and
  installs its kernel as `core` and `core-server`. The default layout is
  unchanged.

## 5.0.0 - 2026-11-03

The 5.0 release, shipped with AnixOps Control 5.0.0 and anx-node
0.1.0-alpha.15. From here on Control and the Agent share the major and
minor version and number their patches independently.

### Added

- On Linux the Agent sets `net.ipv4.tcp_notsent_lowat = 131072` and switches
  the congestion control from the kernel default (cubic / reno) to BBR at
  start, keeping any value an operator chose; `ANIXOPS_TCP_TUNE=0` turns it
  off. Loaded latency under a full download drops from hundreds of ms to the
  idle level (anx FUTURE-IMPROVEMENTS F-26 / F-33). See docs/INSTALL.md.

### Removed

- The forward driver framework: the driver registry, the upstream health
  loop, least-connections reweighting, the reconcile and retry loops and the
  retired-counter bookkeeping. No engine has a driver any more (routes run on
  the network model), so every hop is reported as a hop error, as before.
  The forward component keeps the state Control sends, the vantage probes
  for entry HA, the diagnostics and `forward.report`; reports no longer
  carry counters or health. The Agent no longer imports
  `sdk/forward/driver` or `sdk/forward/leastconn`.
- The Docker image (`Dockerfile`, the manual ghcr.io publish workflow) and
  the Windows build script `build.ps1`: nodes install from the release zips
  with `scripts/install.sh`, and releases are Linux amd64 / arm64 only.
- Stale docs: `TODO.md`, `docs/P4_EXECUTION_STATUS.md`. `AGENTS.md` is
  rewritten for the current Agent and `CLAUDE.md` points to it.

### Fixed

- Destination statistics (panel 访问统计, `destinations.v1`) report again:
  since the Agent runs only anx-node nothing counted destinations, so the
  panel showed no data. anixcore now reads each user's traffic by host from
  anx-node (`GET /v1/inbounds/{tag}/destinations`, kernel feature
  `destinations`) and folds hosts into registrable domains. Needs an
  anx-node release with that feature; older kernels report nothing.

## 5.0.0-rc.29 - 2026-11-02

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.29 and
anx-node 0.1.0-alpha.13. Proxy nodes run only on the mTLS Agent control
stream; every legacy transport and node API key path is gone. A node needs
an enrolled client certificate (every node on 5.0.0-rc.28 has one).

### Added

- The Hello labels name the installed anx-node release (`kernel.anx-node`),
  so Control shows each node's kernel and can upgrade only the kernel.

### Removed

- The frozen `sdk/` module (`github.com/AnixOps/anix-agent/sdk`, last tag
  `sdk/v1.1.0`, which stays fetchable) and its workflow. The Agent contract
  lives in `github.com/AnixOps/anix-control/sdk`.
- Every legacy transport: the UniProxy REST client (`api/panel` keeps only
  the configuration and user types), the v2board gRPC client (`api/grpc`,
  its proto and generated code), the WebSocket sync manager, node
  auto-registration and its stored credentials, request signing and the API
  debug dump. A proxy node runs only on the mTLS Agent control stream: its
  configuration, users, alive list, reports and maintenance events ride the
  stream's data plane, and plugin releases download only from
  AgentArtifacts. Control has served nothing else since 5.0.0-rc.28.
- The node settings of those transports: `ApiKey`, `Transport`, `Timeout`,
  `ApiSendIP`, `AutoRegister`, `AuthKey`, `NodeName`, `NodeHost`, `NodePort`,
  `CredentialFile`, `HeartbeatInterval`, `EnableSign`, `EncryptCredential`,
  `EnableDebug`, `DebugOutputDir`, `AgentControlEnabled`,
  `AgentStream.DataPlane` and `Options.SyncConfig`. Configurations that still
  carry them load; the fields are ignored. Every proxy node needs TLS and an
  enrollment credential or an enrolled identity.
- `anix-agent server -r/--re-register`.
- Hysteria (v1) node configurations.
- Node API key authentication in `api/agent`: `Config.APIKey`, the API key
  stream session and enrollment bootstrap (`pki.BootstrapNodeAPIKey`), the
  session recycle after an enrollment, Control's deprecation signal
  (`TransportStatus.Deprecation`, the `agent_control_legacy_auth_deprecated`
  metric), the `agent_mtls_required` handling and its
  `agent_control_mtls_required_refusals_total` metric, and
  `TransportStatus.Authentication`. The client needs `Config.Identity`; a
  stream opens only with the client certificate, and an enrollment needs a
  one-time credential or `anix-agent join`. An identity enrolled with the API
  key by an older Agent keeps working and renewing.
- The plugin HTTP download (`/api/v3/agent/plugin-releases` with `X-API-Key`,
  `PluginDownload`, `RemoteInstallerConfig.BaseURL`/`APIKey`): plugin releases
  come only from AgentArtifacts (`artifacts.v1`).
- The `agent-control-fixture` flags `-api-key`, `-tls` (always on) and
  `-plugin-base-url`; `-pki-dir` is required.
- The examples `config.grpc.json`, `config_auto_register.json`,
  `config_realtime_sync.json` and `config_test_local.json`, and the UniProxy
  and WebSocket API documents. The init-config wizard writes the same
  credential-only configuration as Control's installer.

### Changed

- The node reads only the configuration snapshot's `runtime` answers (Control
  has sent them since 5.0.0-rc.28); `legacy_pull` is no longer read.
- A node whose Control does not serve `config.v1` and `users.v1` on the
  stream no longer starts on a legacy pull: the start fails and names the
  Control upgrade. A stream that is not up within the startup wait starts the
  node in the background once it is.
- Reports stay in the spool while the stream is down, however long; the
  data-plane mode after the grace period is now called `off`.

## 5.0.0-rc.28 - 2026-11-01

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.28 and
anx-node 0.1.0-alpha.9. No Agent code changes since rc.27; the version moves
in lockstep with Control, which removes UniProxy and the v2board gRPC
services in this release. Agents keep reading `legacy_pull` from the config
snapshot, which Control still sends for one more release.

## 5.0.0-rc.27 - 2026-11-01

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.27 and
anx-node 0.1.0-alpha.9. (The tag v5.0.0-rc.26 was pushed by mistake on an
earlier commit and has no release.)

### Removed

- The experimental anixops relay engine: `cmd/anixops-relay`, the forward
  component's anixops driver, its link certificate handling,
  `Forward.AnixOps` and `anix-agent forward relay-unit`. Releases no longer
  ship `anixops-relay`; the root installer removes what an earlier
  `ANIXOPS_RELAY=1` install set up. Routes run on the network model.
- Leftovers of the removed Xray / sing-box cores: the `XRAY_DNS_PATH` /
  `SING_DNS_PATH` file watching and the stale `sing-box_mod` submodule entry.

### Security

- Go toolchain 1.26.9 → 1.26.10 (the release Control already builds with),
  and CI runs govulncheck on the agent, the SDK and anixops-relay on every
  pull request and nightly on main.
- The deprecated `sdk` module moves from grpc v1.77.0 / x/net v0.53.0 to
  grpc v1.83.2 / x/net v0.60.0 (the versions the agent itself uses):
  govulncheck found six reachable advisories in the old versions, among
  them GO-2026-6348 (HTTP/2 DATA fragmentation OOM) and GO-2026-6061.

### Added

- Traffic priorities and per-user class caps: the member "qos" of a
  node's configuration (Control's QoS settings: category priorities, the
  node's download capacity, caps such as Steam downloads at 5 Mbit/s per
  user) goes to anixcore as `PUT /v1/qos` and again after anixcore
  restarts; a configuration without it turns them off. An anixcore without
  the `qos` feature is told nothing and a warning is logged.
- mTLS on the anx-server / anx-node management APIs.
  When the installed release supports it, every anx-server the Agent
  starts and every anx-node with AnxLine gets a one-off CA, a server
  certificate for 127.0.0.1 and a client certificate; the server's half is
  written next to the process (0600) and the Agent connects with the
  client certificate, so other local users can no longer drive the
  management API. Older releases keep the loopback plaintext API. An
  anx-node that runs on its own takes `AnxLineApiTLS` (CertFile, KeyFile,
  CAFile, ServerName) for its `anx_line.mgmt_tls`.
- l2 reverse dial-back: a reverse anx_line transport with egress `l2`
  sets `ReverseDial.a2_server_name` (the first server name) and
  `hub_public` (the plan's `server_public`) and opens no port. A relay hop
  runs anx-server `--reverse-a2-listen / --reverse-a2-sni /
  --reverse-a2-dest`, anx-node gets `anx_line.reverse_a2_listen /
  reverse_a2_key / reverse_a2_sni / reverse_a2_dest`. tcp only. contracts/anx
  resynced from anx public/ (anx #126) and the management client
  regenerated. Needs an anx-node release with anx #124 / #126.

## 5.0.0-rc.25 - 2026-10-31

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.25.

### Added

- Uplinks (dual-NIC entries): a dialing anx_line transport now leaves by
  its from egress. When that egress has an address source, the transport's
  peer addresses (resolved) get `ip rule add to <peer> table <egress table>`
  at the routing range's last priority, after every `from` rule, so the
  anx-node link takes the uplink Control chose. Egresses with the same
  source, interface and gateway share one table. When Control moves a
  transport to another uplink, the link is removed from anx-node and added
  again so it dials from the new NIC.

## 5.0.0-rc.24 - 2026-10-31

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.24.

### Added

- Reverse proxies: the NetworkPlan's `reverse_proxies` become anixcore
  `reverse_proxy` inbounds (`rproxy-<id>`): the sites and their path routes,
  the upstreams with the route's balancing, health check and breaker, and
  TLS terminated with the plan's certificate (HTTP/1.1, `X-Forwarded-Proto:
  https`). The upstreams are dialed directly or over the plan's egress or
  ANX-A link. Their status is reported in `NetworkStatus.reverse_proxies`.
  An anx-node without the `reverse_proxy` feature reports them DOWN as
  unsupported.

### Removed

- `forward.RetireGost`, the `Forward.Gost` setting and the updater's removal of
  the `gost` binary: FR-test and every upgraded node hold no gost state any
  more. A `Gost` key left in a configuration file is ignored. The installers
  and `uninstall` still clear a host's old gost unit, state and account.

## 5.0.0-rc.23 - 2026-10-31

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.23.

### Fixed

- A node that names a core by `CoreName` or `Core` that is not configured (the
  retired xray, sing or hysteria2, which Control's snapshot may still send)
  now runs on the first core that serves its protocol instead of failing the
  Agent with "the node type is not support".

## 5.0.0-rc.22 - 2026-10-31

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.22.

### Removed

- The `nftables-forward` and `nat-egress` plugin runtimes (`cmd/nftables-forward`,
  `cmd/nat-egress`, `plugin/nftablesforward`, `plugin/nategress`) and the nftables
  forwarding driver. Relays run on the network model (ANX); the egress NIC, source
  and gateway come from Control's node settings. At start the Agent deletes the
  nftables table `inet anixops_fwd` and the tc root qdisc `af00:` an earlier Agent
  left behind. `Forward.Nftables` keeps only `NFT` and `TC` (the binaries used for
  that cleanup); its other keys are ignored. An `ENGINE_NFTABLES` hop is reported
  as unavailable.

### Added

- quic and faketcp reverse dial-back for `anx_line` reverse transports,
  picked by the transport's carrier order (an empty order stays tcp only). The egress keeps `ReverseDial.quic` / `faketcp`; the
  rendezvous (anx-node `anx_line.reverse_quic` / `reverse_faketcp`, or a relay
  hop's `anx-server --reverse-quic` / `--reverse-faketcp`) accepts them. Needs an anx build with
  these flags (anx #115); `contracts/anx` resynced.
- ANX-A nodes for users. A node protocol of type `anx` runs as anx-node's
  `anx` inbound with the Agent's anx-server key; a user's
  key is derived from the UUID, the same way Control derives it for the
  `anx://` link. The node comes up once the Agent has made its anx-server
  key, which it does when it first reports to Control.

### Removed

- The Xray, sing-box and Hysteria 2 cores, and every third-party library
  they linked (`xray-core`, `sing-box`, `apernet/hysteria`, the sagernet
  modules, and the quic-go pins they needed). The Agent runs anixcore
  (`anx-node`) for the proxy protocols and the WireGuard core. A
  configuration that still names `xray`, `sing` or `hysteria2` as a core
  type, or as a node's `Core`, runs on anixcore.
- The loopback REALITY handshake of `reality.probe` (it used Xray's REALITY
  client); the probe still checks TLS 1.3, h2, X25519, the certificate and
  the redirect, and leaves `reality_ms` unset.
- The geoip/geosite data and the Xray-format example files from the release
  archive.

## 5.0.0-rc.21 - 2026-10-30

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.21.

### Fixed

- A kernel installed by an Agent before 5.0.0-rc.16 lacks anx-server, so
  the node never reported an ANX-Line server key and every forward through
  it stayed pending. The kernel record now says whether the package held
  anx-server; a record without that field counts as installed only with
  anx-server next to anx-node, so the next hand-off of the same kernel
  version installs it.
- The network status carries the anx-server public key, which the SDK used
  to refuse as text over 1 KB.

## 5.0.0-rc.20 - 2026-10-30

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.20.

### Added

- The network status reports the host's line interfaces (`interfaces`:
  name, addresses, default IPv4/IPv6 gateway), read over netlink every
  status report, even before the node has a plan. Control offers them on
  the node page's network settings. Loopback, container and tunnel
  interfaces and link-local addresses are left out.

## 5.0.0-rc.19 - 2026-10-30

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.19.

### Added

- ANX-Line reverse dial-back: an egress whose
  accepting anx_line transport is `reverse` opens no port and dials the
  rendezvous instead (anx-server `SetReverseDials`); the dialing anx-node
  opens the plan's rendezvous listener (`anx_line.reverse_listen`, an
  anx-node the core starts is restarted when it changes), and a relay hop
  into a reverse link runs anx-server with `--reverse-listen`. Needs an
  anx-node / anx-server with reverse support; `contracts/anx` is resynced.

### Fixed

- A node whose network plan has a route over ANX (Control's auto routes)
  refused the plan after the upgrade (`network plan: this Agent does not
  run COMPONENT_EGRESS hop v1`) and was rolled back: anixcore with anx-node
  now lists the hop egress its anx_line transports leave by, and so does
  the Agent where anx-server relays.

## 5.0.0-rc.18 - 2026-10-30

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.18.

### Fixed

- The anixcore core takes panel nodes again: a node's tag
  (`[<api host>]-vless:62`) has characters anixcore refuses (`400 inbound
  tag must be 1-64 letters, digits, '.', '_' or '-'`), so every proxy node
  fell back to xray or sing-box. Such a tag now goes to anixcore as
  `node-<sha256 prefix>`; port forward tags are unchanged.

## 5.0.0-rc.17 - 2026-10-30

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.17.

### Added

- Port forwards report their targets' health (`PortForwardStatus.targets`):
  state, failures in a row, the breaker deadline and the last check's round
  trip, read from anixcore's `GET /v1/inbounds/{tag}/targets`. The checks
  dial through the forward's path, so Control gets end-to-end health,
  latency history, diagnosis and DNS entry failover for ANX routes. An
  anixcore without the endpoint reports none.

### Fixed

- An Agent with anx-node installed by a kernel upgrade no longer exits at
  start: the anixcore core wrote its runtime files to
  `/etc/anixops/agent/anixcore`, which is read only under the unit's
  `ProtectSystem=strict`, so `start core` failed and the updater reverted
  the upgrade. The default is now `/run/anixops-agent/anixcore`, below the
  unit's `RuntimeDirectory`.

## 5.0.0-rc.16 - 2026-10-30

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.16.

### Added

- The updater, the install command and the installer accept dev build versions
  (`vX.Y.Z-rc.N.dev.M`, anix-control `docs/RELEASING.md` "Dev Builds") and order them
  right after the release they follow, so a node on a dev build can go on to the next
  release. The installer fetches a dev Agent from the anix-control pre-release.

### Fixed

- Kernel upgrades install anx-server next to anx-node from the same signed
  release (`/usr/lib/anixops-agent/anx-server`, kept as `anx-server.prev` and
  taken out with the kernel), and the Agent runs it before one on `PATH`.
  Until now only anx-node was installed, so a Control-managed node accepted no
  `anx_line` transport.
- An l2 (network-model kind `anx`) anx-server is started with
  `--dest <first server name>:443`.
- The forwarding sysctl drop-in raises `net.core.rmem_max`/`wmem_max` to 8 MiB,
  what anx-server's `--quic-sockbuf` asks for (it was 7500000).

## 5.0.0-rc.15 - 2026-10-29

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.15. From this release the Agent
and Control always release with the same version number, so there is no Agent rc.14. The
Agent is unchanged from 5.0.0-rc.13.

## 5.0.0-rc.13 - 2026-10-29

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.13.

### Fixed

- **A VMess/VLESS node with an empty network runs on Xray again.** Control leaves `network`
  empty for plain TCP; the Xray inbound now treats that as `tcp` (as Trojan already did) instead
  of failing with `unknown transport protocol`, which rolled back the rc.12 upgrade campaign.

## 5.0.0-rc.12 - 2026-10-29

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.12. Control upgrade campaigns now
install anx-node, AnixOps' own kernel with ANX, next to the Agent.

### Added

- **anx-node arrives with Agent upgrades.** A Control upgrade that carries an anx-node release
  (`kernels`, anix-control) installs `/usr/lib/anixops-agent/anx-node` with the Agent, or on its
  own for an Agent already on the target release. The Agent and the updater check the package
  against the release's `SHA256SUMS` and its SSH signature by the anx release key compiled in;
  the updater keeps the previous kernel as `anx-node.prev` and takes the new one out when the
  Agent fails to stay up. Nodes whose configuration lists no cores then run anx-node as the
  anixcore core with ANX-Line, ahead of Xray and sing-box (the `anixcore` binary on the PATH is
  the fallback).

## 5.0.0-rc.11 - 2026-10-28

The 5.0 candidate that ships with AnixOps Control 5.0.0-rc.11 (Control rc.9 and rc.10 kept
Agent rc.8). The Agent runs the device network model on anixcore (ANX relay lines, port
forwards with their policy, egress policy routing) and no longer carries gost: the gost forward
engine, gost-mesh and the WireGuard gost relay are gone, and an upgrade removes the old gost
units. Upgrade the Agent before Control.

### Added

- **anixcore first when installed.** Release builds now compile in the anixcore core. A node whose
  configuration lists no cores runs anixcore ahead of Xray and sing-box once the `anixcore` binary
  is on the PATH; without the binary anixcore is left out, so nodes behave as before. A core that
  refuses a node (anixcore for a setting it lacks) hands it to the next core serving the protocol,
  and production configurations may name `anixcore`.
- **More panel nodes on anixcore.** Shadowsocks nodes with `aes-128-gcm`, `aes-256-gcm` or
  `chacha20-ietf-poly1305` become anixcore SIP004 inbounds whose users log in with their UUID,
  as on the other cores (networkcore #140). VLESS, VMess and Trojan nodes on `httpupgrade`
  (path `?ed=` early data, host) and `xhttp`/`splithttp` (path, host, mode) networks map to
  the matching anixcore transports, and VLESS REALITY may run over `xhttp`. Users carry the
  panel's `speed_limit` (Mbit/s) and `device_limit` to an anixcore whose `GET /v1/status`
  lists the `user_limits` feature; an older anixcore gets users without them.
- **AnyTLS nodes on anixcore.** `anytls` nodes become anixcore AnyTLS inbounds (TLS from the
  node's certificate, the panel's `padding_scheme`), users log in with their UUID as on the
  sing-box core (networkcore AnyTLS inbound).
- **Panel block routes on anixcore.** The `block` routes of every anixcore node are joined and
  sent to `PUT /v1/rules` (domain regular expressions as `regexp:` matchers; `bittorrent`/`bt`,
  `http` and `tls` protocols) when the kernel lists the `block_rules` feature, again after an
  anixcore restart, and cleared when the nodes go. An expression that does not compile or a
  protocol anixcore cannot sniff is skipped with a warning (networkcore #141).
- **Port forward policy.** A port forward's `policy` (balance, TCP health checks, circuit
  breaker, PROXY header v1/v2, `bandwidth_bps`, `max_conns`) and its targets' `weight` and
  `priority` go to the anixcore forward inbound as is (networkcore #139); defaults are left
  out, so a forward without a policy still suits an older anixcore.
- **Relay hops of `anx_line` transports.** When the plan forwards an accepted transport into a
  dialing `anx_line` transport (`forwarding[].transport_id`), the accepting anx-server holds
  that link (`AddLinks`) and routes the accepted link's user there (`SetLinkRoutes`), so a
  multi-hop route passes the device without leaving it; the relayed transport is reported
  with the process. A dialing transport only relay hops use is anx-server's, not anx-node's,
  so a relay-only device needs no anx-node.
- **Port forwards of the network model (anixcore core).** Each of the plan's `port_forwards`
  (forward rules moved off gost) runs as an anixcore `forward` inbound tagged
  `forward-<id>`, added after the plan: its traffic leaves by `egress:<id>` or, into a
  dialing `anx_line` transport, by `anx-line:<transport id>` (anx-node), and the targets are
  dialed at the last hop. One target is sent as `server`/`server_port`; several as `targets`,
  which needs an anixcore with balancing (networkcore #139). A changed forward is replaced, a
  gone one removed, and a restarted anixcore gets them again after the plan. The status
  carries each forward's cumulative bytes (`NetworkStatus.port_forwards`). anixcore's
  `PUT /v1/network` no longer receives the port forwards.
- **ANX-Line host support (`AnxLine`, Linux).** The Agent applies the host settings the
  `AnxLine` section describes: nftables rules (`table ip anixops_anx_line`, templates from the
  configuration) and path health checks for multipath links. See `docs/anx-line.md`.
- **The device network model (`network.v1`, anixcore core).** An Agent whose core is anixcore
  lists `network.v1` in its Hello with the components it runs (ingresses `direct` and `nat`,
  egresses `nat_direct`). Control's plan for the device arrives in the configuration member
  `network`; a plan with a new hash goes to anixcore (`PUT /v1/network`), and the node's
  inbound on a user ingress's listen port joins that ingress (its `ingress` key), so its
  connections take the ingress's path. The status (each egress's probe state, each ingress's
  egress in use) is reported after each plan and every minute. A restarted anixcore gets the
  plan again before its inbounds. One node per Agent drives the plan. Needs an anixcore with
  `/v1/network` (networkcore 785d750 or later) and AnixOps Control with `network.v1`.
- **Policy routing for network-model egresses (Linux).** An egress whose source is an address
  (not `auto`) gets `ip route replace default [via <gateway>] dev <line interface> src
  <source> table <T>` and `ip rule add from <source> table <T> priority <P>` before anixcore
  gets the plan, so it leaves through its own line. Tables and priorities come from the
  egress's `routing` or the lowest free numbers of the Agent's range (20000–20999); every rule
  in that range is the Agent's, and the ones a new plan no longer has are deleted with their
  tables. With routing the Agent also lists the `dedicated_ip` egress kind.
- **Accepting ends of `anx_line` transports (Linux, with `anx-server` on the PATH).** The Agent
  lists the `anx_line` transport kind and runs the transports the plan has the device accept:
  one `anx-server` per set of listen addresses (`--bare-listen`, or `--listen` for l2,
  `--quic-listen`, `--faketcp-listen`), with `--egress-source` set to the source of the egress
  the plan forwards the transport to, and each link key admitted through the management API
  (`AddUsers` on a loopback `--mgmt`; the generated client is `api/anxmgmt/v1`). Processes that
  exit are started again with their links. The server key is generated once
  (`/var/lib/anixops-agent/anx-server`) and its public half is reported in the network status
  (`public_keys`, also before the device has a plan), which is what the dialing ends' plans wait
  for. faketcp listeners get their rules in `table ip anixops_anx_line_net`. Forwarding
  from a transport into another transport is refused for now. The
  `--egress-source` flag needs anx-server from anx#93 or later.
- **Dialing ends of `anx_line` transports (`AnixcoreConfig.AnxLine`, anx-node).** With
  `"AnxLine": true` the anixcore core treats `BinaryPath` as anx-node. It lists the `anx_line`
  transport kind and turns each transport the plan has the device dial into an ANX-Line link
  (`AddLinks` on anx-node's `anx_line.mgmt_listen`, link id = transport id, so paths leave by
  `anx-line:<transport id>`). Links go in before the plan that uses them, a changed link is
  replaced, a gone one removed, and a restarted anx-node gets its links before its plan. Each
  link is reported as a transport component with its carrier and RTT once connected. A started
  anx-node gets its management API on a loopback port; an anx-node that runs on its own needs
  `AnxLineApiAddress`. When the Agent also accepts anx_line, the kind is listed once with both
  executors, and a plan whose dial or accept end this host cannot run is refused. Needs anx-node
  from anx#95 or later.
- **anx_line UDP under load.** An accepting anx-server with a QUIC listener runs with
  `--quic-sockbuf 8388608 --quic-dgram-buf 1048576`, and the Agent raises the host's
  `net.core.rmem_max` / `wmem_max` to at least 8 MiB first (a higher value is kept; anx-server
  prints the buffer the kernel gave on stderr). Dialing links ask for `udp_lanes = 1` (UDP on
  its own inter-hop connection). `contracts/anx` is synced with anx `public/` (`udp_lanes`,
  `LinkStat.udp_lane_*`, `Stats.udp`).

### Removed

- **gost.** The forward component's gost engine is gone (forward routes run on the network
  model): the Agent stops `anixops-gost.service` and clears `/var/lib/anixops-gost` on start,
  the updater deletes the bundled gost binary, and packages no longer carry gost.
- **The `gost-mesh` official plugin** (`plugin/gostmesh`, `cmd/gost-mesh`) and its privileged
  namespace acceptance job.
- **The WireGuard dual-node relay** (entry/exit over a gost `relay+quic`/`relay+wss` tunnel,
  entry policy routing, exit NAT, network-policy failover) and its acceptance job. A WireGuard
  node that still carries `relay` settings is refused; single-node WireGuard is unchanged. The
  `WireGuardConfig` keys `GostPath`, `GostRestartDelaySeconds`, `IPTablesPath` and
  `SysctlPath` are no longer read.

## 5.0.0-rc.8 - 2026-10-27

The eighth 5.0 candidate, the same version as AnixOps Control 5.0.0-rc.8. The anixcore core
serves Panabit iWAN nodes. Upgrade the Agent before you add an iWAN node in Control.

### Added

- **anixcore serves Panabit iWAN nodes.** A panel node of type `iwan` becomes an anixcore
  `iwan` inbound (UDP L3 tunnel) with the node's `pool`, `mtu`, `dns_upstream`,
  `allow_encrypt` and `allow_client_to_client`, over UniProxy and gRPC (`iwan` is now in
  the advertised protocols). Users log in with their panel id and an iWAN password made of
  the first 16 hex digits of their UUID; `fixed_addresses` (user id to address) pins a
  user's tunnel address. iWAN has no encryption.

## 5.0.0-rc.7 - 2026-10-26

The seventh 5.0 candidate, the same version as AnixOps Control 5.0.0-rc.7. The Agent probes
REALITY targets from the node (`reality.probe`, with a real REALITY handshake) for Control's
target ranking and automatic switching, the anixcore core runs egress routes, and egress
relays no longer log limiter errors. Upgrade Control and the Agent in either order.

### Added

- **Reality target probe (`reality.probe`).** A proxy node's Agent now advertises the
  capability `reality.probe` and runs the `agent.diagnostic` action of that name: from the
  node's own network it tells whether a site can serve as a REALITY target (dest and SNI).
  Parameters: `server_name` (a host name, never an address), `port` (default 443) and
  `timeout_ms` (default 5000, 100 to 10000). The Agent resolves the name itself and refuses
  private, shared and reserved addresses, dials one address, completes one TLS handshake and
  sends one `GET /`. The target passes when it answers TLS 1.3, ALPN h2 and an X25519 or
  X25519MLKEM768 key exchange, its certificate verifies for the name, and `GET /` does not
  redirect to another host. The result also carries latency, OCSP stapling, chain size and
  the CDN the response shows, for Control's ranking. The probe is the Agent's own code, not a
  call into a proxy core.
- **`reality.probe` runs a real REALITY handshake.** A target that passes the TLS checks is
  then tried end to end on the node: a throwaway REALITY server on 127.0.0.1 with a fresh key
  pair and the target as dest, and a REALITY client (fingerprint chrome) through it. Failure
  `reality` when the client does not authenticate or its data does not arrive; `reality_ms`
  on success. Some sites pass every TLS check and still break REALITY (www.microsoft.com from
  a Germany node). The REALITY library is linked in, no core process runs. The handshake adds
  up to 12 s to a probe (the server first learns the target's post-handshake records), so a
  probe now takes at most `timeout_ms` + 12 s.
- **Egress routes on the anixcore core.** The anixcore core now applies the snapshot's
  `egress` member (`PUT /v1/egress`): the domains of every inbound go out through the exit
  node's Shadowsocks 2022 relay, and an exit node serves its relays. The configuration is
  replayed when a crashed anixcore is restarted. An anixcore without the endpoint answers an
  error that asks to update it.

### Fixed

- **No limiter lookup for inbounds without panel users.** The Xray dispatcher's domain rule
  check looked up a limiter for every inbound user, so each connection to an egress relay (or
  a hand-written inbound) logged `get limiter ... error: not found` at error level. It now
  looks one up only for users with an email, which are the panel's users; routing is
  unchanged.

## 5.0.0-rc.6 - 2026-10-26

The sixth 5.0 candidate, the same version as AnixOps Control 5.0.0-rc.6. It runs Control's
egress routes on the Xray core and offers the generic diagnostics on every proxy node.
Upgrade Control and the Agent in either order.

### Added

- **Egress routes (`egress` in the configuration snapshot).** Control can now send a node's
  traffic for chosen domains out through another node, for example AI services that block
  the node's own region. A source node's snapshot lists routes (domains plus the exit node's
  Shadowsocks 2022 relay), and the exit node's snapshot lists the relay inbounds it serves.
  The Xray core applies them while it runs, without a restart: a Shadowsocks outbound and a
  domain rule per route, and an inbound with its own direct outbound per relay. Only
  protocols on the Xray core take routes. A snapshot with egress on an Agent whose cores
  cannot run them is answered not applied. Older Agents ignore the member.

- **Diagnostics on every proxy node.** The Agent now advertises `agent.diagnostic` on every
  proxy node, not only on a node that forwards, and runs `service_status`, `service_restart`
  and `log_tail` on its own unit (service `anix-agent`, `anix-agent.service`). A restart of
  the Agent is answered first and queued 2 seconds later (`systemctl --no-block restart`), so
  Control gets the answer before the process ends; the Agent then reconnects. Forwarding
  nodes keep gost's unit and the forward checks. Control needs to allow the `anix-agent`
  service for the panel to offer it.

## 5.0.0-rc.5 - 2026-10-26

The fifth 5.0 candidate, the same version as AnixOps Control 5.0.0-rc.5. It fixes destination
statistics on Xray nodes, which reported connections with zero bytes, and adds the anixcore core
driver (not in the default build). Upgrade Control and the Agent in either order.

### Added

- **anixcore core (`core/anixcore`, build tag `anixcore`).** Drives the AnixOps node kernel
  `anixcore` from networkcore_anixops through its local management API. It starts
  `anixcore run` with a random loopback API port and token (or connects to a running one
  given `ApiAddress`/`ApiToken`). If anixcore exits, the core restarts it and adds every
  node and user back. Shadowsocks 2022 (AES), Trojan, VLESS (TLS or REALITY, Vision with
  REALITY), VMess, Hysteria 2 and TUIC nodes map to anixcore inbounds, with ws and grpc
  networks. Users are keyed by panel id for traffic and online reports. Not in the default
  build: the node must have the anixcore binary. See `docs/anixcore-core.md`.

### Fixed

- **Destination statistics counted no bytes on Xray nodes.** `Dispatch` put one destination
  binding on the context and `getLink` counted the link's bytes into a second one, which the
  routing never bound, so every destination row had connections but zero upload and download.
  `DispatchLink` (VLESS Vision) had no binding at all and recorded nothing. Both paths now
  count into the binding the routing binds.

## 5.0.0-rc.4 - 2026-10-26

The fourth 5.0 candidate, the same version as AnixOps Control 5.0.0-rc.4 (the Agent had no
rc.3). It adds destination statistics and moves the default branch to `main`. Upgrade
Control and the Agent in either order: each serves `destinations.v1` only when the other
does. On a node installed before this release, run the management script with
`REPO_BRANCH=main` to upgrade.

### Added

- **Destination statistics (`destinations.v1`, 访问统计).** The sing-box, Xray and Hysteria 2
  (TCP) cores count each user's connections and bytes by destination: the registrable domain
  (`www.youtube.com` counts as `youtube.com`), or the address network (`/24`, `/48`) of a
  destination without a domain, with the sniffed protocol. At most 200 destinations per user
  and window; the rest count as one "other" entry. Each traffic window goes to Control as a
  `DestinationReport` (batch ids `node:proxy-<id>:<boot id>:destinations-<sequence>`, spool
  `spool/destinations/`, 16 MB) while Control serves `destinations.v1`; Control records them
  only while an administrator has them on (anix-control#339). WireGuard nodes report none.

### Changed

- **The default branch is `main` (was `dev_new`).** `install.sh` defaults to
  `REPO_BRANCH=main`, `anix-agent.sh` to `INSTALL_SCRIPT_REF=main`, and `anix-agent install`
  downloads the installer from `main`. raw.githubusercontent.com does not redirect a renamed
  branch, so on a node installed before this change run the management script with
  `REPO_BRANCH=main` (or reinstall it) until it is updated.

## 5.0.0-rc.2 - 2026-10-25

The second 5.0 candidate, the same version as AnixOps Control 5.0.0-rc.2. It adds one change
over 5.0.0-rc.1: a node runs every protocol Control serves it (below). Upgrade the Agent
first, then Control; until Control sends `legacy_pull.protocols`, a node runs its first
protocol as before.

### Added

- **A node runs every protocol Control serves it, also two of one type** (shadowsocks
  `aes-256-gcm` and shadowsocks 2022 on two ports). With the installer's configuration (one
  node entry, no `NodeType`) the node's controller runs the first protocol, and each further
  protocol of the configuration snapshot runs in an inbound of its own (core tag
  `[host]-type:node#<protocol id>`), from `legacy_pull.protocols` (anix-control#332). Users,
  alive lists and reports cover every inbound; a protocol Control drops is removed. A Control
  that does not send `legacy_pull.protocols`, a raw configuration, or a configuration file
  that names `NodeType`s keep running as before.

## 5.0.0-rc.1 - 2026-10-13

The Agent and Control share the version number (H25). This is the first 5.0 candidate.

### Highlights

- **`anix-agent join`** is the command Control 5.0's installer runs to bring a machine into a
  node group with an `anixjoin_` join token (see Added). It needs a Control that serves
  `AgentEnrollment.Join`: a Control that predates it makes the join exit 1 and name the missing
  method.
- **The Go module path is `github.com/AnixOps/anix-agent/v5`**, and a build that injects the
  version uses `-X github.com/AnixOps/anix-agent/v5/cmd.version=<version>` (see Changed).
- **The anix-control SDK is pinned to go_dev `26033470`**, the merge commit of
  anix-control#299 (the `Join` contract).
- Apart from the items below, the Agent's code, its toolchain (Go 1.26.9) and its dependencies
  are those of 4.2.0 (the pin above is the only dependency that moves), so the four advisories
  listed under Known Gaps of 4.2.0 are not fixed in this release either.

### Added

- **`anix-agent join`: a machine joins a node group with its join token** (5.0 node
  onboarding, phase 5; anix-control `docs/design/node-onboarding`, "Join Protocol" and "Agent
  Changes"). Control 5.0's installer runs it as `anixops-agent` before starting the service:
  `anix-agent join --control <https url> --grpc <host:port> --token-file <file> [--name]
  [--host] [--address ...] [--reset] [--pki-dir] [--cluster] [--json]`. An `anixjoin_` token
  calls `AgentEnrollment.Join` with a CSR, the machine fingerprint (SHA-256 of
  `anixops-join-v1\n` and `/etc/machine-id`), the host name, the requested name and host, the
  public addresses, `GOARCH`, `GOOS`, the version and `--reset`; an `anixagt_` credential calls
  `Enroll` without node metadata. The token file gets the enrollment credential file's checks
  (mode 0600 or stricter, size limit, prefix). The certificate must name the node Control
  answered; it is stored in `<pki-dir>/<node>` with the identity store's modes, so `anix-agent
  server` with `AgentNode: <node>` starts enrolled, and the token file is removed. A machine
  whose `--pki-dir` already holds a usable identity is left alone when Control still accepts it
  (checked by presenting it on `AgentEnrollment.GetTrustBundle`; `approval` is `unknown`). When
  Control refuses it (`agent_cert_*`, such as a deleted node's revoked certificate) the join goes
  ahead with the token and keeps the old directory; when Control cannot be reached it exits 4.
  `--reset` skips the check and asks for a new node in a directory of its own. `--json`
  prints one object (`node`, `node_name`, `group`, `created`, `approval`, `spiffe_id`,
  `not_after`); exit status 2 is bad arguments, 3 a rejected token (`join_rejected`,
  `agent_enrollment_rejected`), 4 Control unreachable (network, TLS), 1 anything else. See
  `docs/INSTALL.md`, "Joining a node group".
  **Pin:** the anix-control SDK moves to go_dev `26033470`
  (`v0.0.0-20261012230826-26033470ec19`), the merge commit of anix-control#299 with the `Join`
  contract. The `cmd/anixops-relay` module keeps go_dev `d8684dc2`.

### Changed

- **The Go module path is `github.com/AnixOps/anix-agent/v5`** (it was `.../v4`), for the
  5.0 major version; the behaviour is the same.
  Every import, the `cmd/anixops-relay` module path (`.../v5/cmd/anixops-relay`), the protobuf
  `go_package` options with their generated bindings (`api/grpc/gen.sh` and `gen.ps1` pass the
  new module path), and the version ldflag in `Dockerfile`, `build.sh`, `build.ps1` and the
  release workflow move with it: a build that injects the version needs
  `-X github.com/AnixOps/anix-agent/v5/cmd.version=<version>`. The frozen
  `github.com/AnixOps/anix-agent/sdk` module and the anix-control SDK import path are unchanged.
- Dialling AgentEnrollment (enrollment, renewal and the join) names the last connection
  error, such as a refused connection or a failed TLS verification, instead of only the
  timeout. The process exits with a command's own status (only `join` has one).
- The test Control (`api/agent/agenttest`) serves `Join`, takes `Enroll` with a credential and
  no node metadata as Control does, and its server certificate also names `127.0.0.1`.

## 4.2.0 - 2026-10-10

Upgrade the Agent before Control, as for every 4.2 candidate. The Agent and Control
share the version number (H25).

### Highlights of the 4.2 line

This is the first stable 4.2 release. It rolls up 4.2.0-rc.1 to rc.4. The sections below
carry every change: rc.1, rc.2 and rc.4 (the rc.4 section also holds the changes of rc.3,
which has no section of its own). Relative to rc.4, the Agent's Go source, its modules and the
anix-control SDK pin (go_dev `d8684dc2`) are unchanged apart from the version string in
`cmd/version.go`, `api/panel/register.go` and the Dockerfile. The other changes are the
documentation, this file and the CI runner pin listed under Tooling.

- **The Agent control stream on the anix-control SDK (AG-1 to AG-5b).** The Agent negotiates
  capabilities with Control (A2), enrolls and renews an mTLS identity, and sends no API key
  once it is enrolled. It takes its configuration (`config.v1`), users (`users.v1`), alive
  list (`alive.v1`) and plugin artifacts (`artifacts.v1`) from the stream, reports traffic,
  online IPs, logs, status and package reports on it (`reports.v1`, `package-reports.v1`)
  through a durable spool, and drains the maintenance outbox on it (`maintenance.v1`). An
  enrolled Agent whose Control serves these makes no request to a legacy channel under
  `agent_control.mtls: required`, Control 4.2's default. `AgentStream.DataPlane: "off"` keeps
  every node on the legacy transports.
- **Forwarding.** The forward component runs Control's `forward.v1` plans with the nftables
  and gost drivers (F3b). `agent.diagnostic` runs Control's diagnostic tasks, with the
  forward checks `forward.listen`, `forward.port_conflict`, `forward.connect` and
  `forward.udp_probe` (F3c).
- **Control-pushed staged upgrades (`upgrade.v1`, `agent.upgrade`; O4).** Control decides the
  batches and an Agent never upgrades on its own. The Agent verifies the artifact (size,
  SHA-256, Ed25519 signature) and hands it to the root updater, which keeps the previous
  binary and reinstates it when the new Agent does not stay active for 30 s.
- **The O1 installer layout.** Control's `/install.sh` runs the Agent as the user
  `anixops-agent` in a systemd sandbox, from a credential-only configuration (no `ApiKey`,
  `"Cores": []`). Each linux package carries the pinned gost 3.2.6, and the release publishes
  `SHA256SUMS` and `.sig` files. `anix-agent uninstall` matches both installers' layouts.
- **The experimental anixops engine (A3), off by default.** The `anixops-relay` program and
  `anixops-relay.service`, enabled by `Forward.AnixOps.Enable` on the Agent and
  `forward.anixops_experimental` on Control. The updater does not stage a new
  `anixops-relay` and Control's own installer does not set it up.
- **The official release signing key is replaced** (rc.1). An Agent built before 4.2.0-rc.1
  cannot verify a package signed with the new key: update it with the 4.2 `agent-install.sh`
  release asset, verified against the new root pinned out of band. See the rc.1 section.
- **`machine-telemetry` reports the systemd services table** of its node when enabled (rc.1).
- **Fixed during the candidates.** A failed node reload restores the previous
  node, and a configuration revision that leaves the proxy node unchanged no longer reloads
  its inbound (rc.1). The alive list from the stream is no longer lost or raced while a node
  starts (rc.1). `uninstall` keeps `data/` without `--purge`, and the root manager script
  removes gost (rc.2). A gost that runs as its own user can read `gost.json` (rc.3, in the
  rc.4 section).
- **Toolchain and dependencies (rc.4).** The Agent and `anixops-relay` build with Go 1.26.9
  and `golang.org/x/net` v0.60.0, with `github.com/cloudflare/circl` v1.6.3 and
  `github.com/refraction-networking/utls` v1.8.2.

### Known Gaps

- **Four advisories are reachable in the Agent binary, and are not fixed in 4.2.0.** govulncheck
  reports them when the Agent is scanned with the build tags the release uses (`sing xray
  hysteria2 with_quic with_grpc with_utls with_wireguard with_acme with_gvisor`); a scan without
  the tags reports none, because the protocol code is behind them. `anixops-relay` reports none.
  The exposure depends on the node's configuration:
  - GO-2026-5809, `github.com/apernet/hysteria/core/v2` v2.6.4 (fixed in v2.9.2): a UDP ACL
    bypass by an authenticated user. Reachable on a node that runs a Hysteria2 inbound.
  - GO-2026-5288, the same module: memory exhaustion from QUIC sniffing. Needs `sniff.enable` in
    the Hysteria2 configuration. The advisory database lists no fixed version yet; the fix is in
    v2.9.2.
  - GO-2026-5676 and GO-2025-4233, `github.com/quic-go/quic-go` v0.56.0 (fixed in v0.59.1 and
    v0.57.0): QPACK header and trailer expansion. Reachable only through the xray XHTTP inbound
    when its ALPN is exactly `h3`.
- **Why they are not fixed here.** The Agent pins `quic-go` to 0.56.0 and `qpack` to 0.5.1,
  because the xray, hysteria2 and sing-box builds compile only against those versions. Moving
  Hysteria2 to 2.9.x drops the pins and also moves `sing`, `sing-quic` and the sagernet `quic-go`
  fork. The candidate (anix-agent#34) builds and passes the unit tests, but no test sends traffic
  through Hysteria2, XHTTP over HTTP/3 or TUIC, so it is held for a staging smoke of those and goes
  into a patch release after it passes. govulncheck does not see the sagernet `quic-go` fork, so
  its copy of the QPACK fix is not tracked by this list.
- **Until then:** do not enable `sniff.enable` on a Hysteria2 inbound, and do not offer an XHTTP
  inbound with ALPN `h3` to untrusted clients, unless you accept those advisories.

### Tooling

- **CI:** every Linux job runs on `ubuntu-24.04` instead of `ubuntu-latest`, which GitHub moves
  to Ubuntu 26.04 from 2026-10-19 to 2026-11-19. During the rollout the label can resolve to
  either image from run to run, and a tag build uses the workflow files of the tagged commit, so
  the pin has to be on `dev_new` before the 4.2.0 tag. It is the same change as anix-control
  #274; macOS and Windows are not used.

## 4.2.0-rc.4 - 2026-10-09

Upgrade the Agent before Control, as for every 4.2 candidate. The Agent and Control
share the version number (H25). rc.4 replaces rc.3 on the Agent side: the features are
the same, and the changes are the toolchain and the dependencies below.

### Security

- **The Agent and `anixops-relay` build with Go 1.26.9 and `golang.org/x/net` v0.60.0.**
  rc.3 was built with Go 1.25 and x/net v0.58.0, and govulncheck reported 73 advisories
  in its Agent binary and 61 in its relay binary (binary mode). Go 1.25 no longer
  receives security fixes. This release also moves `github.com/cloudflare/circl` to
  v1.6.3 and `github.com/refraction-networking/utls` to v1.8.2, which fix GO-2026-4550
  and GO-2026-4512. govulncheck in source mode, which counts only the advisories the code
  can reach, reports 4 for the Agent: GO-2026-5809 and GO-2026-5288 in
  `github.com/apernet/hysteria/core/v2` v2.6.4, and GO-2026-5676 and GO-2025-4233 in
  `github.com/quic-go/quic-go` v0.56.0. These four are not fixed in this release. The
  Agent pins `quic-go` to 0.56.0 and `qpack` to 0.5.1, because the xray, hysteria2 and
  sing-box builds compile only against those versions. The relay reports none in source mode.

### Changed

- **The anix-control SDK pin moves to go_dev `d8684dc2`** in both modules. That commit
  declares Go 1.26.0 and x/net v0.60.0 for the SDK. Its source differs from the rc.3 pin
  only in a doc comment. The Agent's own code is unchanged.

Upgrade the Agent before Control, as for every 4.2 candidate. The Agent and Control
share the version number (H25).

### Fixed

- **A gost that runs as its own user can read the configuration the Agent writes.**
  The Agent now pins an anix-control SDK that includes the gost driver's fix: `gost.json`
  (mode 0640) takes the group of its directory (best effort), instead of the group of the
  writing process. On a root install that was root, and on the O1 installer
  `anixops-agent`, so `anixops-gost.service` (user `anixops-gost`) could probably not read it.
  The fix is in the SDK, and the older pins in rc.1 and rc.2 lack it. The driver's
  `state.json` (mode 0600) stays private to the Agent.

### Added

- **The experimental anixops engine, A3: the `anixops-relay` program, its unit
  and the driver's wiring (off by default).** The Agent side of phase A3 of the
  owner-approved H22 design (anix-control `docs/architecture/anixops-protocol.md`
  sections 6.1, 6.2 and 6.8). `cmd/anixops-relay` is the relay process, a few lines around
  the SDK's `relayd.Main`; the release zip carries it next to the Agent and gost
  and `check_release_assets.py` requires it; `anix-agent forward relay-unit`
  prints `anixops-relay.service` (user `anixops-relay`, `CAP_NET_BIND_SERVICE`
  only, the gost unit's sandbox); `ANIXOPS_FORWARD=1 ANIXOPS_RELAY=1 install.sh`
  creates its account, directories and unit, and the Go and shell `uninstall`
  stop and remove it (its state directory stays unless `--purge`, its account
  is reported). `Forward.AnixOps.Enable` (default `false`; Control's own switch is
  `forward.anixops_experimental`) registers the driver, so the node advertises
  the engine; without it the engine is listed as unavailable. The link certificate files go
  to gost's directory as before and are mirrored to the relay's own
  (`LinkOptions.Mirrors`: copied key and certificate first, kept in step, deleted
  on revocation, the relay's driver switched and reloaded like gost's). Health
  checks skip a QUIC-only upstream (the anixops QUIC carrier too), `forward
  diagnose` knows the relay's sockets and process, and the sysctl drop-in raises
  `net.core.rmem_max` and `wmem_max` to 7500000 for QUIC.
  **Pin and modules:** this takes the SDK of anix-control's A3 work (the merged
  go_dev commit). The SDK requires `quic-go` 0.59.1 and `qpack` 0.6, which break the xray,
  hysteria2 and sing-box builds (their `quic-go` forks and xray's `http3` compile
  only against `qpack` 0.5), so the Agent's module `replace`s `quic-go` and
  `qpack` back to 0.56.0 and 0.5.1. The Agent still links the SDK's driver
  package, whose link-certificate helper (`relay/link`) imports `quic-go`; that
  compiles and is tested against 0.56.0, while the relay's own QUIC transport
  (`sdk/forward/relay`, which needs 0.59.1) is built only in the separate relay
  module (`cmd/anixops-relay/go.mod`), which CI and the release build separately.
  Not done yet: the updater (`upgrade/apply.go`) does not stage a new
  `anixops-relay` (a new binary arrives with the installer), and Control's own
  installer (the O1 `install.sh`) does not set the relay up.

## 4.2.0-rc.2 - 2026-10-05

### Fixed

- **The root installer's `anix-agent uninstall` (the manager script,
  `scripts/anix-agent.sh`) keeps the node's credentials and removes gost.**
  The command `anix-agent uninstall` (#18) already followed the O1 layout, but
  the manager script, which is the `anix-agent` command on a root install, still
  did two things differently.
  - It removed `/usr/local/anixops-agent` as a whole, so even without
    `--purge` it deleted `data/` (`credential.json[.enc]`, including the
    credentials migrated from V2bX). Without `--purge` it now removes the
    program directory except `data/` and lists `data/` as kept.
  - It left gost behind. A root install with `ANIXOPS_FORWARD=1` writes
    `anixops-gost.service` (enabled), `/etc/sysctl.d/90-anixops-forward.conf`,
    `/var/lib/anixops-gost` and `/var/lib/anixops-agent/forward`, and every
    root install puts the release's pinned gost at
    `/usr/lib/anixops-agent/gost`. In both modes it now stops and disables
    `anixops-gost.service` (after the Agent), removes the unit and the gost
    binary (and `/usr/lib/anixops-agent` when it is then empty), and resets
    their failed state. `/var/lib/anixops-gost` and the sysctl drop-in stay
    unless `--purge`, as in the Go command. The root installer writes no
    polkit rule (only Control's installer does), so there is none to remove.
  - `--purge` (which already existed) now matches the Go command: it also
    removes `data/`, `/var/lib/anixops-agent` (identity and state),
    `/var/lib/anixops-gost` and the sysctl drop-in, and `/etc/anixops` when
    empty; before, it removed only the program and configuration directories
    and left the identity, gost's state and the drop-in behind.
  - It prints what it removed and what it kept (including the user
    `anixops-gost`, the forward drivers' nftables table and tc qdiscs, and the
    V2bX directories, none of which it removes), goes on past a path it
    cannot remove and then exits non-zero. It still asks nothing on the
    command line, and `uninstall [--purge]` and the menu entries 12 and 13 are
    unchanged apart from their wording; an argument other than `--purge` is
    still ignored, now with a warning.
  - The binary's own command (`/usr/local/anixops-agent/anix-agent
    uninstall`) is unchanged: it still removes `/usr/local/anixops-agent`
    whole, `data/` included, without `--purge` (see docs/INSTALL.md).
  - `scripts/test_manager_uninstall.sh` (a CI step) runs the uninstall against
    a temporary root with a fake `systemctl`, `rc-service` and `id`, and fails
    on any write outside it, any user removal and any nftables or tc call.
    docs/INSTALL.md and docs/ANIX_AGENT_MIGRATION.md describe the behaviour.

- **`anix-agent uninstall` keeps the root install's `data/` without `--purge`.**
  The binary's command removed `/usr/local/anixops-agent` whole, `data/` (the
  credentials, a migrated V2bX one included) with it, so it disagreed with the
  manager script (`scripts/anix-agent.sh`, #24) and with the O1 layout, which
  keep the node's identity unless `--purge`. It now removes the program
  directory except `data/`, and `--purge` removes `data/` too. `docs/INSTALL.md`
  says so.


## 4.2.0-rc.1 - 2026-10-04

### Added

- **Control-pushed staged upgrades: `upgrade.v1` and `agent.upgrade`**
  (anix-control O4, PROTOCOL.md "Agent upgrades", forward-sdk.md section 9;
  owner decision H19: Control decides the batches, an Agent never upgrades
  on its own, artifacts are verified with the official Ed25519 key).
  - **Negotiation.** Proxy and forward nodes list `upgrade.v1`
    (`DataPlaneConfig.Upgrade`) only when `anixops-agent-updater.path` is
    active. The official release key is compiled in
    (`upgrade.OfficialPublicKey`, the key of anix-control's `install.sh`).
    One handler serves every node identity of the process, so a host that
    runs `proxy-<id>` and `forward-<id>` upgrades once.
  - **The Agent** (package `upgrade`, `Agent`):
    - It refuses the operation before acknowledging it when it does not
      parse (`upgrade_invalid_request`) or another upgrade is in progress
      (`upgrade_in_progress`, also while a hand-off waits for the updater).
      The same upgrade offered through the host's other node identity is
      admitted: it waits for the running one and answers `handed_off` once
      that hand-off is with the updater (one download, one request).
    - On the target already: `SUCCEEDED` `current`, which also answers
      Control's replay after the restart.
    - Otherwise: the artifact of its `GOARCH` (`upgrade_no_artifact`),
      `APPLYING` `downloading` into `/var/lib/anixops-agent/upgrade` (at
      most `size` bytes), `APPLYING` `verifying` (size, SHA-256, Ed25519
      signature: `upgrade_digest_mismatch`, `upgrade_signature_invalid`; the
      download is removed).
    - The hand-off: `request.json` is written to a temporary file,
      `SUCCEEDED` `handed_off` is sent, and only then is the request renamed
      into place (the updater restarts the Agent). If the terminal state is
      not a success (the deadline passed), the request is dropped.
    - A rollback needs `anix-agent.prev.json` naming the target
      (`upgrade_no_previous_release`); no updater:
      `upgrade_updater_unavailable`.
  - **The updater**: `anix-agent upgrade apply --request <file>`, the
    `ExecStart` of the root oneshot `anixops-agent-updater.service`
    (`upgrade.Applier`). It trusts nothing in the request:
    - It consumes the request and reads it and the staged release without
      following links.
    - It copies the release into `/usr/lib/anixops-agent` and verifies it
      again with its own key.
    - It refuses a downgrade other than a rollback to the kept release
      (`upgrade_downgrade_refused`).
    - It unpacks only the regular files `anix-agent` and `gost`, and checks
      that the new binary's `version` prints the target.
    - It keeps the installed binary as `anix-agent.prev` with
      `anix-agent.prev.json` (version, SHA-256), swaps by rename and
      restarts `anix-agent.service`.
    - When the new Agent does not stay active with one main process for 30
      s, it reinstates the kept binary and restarts again
      (`upgrade_start_failed`).
    - It writes `result.json`, which the next Agent logs once.
    - It never restarts `anixops-gost.service`. A release `gost` whose
      SHA-256 is the pinned one (`upgrade.PinnedGostSHA256`, kept equal to
      `release.yml` by a test) is installed for gost's next start.
  - **Client hooks** (`api/agent`): `Config.Admit` refuses an operation
    before its acknowledgement; `ReportProgress` sends `APPLYING` with
    `state_json`; `AfterTerminal` runs after the terminal state was recorded
    and sent, with the phase actually sent.
  - anix-control SDK `49a3d9bc` (`agentcontrol.CapabilityUpgrade`,
    `UpgradeRequest`).

- **`agent.diagnostic` and the forward diagnostic checks** (anix-control
  F3c, PROTOCOL.md "Diagnostic operation"; Control's route diagnosis,
  forward-sdk.md section 7.6).
  - A forward node, and a proxy node that forwards, list `agent.diagnostic`
    and `diag.v1` (`DataPlaneConfig.Diagnostics`). They run Control's
    diagnostic tasks on the stream (package `diagnostic`).
  - **Generic actions** for the service `gost` (unit
    `anixops-gost.service`): `service_status` and `log_tail` (at most 1000
    lines). `service_restart` is refused, because the forward component
    manages gost.
  - **Forward checks** (`forward.Component.Diagnose`):
    - `forward.listen`: the hop's nftables rules are running, or gost's
      socket is bound to the port.
    - `forward.port_conflict`: foreign listeners from `ss -p`, and other
      tables' dnat, redirect and tproxy rules on the port, nat table
      included, from `nft -j list ruleset`.
    - `forward.connect`: a TCP connect to each upstream, all at once.
    - `forward.udp_probe`: one datagram per upstream. No reply is
      `inconclusive`.
  - A check probes only the hop the component holds, never an address
    Control names. Every address a target resolves to passes
    `validate.CheckTargetAddress`, under the stricter of the hop's policy and
    Control's `target_policy`. A check changes nothing on the node.
  - As the sandboxed `anixops-agent` user, `ss -p` may not name other
    users' processes. A socket it cannot attribute on a gost hop is taken
    as gost's.

- O1 installer layout (anix-control #177; owner decisions H13, H20, H25).
  The Agent runs from the configuration Control's `/install.sh` writes, as
  the user `anixops-agent` in a systemd sandbox.
  - **Credential-only nodes.** A proxy node (`AgentNode` `proxy-<id>`)
    without `ApiKey` and with `"Cores": []` loads, passes `validate-config`
    and `ValidateForProduction`, enrolls with
    `AgentIdentity.EnrollCredentialFile` (or uses its enrolled identity) and
    runs Control's configuration and users from the stream's data plane. It
    never falls back to the legacy transports: while the stream is not up
    (enrollment pending, Control unreachable) the node waits for it in the
    background instead of failing the start, and the legacy gRPC client
    connects lazily. A node without `ApiKey` that speaks to Control must
    have the stream data plane, TLS, and an enrollment credential or an
    enrolled identity. Configurations with an `ApiKey` are unchanged.
    Production validation of a forward node no longer requires
    `GRPCServerName` (GRPCHost's host is the TLS name).
  - **Cores from the stream.** Without configured cores, every compiled-in
    core runs behind the selector (xray, sing, hysteria2, wireguard), and a
    node that names no core runs on the first core that serves its
    protocol. The selector now picks in configuration order (it picked at
    random among several matching cores).
  - **Paths.** Defaults move to `/var/lib/anixops-agent` (`pki`, `stream`,
    `forward`, `plugins`) and `/run/anixops-agent/plugins` (the unit's
    `RuntimeDirectory`); `PluginRoot`/`PluginSocketDir` default to them when
    both are left out. The earlier defaults (`/var/lib/anix-agent/pki`,
    `/var/lib/anix-agent/stream`, `/var/lib/anixops/plugins`) are copied
    once, at start, when the new directory does not exist; the old one is
    kept, and a failed copy leaves the Agent on it. Configured paths are
    used as they are. `anix-agent migrate-paths [--chown USER]` does the
    same for installers running as root.
  - **Commands.** `anix-agent forward sysctl-dropin` (alias of `forward
    sysctl`) prints `/etc/sysctl.d/90-anixops-forward.conf`; the start-time
    warning about disabled forwarding names it. `server -c <config>` is the
    unit's command (unchanged, now tested).
  - **Release.** Each linux package carries the pinned gost 3.2.6 as `gost`
    (archive and binary checked by SHA-256, anix-control's pin). The
    release publishes `SHA256SUMS` and `<asset>.sig` for both packages and
    `SHA256SUMS` (base64 raw Ed25519 by the official AnixOps release key,
    the format of `agent-install.sh.sig`), signed with the secrets
    `ANIXOPS_PLUGIN_SIGNING_PRIVATE_KEY` and
    `ANIXOPS_PLUGIN_OFFICIAL_PUBLIC_KEY`, which this repository needs before
    the next tag (docs/INSTALL.md). `scripts/check_release_assets.py`
    checks the packages in every build and the workflow in the release
    prerequisite tests.
  - **scripts/install.sh** stays the root install and upgrade path: it
    refuses a node Control's installer set up, installs the bundled gost,
    runs `migrate-paths`, uses the new plugin defaults and gives the root
    unit `RuntimeDirectory=anixops-agent`.

- Agent control stream, maintenance outbox, alive list, plugin artifacts by
  client certificate and error codes (AG-5b; anix-control #172 and #174, SDK
  go_dev aa1c36f1). An enrolled Agent whose Control serves `config.v1`,
  `users.v1`, `reports.v1`, `alive.v1` and, with the plugin supervisor,
  `maintenance.v1` and `artifacts.v1` makes no request to a legacy channel
  under `agent_control.mtls: required`.
  - **`maintenance.v1`.** The supervisor's durable maintenance outbox
    drains as `MaintenanceEvents` (at most 50 events and 256 KiB per batch,
    oldest first, one batch in flight). Per event: `persisted` removes it, a
    refusal (an `error`, or any code but `maintenance_unavailable`, also an
    unknown one) drops it and logs its `error_code`, otherwise it stays and
    goes again not before `retry_after_ms` (30 s without one);
    `maintenance_batch_too_large` halves the batch. The maintenance-only
    WebSocket is not opened while the stream carries the outbox, and one
    started before stops.
  - **`alive.v1`.** `AliveList` pages are buffered per session and revision
    and, on `last_page`, replace every controller's alive map (users not
    listed: 0) in place of UniProxy `alivelist`; a node starting on the
    stream takes the latest list. A list cut by a reconnect is dropped.
  - **`artifacts.v1`.** Listed in `Hello` only on a session that presents
    the client certificate. `plugin.install` downloads the manifest and the
    artifact from `AgentArtifacts` by the content address of the install
    configuration, writes chunks in offset order up to the artifact's size,
    keeps every check of the HTTP download (sizes, SHA-256 of both documents,
    the ed25519 manifest signature, the artifact digest in the manifest) and
    cross-checks the `PluginRelease` (digests, sizes, signature, algorithm,
    publisher, key id, plugin API version). `plugin_release_download_busy`
    and `Unavailable` are retried with backoff; `agent_cert_*` discards the
    certificate and enrolls again; the API key is never sent then. Without
    `artifacts.v1` on the session (an Agent not enrolled yet, or a Control
    4.1.x before AgentArtifacts: the v4.2 upgrade runs the new Agent first)
    the HTTP download with `X-API-Key` is used, as before; a refusal there
    with `agent_mtls_required` is named in the install error.
  - **Enrollment credential.** While the Agent waits for a one-time
    credential it looks for the file every 5 s (was 1 minute), so a
    credential written after a refusal is used promptly.
  - **Codes.** `ConfigStatus.error_code` on every refusal
    (`config_format_unsupported`, `config_hash_mismatch`, `config_invalid`
    for a document the node cannot read, `config_apply_failed`).
    `reports.v1` is listed with `transient_ack: "v1"`; a batch answered
    `report_unavailable` stays in the spool and goes again not before
    `retry_after_ms`, and a `ReportAck` with only an unknown code is a
    refusal. Certificate refusals are decided on their code (status message
    prefix, then the `x-anix-error-code` trailer; the old messages for older
    Controls): `agent_cert_revoked`, `expired`, `invalid` and
    `wrong_cluster` discard the certificate and enroll again;
    `agent_cert_wrong_node` keeps it, logs a configuration error at most
    every 10 minutes and reconnects no faster than every 5 minutes;
    `agent_enrollment_rejected` stops using that bootstrap.
  - **Status.** A runtime health change sends a `NodeStatus` at once, with
    the current system usage (the last sample if reading it fails).
  - **Metrics.** New heartbeat metrics
    `agent_dataplane_maintenance_{pending,persisted_total,refused_total,deferred_total}`,
    `agent_dataplane_alive_{revision,users}`,
    `agent_dataplane_artifact_{downloads,failures}_total`,
    `agent_dataplane_reports_deferred_total` and
    `agent_identity_wrong_node_refusals_total`.
  - `agent.diagnostic` is not advertised: the Agent has no diagnostic task
    executor yet.
  - `agenttest` serves the offer rule as an intersection, maintenance
    batches and acknowledgements, paged alive lists, `AgentArtifacts`, error
    codes and transient report acknowledgements, and sends operations.

- Agent control stream, reports and package reports on the stream, with
  the spool (AG-5). The Agent advertises `reports.v1` and
  `package-reports.v1`; when Control serves them (A2-5, systemd panel 1/7)
  traffic, online IPs, logs and status go on the stream instead of UniProxy
  `push` / `alive`, v2board `ReportTraffic` / `ReportOnline` /
  `NodeLogService` / `ReportStatus` and the node `runtime-health` route.
  - **Batches.** A traffic window (per-user bytes and the node's online IPs,
    merged across the node's controllers since Control replaces the whole
    alive set) and the node's logs (one `LogBatch` per node at most every
    30 s) carry a batch id `node:proxy-<id>:<boot id>:<sequence>`. A window
    with no traffic and nobody online is not sent, except once to clear the
    online set. Large windows are split at 5000 users per batch, each with
    the full online set.
  - **Spool.** Each batch is written durably to
    `AgentStream.StateDir/proxy-<NodeID>/spool/{traffic,logs}/` (one file per
    batch, written through a synced temporary file and a rename; directories
    0700, files 0600) before it counts as reported, then sent in order with
    at most 16 awaiting their `ReportAck`. Every `ReportAck` drops the batch
    (applied, recorded before, or refused for good, which is logged and
    counted); a batch without one is resent after 30 s on the stream, never
    over a legacy transport, so a byte is counted once. Bounds:
    `SpoolMaxMB` (traffic, default 64), `LogSpoolMaxMB` (default 16; logs
    never push traffic out), `SpoolMaxAgeHours` (default 72, at most 144,
    below Control's 7-day batch memory); the oldest batches are dropped first
    and every drop is counted. Spooled batches survive restarts.
  - **Outages.** While the stream is down for less than 5 minutes new
    windows and logs go to the spool; after that, new data goes to the
    legacy transports as before (spooled batches stay for the stream).
  - **Status.** `NodeStatus` (CPU, memory and disk usage, the Agent's
    uptime, and the runtime health of every core of the node) is sent at
    each session start and every minute; the legacy status and
    runtime-health reports stop while the stream carries `reports.v1`.
  - **Package reports, systemd panel 4/7.** The Supervisor hands every
    plugin process `ANIXOPS_NODE_ID` (an inherited value is never passed
    on), so `machine-telemetry` collects the systemd services table of its
    node when enabled. While `package-reports.v1` is negotiated the Agent
    polls `Telemetry/SystemdServices` of each enabled, healthy plugin running
    its assigned release whose verified manifest declares
    `telemetry.systemd.read`, and sends `PackageReport{plugin_id,
    kind: systemd.services, version, payload_json, observed_at_unix_ms}`
    every 5 minutes and at each session start, latest value only (never
    spooled or resent; an unchanged observation is sent once per session).
    `version` is the release the node is assigned (the plugin operation's
    target version), not the plugin's own version constant. Nothing is sent
    when collection is off (`FailedPrecondition`), nothing was collected yet
    or the plugin predates the collector.
  - With configuration, users and reports on the stream, an Agent whose
    Control requires mTLS (4.2, `agent_control.mtls: required`) makes no
    request to the legacy REST, gRPC or WebSocket channels, except the
    plugin maintenance outbox (no stream payload yet) and plugin artifact
    downloads.
  - The spool is kept when the state of another Control (a different gRPC
    target) is discarded: batch ids are per node and Control dedupes them,
    so a batch made for the old target is delivered to the new one.
    `ANIXOPS_NODE_ID` is given to every plugin process (only
    `machine-telemetry` reads it today).
  - `TransportStatus.data_plane.reports` reports the spool (batches, bytes,
    drops), acknowledgements and refusals.
  - `agent-control-fixture` gains `-reports`, `-traffic` and
    `-package-report-file`.

- Agent control stream, users from the stream (AG-4). The Agent advertises
  `users.v1` and, when Control serves it (A2-4), takes the node's users from
  Control's `UserDelta` instead of UniProxy `user`, v2board `GetUsers` and
  the WebSocket `user_update` / `user_ban`.
  - **Deltas and resyncs.** The pages of a delta are applied together when
    its `last_page` arrives; a session that ends before it leaves the set
    and the cursor as they were. A `full` delta replaces the set; other
    deltas apply each changed user's current state (`upserts`) and
    removals in order. Deltas that arrive together are applied as one set.
  - **No restart.** The node adds and removes only the users that changed
    (`DelUsers` / `AddUsers` and the limiter), as for a legacy user change;
    the core is not restarted. A set the node cannot apply is retried every
    30 s with the newest set.
  - **Cursor.** The set and its cursor are stored in
    `AgentStream.StateDir/proxy-<NodeID>/users.pb` (0600; written at most
    every 2 s and on shutdown) and the cursor is sent as
    `Hello.users_cursor`, so a reconnect or a restart resumes from it.
    Control resynchronizes (a `full` set in pages) when the Agent has no
    cursor, when its change log no longer covers the cursor, or when the
    cursor is ahead of it (another database). A user set of another Control
    is discarded.
  - **Startup.** With a stored configuration and user set the node starts
    from them at once. Otherwise, when the session negotiates `users.v1`,
    the node waits up to 60 s for the whole set and starts with it (no
    legacy user or alive-list pull).
  - **Legacy fallback.** The periodic pull, `users.reload` and the
    WebSocket take users from the legacy transport only while the stream
    does not carry them (as for the configuration, with the same 5-minute
    grace). While the stream carries both the configuration and the users,
    the legacy WebSocket is not started, and one already running is
    stopped; a plugin maintenance outbox keeps its maintenance-only
    WebSocket (Control has no stream payload for it).
  - The UniProxy alive list (`alivelist`, other nodes' online IPs per user)
    has no stream counterpart: while the stream carries users, device limits
    count this node's own connections only.
  - `TransportStatus.data_plane` reports the users cursor, the set size and
    the last apply error; the heartbeat reports `agent_dataplane_users` and
    `agent_dataplane_users_apply_failures_total`.

- Agent control stream, configuration from the stream (AG-3). With
  `AgentControlEnabled`, the Agent advertises `config.v1` and, when Control
  serves it (A2-3), runs the node's configuration from Control's
  `ConfigSnapshot` instead of UniProxy `config`, v2board `GetConfig`, the
  WebSocket `config_update` and the `node.reload` re-pull.
  - **What runs.** A snapshot is applied only when its format is
    `anixops.nodeconfig/v1` and `config_hash` is the SHA-256 of its exact
    bytes. Each controller of the node runs its entry of `legacy_pull`
    (`types[<NodeType>]`, or `default` without a `NodeType`), parsed by the
    same code as the UniProxy answer, so a snapshot runs exactly what the
    legacy pull would. A new revision goes through the existing restart
    path of each core (xray, sing-box, hysteria2); the same revision and
    hash is answered without a restart. Snapshots that arrive while one
    applies are skipped for the newest.
  - **`ConfigStatus`.** Every snapshot is answered: applied, or not with the
    error (an unknown format, a hash mismatch, a node type the node does not
    serve, a core that refuses the inbound). A status that cannot be sent
    when it is ready goes out after the next `HelloAck`.
  - **Hello reconcile and restarts.** The applied snapshot is stored in
    `AgentStream.StateDir/proxy-<NodeID>/config.pb` (default
    `/var/lib/anix-agent/stream`; directories 0700, files 0600, owned by the
    Agent's user; a file with wider permissions, another owner or a hash
    that does not verify is discarded). A restarted Agent runs it at once,
    without waiting for Control, and reports its revision in
    `Hello.config_revision`, so Control sends a snapshot only when the
    desired configuration moved. A stored snapshot the node can no longer
    run is discarded and Hello reports 0. State of another Control (a
    different gRPC target) is discarded.
  - **Startup without a stored snapshot.** The Agent waits up to 20 s for
    the stream. When the session negotiates `config.v1` it waits up to 60 s
    for the snapshot and fails the start without one (systemd restarts it);
    it does not fall back to the legacy pull. When the stream is down or
    Control does not serve `config.v1`, the node starts on the legacy pull
    as before.
  - **Legacy fallback.** The periodic pull, `node.reload`, `users.reload`
    and the WebSocket's `config_update` take the configuration from the
    legacy transport only while the stream does not carry it: never while a
    session negotiated `config.v1`, nor for 5 minutes after such a session
    ended (or after a restart whose last session negotiated it). After
    that, the next legacy pull is taken in full.
  - **Rollback.** `AgentStream.DataPlane: "off"` keeps every node on the
    legacy transports (the stream carries operations only).
  - Users, traffic, online IPs, logs and status stay on the legacy
    transports until AG-4 and AG-5.
  - `TransportStatus` gains `data_plane` (state directory, transport per
    capability, running revision and the last apply error); the heartbeat
    reports `agent_dataplane_config_revision` and
    `agent_dataplane_config_apply_failures_total`.
  - `agent-control-fixture` gains `-data-plane-dir` and `-config-record` for
    Control's cross-repository E2E (A2-7).
  - The UniProxy configuration parser no longer panics on a missing
    `base_config` or a malformed route `match`, and no longer echoes the
    configuration (which holds the node's secrets) in its error.

- Agent control stream, mTLS identity (AG-2). With `AgentControlEnabled`
  and TLS, the Agent enrolls with Control's `AgentEnrollment`, stores its
  identity, renews it, and presents its client certificate instead of the
  node API key.
  - **Enrollment** (`AgentIdentity.Enroll`, default `auto`). The bootstrap
    is a one-time `anixagt_` credential from
    `AgentIdentity.EnrollCredentialFile` (mode 0600, removed after use) when
    present, else the node API key, once. Control 4.2
    (`agent_control.mtls: required`) accepts only the credential. The key is
    generated on the node (ECDSA P-256); the issued certificate is checked
    against the key, the node (`proxy-<NodeID>`), the cluster when
    `AgentIdentity.Cluster` pins it, client-auth usage and the CA bundle.
  - **Storage.** `AgentIdentity.CertDir` (default `/var/lib/anix-agent/pki`)
    holds `proxy-<id>/identity.pem` (key and certificate, replaced in one
    rename), `ca.pem` and `identity.json`; directories 0700, files 0600,
    owned by the Agent's user. Files with wider permissions or another owner
    are refused, and the Agent enrolls again. The key is not "encrypted"
    with a derived key.
  - **Renewal** at Control's `renew_after` (two thirds of the 7-day
    lifetime) plus a small jitter, with a new key; failures retry with
    backoff while the current certificate stays in use.
  - **Refusals.** A certificate Control refuses (revoked, expired, not of
    this cluster), on the stream or at renewal, is discarded, and the Agent
    enrolls again. Against a Control without `AgentEnrollment` (v4.0:
    `Unimplemented`) or without its CA (`FailedPrecondition`), the Agent
    keeps the API key and retries every 30 minutes.
  - **No API key once enrolled.** The stream sends `x-node-id` and the
    certificate only. It falls back to the API key only when Control does
    not request a client certificate (`agent_control.mtls: off`, or no agent
    PKI). Enrollment is tried before the first connection and then in the
    background; a session opened with the API key reconnects with the
    certificate as soon as one is installed. A session that Control serves
    with the API key clears an earlier `agent_mtls_required` refusal, so an
    Agent re-enrolls with the key after Control is moved back from
    `required` to `preferred`.
  - `anix-agent identity [--json] [--pki-dir DIR]` shows each node's SPIFFE
    ID, serial, expiry and renewal time from the local files. The heartbeat
    reports `agent_identity_enrolled` and `agent_identity_expires_in_seconds`,
    and `-r/--re-register` also removes the stored identity.
  - The identity needs TLS: a plaintext stream keeps the API key, with a
    warning.

- Agent control stream, A2 negotiation (AG-1). The client reads
  `HelloAck.server_capabilities`, logs them with the negotiated set at each
  connection, and exposes them (`Client.ServerCapabilities`,
  `Client.Negotiated`, `Client.TransportStatus`). `Negotiated` is false while
  the stream is down, when the legacy transports carry the data.
  - The Agent advertises only what it implements. It implements no
    data-plane capability yet (`config.v1`, `users.v1`, `reports.v1`,
    `package-reports.v1`, `diag.v1`), so configuration, users and reports
    stay on REST, gRPC and WebSocket until AG-3 to AG-5. `NewClient` refuses
    a Hello that lists one of them.
  - A data-plane payload Control sends without negotiation is dropped and
    counted; the stream stays up.
  - Control's deprecation signal for the node API key
    (`x-anix-auth-deprecated`, with its link and sunset; Control 4.1.0,
    `agent_control.mtls: preferred`) is logged once and reported in the
    heartbeat metric `agent_control_legacy_auth_deprecated`.
  - A refusal with `agent_mtls_required` (Control 4.2 default,
    `agent_control.mtls: required`) is reported as `ErrMTLSRequired` with an
    explanation, logged at most every 10 minutes, and counted in
    `agent_control_mtls_required_refusals_total`.

- `machine-telemetry` accepts the `systemd_services` configuration key that
  Control's `machine-telemetry` 4.1 package pushes (per-node `enabled`,
  `include`, `exclude`). Before, the plugin refused the key as unknown and
  failed to configure. Every other unknown key is still refused, and the
  configuration file limit rises from 64 KiB to 1 MiB to fit 4096 nodes.
- `machine-telemetry` collects the systemd services table for its node when
  that node is enabled: every 30 s it lists `.service` units over D-Bus and
  reads their cgroup v2 CPU and memory, keeps a 10-minute window, and serves
  the latest `systemd.services` report (unit name, ActiveState, SubState,
  average and peak CPU in percent of one CPU, current and peak memory) on the
  new `Telemetry/SystemdServices` RPC. Nodes without systemd or cgroup v2
  report `supported: false` with a reason. The node comes from the
  `ANIXOPS_NODE_ID` environment variable. The Supervisor does not poll the
  RPC or send the report yet. See `docs/PLUGIN_SUPERVISOR.md`.
- `github.com/godbus/dbus/v5` (BSD-2-Clause) is now a direct dependency,
  at the version already in the module graph.

- **`Signing Key Check` workflow** (`.github/workflows/signing-key-check.yml`,
  manual only). It signs a random message with the organization secret
  `ANIXOPS_PLUGIN_SIGNING_PRIVATE_KEY`, verifies it with the public root and
  compares that root with `ANIXOPS_OFFICIAL_PUBLIC_KEY` in `release.yml`,
  printing only the public key id. Run it after rotating the release key and
  before pushing a release tag.

### Changed

- The Control SDK requirement moves to go_dev `e6ced8bb79ee`
  (`v0.0.0-20261003210818-e6ced8bb79ee`). `agentcontrol` gains
  `CapabilityForward` (`forward.v1`), which this Agent neither implements
  nor advertises; `anix.agent.v1` is unchanged.
- `machine-telemetry` parses `systemd_services` with the SDK's
  `systemdreport.ParseConfig` (anix-control #163), the parser Control
  validates the configuration with, instead of a local copy.

- The Control SDK requirement moves to go_dev `46718e54fe35`
  (`v0.0.0-20261003185058-46718e54fe35`). `anix.agent.v1` and
  `agentcontrol` are unchanged since `3f23349fceda`.

- The Control SDK requirement moves to go_dev `3f23349fceda`, which has
  `sdk/telemetry/systemdreport` (the report schema and sanitizer). The
  configuration parser is a local copy of the SDK's
  `systemdreport.ParseConfig` until anix-control #163 is merged.

- The Agent contract now comes from Control's SDK module,
  `github.com/AnixOps/anix-control/sdk` (`api/agent/v1`, `agentcontrol`,
  `plugincontrol`), at the commit that moved it there. The wire protocol is
  unchanged: the descriptors are identical to `sdk/v1.1.0` apart from
  `go_package`.
  - The nested `sdk/` module is deprecated and frozen at v1.1.0.
  - The Control SDK's requirements raise `google.golang.org/grpc` to v1.83.2
    and `google.golang.org/protobuf` to v1.36.11, with matching
    `golang.org/x` updates.

- **The official release signing key is replaced (4.2.0-rc.1).** The previous
  key could not be recovered, so this release is signed with a new Ed25519
  key: public root `jW26nr2tbthASoeq6RmIpx8Ah+uhPNIv9V1ewRVb1VE=` (SHA-256
  of the raw key `83fe4c1bed0bb2ed1b9f31ba873b799ead676835b6086a8c2bc2d272a96ae5de`).
  The compiled-in `upgrade.OfficialPublicKey`, `ANIXOPS_OFFICIAL_PUBLIC_KEY`
  of `release.yml`, `scripts/check_release_assets.py` and the verification
  commands in `docs/INSTALL.md` use it. Releases up to 4.1 stay signed by
  the old key and verify only against it. An Agent built before this release
  cannot verify a package signed with the new key: update it with the 4.2
  `agent-install.sh` release asset (verified against the new root pinned out
  of band), not with the install script of an older Control. Nodes that
  enable the plugin supervisor set `PluginOfficialPublicKey` themselves and
  must change it to the new root before they take packages signed with it.

### Fixed

- **A failed node reload no longer leaves the node without an inbound.**
  When the new configuration could not be added (seen: `bind: address
  already in use` a few seconds after the previous reload), the node stayed
  deleted and every later snapshot failed with `delete node ...: the node is
  not have` until the Agent restarted.
  - Adding a node retries a busy address (EADDRINUSE) three times within
    3.5 s. If the new configuration still fails, the previous one (tag,
    limiter, rules, inbound, users) is restored and the error is reported to
    Control.
  - The controller tracks whether the core runs the node: a reconciliation
    after a failed restore adds the node without deleting the absent one,
    and a delete answered `ErrNodeNotFound` (`core.ErrNodeNotFound`, now
    returned by the Selector and WireGuard) counts as done.
  - Xray drops an inbound handler whose start failed (and the inbound of a
    node whose outbound failed), so the tag is free for the next add.
  - The legacy WebSocket's full configuration push (`reloadNode`) takes the
    same path, under the reconciliation lock.
- **A configuration revision that leaves the proxy node's configuration
  unchanged no longer reloads its inbound.** A forwarding plan change
  (`forward.v1`) moves the node's revision; the Agent restarted the
  VLESS/VMess/... inbound on every one, dropping the users' connections. A
  snapshot, legacy pull or node.reload whose parsed configuration equals the
  running one (compared in full, Reality settings included) now only applies
  the users and the alive list.

- **The alive list from the control stream is no longer lost or raced while
  a node starts.** The data plane applies `AliveList` (alive.v1) on its own
  goroutine, also while the node's configuration is being applied.
  `go test -race ./node` reported a data race in
  `TestEnrolledAgentUnderRequiredNeedsNoLegacyPath` (`startWith` wrote the
  controller's alive map without the reconcile lock), and the same window
  lost the list: a list that arrived after the limiter was added but before
  the node counted as started never reached the limiter, and a list that
  arrived before the start was overwritten by the one the start had read
  earlier, so device limits counted a stale list until Control's next one.
  - The user list, alive map and limiter are now set under the reconcile
    lock; the limiter takes a list from the stream as soon as it exists; a
    start keeps a list the stream delivered before it.
  - CI runs the whole `./node` package under the race detector, not only
    the maintenance tests (about 50 s on 4 CPUs; 12 runs in a row passed).

- **`anix-agent uninstall` matches the installed layout.** It knew only the
  root install (`scripts/install.sh`): on a node installed by Control's
  `/install.sh` (the O1 layout, which the O2/O3 work noted) it left
  `/usr/lib/anixops-agent` (the Agent, `gost`, the `anix-agent.prev`
  rollback copy), `anixops-agent-updater.path` and `.service` (the path unit
  stayed enabled and would start an updater whose binary was gone),
  `anixops-gost.service` and the polkit rule behind, and `--purge` kept
  `/var/lib/anixops-agent` (the identity) and `/var/lib/anixops-gost`.
  - It removes what either installer wrote, and only that: the four units
    (stopped in the installer's order: updater, Agent, gost), the
    `V2bX.service` link, the polkit rule, `/usr/lib/anixops-agent`,
    `/usr/local/anixops-agent`, the commands linked to them, and the manager
    script when it is this repository's. A link is removed only when it
    points where the installer pointed it; a file or link of the same name
    that is anything else is kept and listed (the old command removed
    `/usr/bin/anix-agent` and `/usr/local/bin/anix-agent` whatever they were).
  - Without `--purge` the configuration, identity and state stay, as with
    `install.sh uninstall`; `--purge` also removes `/etc/anixops/agent`
    (and `/etc/anixops` when empty), `/var/lib/anixops-agent`,
    `/var/lib/anixops-gost` and `/etc/sysctl.d/90-anixops-forward.conf`.
    The users, the forward drivers' nftables table and tc qdiscs, and the
    directories of earlier releases are not the installer's files: they are
    kept and listed (Control's `install.sh uninstall --purge` removes the
    users and the forwarding objects).
  - It refuses to run without root (it used to ignore every removal error),
    prints what it removed and what it kept, goes on past an error and exits
    non-zero when something could not be removed, and the prompt now reads
    `(y/N)`, which is its default.
    docs/INSTALL.md lists the paths per installer.

- **`TestCredentialOnlyProxyNodeWaitsForItsCredential` no longer fails
  intermittently** (seen on CI, `credential_only_test.go:69: Should be
  false`). A test-only fix; the Agent's behaviour is unchanged.
  - The test read `waitingForStream()` the instant `isStarted()` turned true,
    but a controller reports started inside the background start
    (`nodeDataPlane.finishStart`), which then still reports the snapshot and
    activates the data plane, and the node stops "waiting for the stream"
    only when that start returns. The flag staying set until then is what
    keeps `Node.Start` from starting the controller on the legacy transports,
    so it is kept. The test now waits for the flag to clear, and states the
    ordering.
  - Under `-race` with CPU burners on the same cores, 2 of 476 runs failed
    before (both at that line) and 0 of 440 after; with the gap widened by a
    150 ms pause in the background start, 24 of 24 failed before and 0 of 24
    after.

- **`TestMaintenanceWebSocketStopsWhenALaterSessionNegotiatesMaintenance` no
  longer fails intermittently** (seen on CI, `stream_required_test.go:252:
  Condition never satisfied`). A test-only fix; the Agent's behaviour is
  unchanged.
  - The test waited for `Client.Negotiated(maintenance.v1)` and then ran the
    node monitor once. `Negotiated` turns true in `setConnected`, but the
    data plane records the session (`sessionStarted`) a moment later, and
    the mode that `retireLegacySync` reads (`streamCarriesMaintenance`)
    follows that. A monitor run inside the gap sees maintenance on the legacy
    transport and keeps the maintenance WebSocket; nothing in the test runs
    it again (its periodic run is a `PullInterval` away). The test now waits
    for `streamCarriesMaintenance()` before the call.
  - Not a defect of the running Agent: the monitor repeats every
    `PullInterval` (60 s by default), so the maintenance WebSocket stops at
    the next run after the session negotiates `maintenance.v1`.
  - Under `-race` with CPU burners on one core, 11 of 480 runs failed before
    (all at that line) and 0 of 480 after; with the gap widened by a 300 ms
    pause between `setConnected` and `sessionStarted`, 6 of 6 failed before
    and 0 of 6 after.

## 3.1.0-alpha.2 - 2026-07-18

### Added

- Started the formal 3.1--4.0 staged release line. This prerelease publishes
  only the `machine-telemetry` 1.1.0 official signed package contract shared
  by Control, Agent, and the signed Control WebUI.

### Changed

- Product release metadata now uses `3.1.0-alpha.2`. The Go module path stays
  `github.com/AnixOps/anix-agent/v4` as an ABI namespace; it is not a claim
  that AnixOps 4.0 has been released.

### Known Gaps

- `nftables-forward`, `gost-mesh`, `nat-egress`, WireGuard, and protocol
  runtime work are outside this package-release scope. They remain historical
  v4 preview work and must not be promoted to production traffic from this tag.

## 4.0.0-alpha.7 - 2026-07-18

### Changed

- Release metadata now pairs this Agent build with the Control security-gate
  fixes required before the next canary candidate. No Agent runtime behavior
  changed from `4.0.0-alpha.6`.

## 4.0.0-alpha.6 - 2026-07-18

### Added

- Added `nftables-forward` 1.2.0 live-kernel evidence. Every signed DNAT rule
  receives an nftables counter; semantic `nft -j` verification publishes a
  stable ruleset SHA-256 that excludes mutable counters and handles, plus
  per-rule packet/byte totals.
- Added an atomic private `StatePath + .observed.json` contract. It contains
  only fixed identity, health, timestamp, fingerprint, and counter fields;
  drift, cleanup, and process exit invalidate it to `unhealthy`.
- Added Supervisor collection of observation files from enabled official
  packages that explicitly declare `kernel.observed-state`. Every heartbeat
  checks the runtime Unix health socket before accepting a file; a non-serving
  runtime sends bounded `unhealthy` evidence rather than reusing a prior
  fingerprint. The Supervisor supplies the authoritative plugin version,
  config hash, and revisions.

### Fixed

- The heartbeat validator now retains a bounded unhealthy observation without
  a ruleset fingerprint, while refusing non-healthy observations with counters.

### Known Gaps

- This runtime remains opt-in and canary-only. Stable promotion still depends
  on Control-side staging restore/fallback evidence and the required 72-hour
  canary; it does not authorize production traffic takeover by itself.

## 4.0.0-alpha.5 - 2026-07-17

### Added

- Added `nftables-forward` 1.1.0 runtime-state and signed cleanup support. The
  plugin accepts the canonical Control package contract, starts safely with
  `apply=false` and an empty rule set, and rejects active plans without rules
  or with rollback disabled.
- Added a durable private ownership journal containing the exact pre-apply
  nftables table snapshot and managed identity. Journal publication is atomic
  and fsynced before applying rules, while successful rollback removes it only
  after the original state is restored.
- Added `--anixops-state`, `--anixops-cleanup`, and `--anixops-validate` entry
  modes for Supervisor-owned recovery and preflight validation.

### Fixed

- Restored interrupted nftables ownership before every new apply, including
  hard process death and Agent restart. Rollback now checks whether the current
  table exists before deleting it, so missing or externally removed state does
  not turn cleanup into an invalid nftables transaction.
- Extended privileged namespace acceptance with `SIGKILL`, persisted-journal,
  restart recovery, TCP/UDP traffic, created-table deletion, and exact
  pre-existing table restoration evidence.

### Known Gaps

- This runtime remains opt-in and canary-only. Control must keep topology
  execution disabled until signed package import, staging restore, fallback,
  rollout, live kernel-observed health, and 72-hour canary evidence are
  recorded. Stable 4.0 remains unauthorized.

## 4.0.0-alpha.4 - 2026-07-17

### Added

- Added the signed `machine-telemetry` 1.1.0 Agent package runtime with a
  versioned local Unix gRPC snapshot RPC and bounded gopsutil-backed metrics.
- Added Supervisor telemetry aggregation and heartbeat namespacing, including
  plugin health, sample age, partial-failure handling, and deterministic metric
  ordering.

### Fixed

- Added context-aware Supervisor lifecycle admission and retryable close/cleanup
  fencing so concurrent operations cannot race shutdown or lose ownership state.
- Propagated operation deadline and cancellation decisions through queueing,
  handler execution, and plugin locks; timeout observations now use one stable
  wire message for Control reconciliation.
- Added a release-tag gate that requires CLI, registration, Docker, README,
  install/migration guides, and Changelog versions to match before publishing.

### Known Gaps

- This is an opt-in alpha. It does not imply production forwarding cutover;
  topology apply, Secret-ID materialization, and sustained canary evidence
  remain required before stable 4.0 authorization.

## 4.0.0-alpha.3 - 2026-07-17

### Changed

- Isolated every enabled official-plugin Supervisor by the final registered
  node ID. Fresh installations now keep plugin artifacts, operation journals,
  runtime state, and Unix sockets below a node-specific `nodes/<node_id>`
  namespace, so two nodes in one Agent process cannot share plugin state.
- Bound each node-scoped Supervisor and Agent Control stream to the same
  Control endpoint, TLS identity, and API-key fingerprint. Configurations that
  reuse a numeric node ID across different Controls now fail closed instead of
  mixing credentials or routing operations to another node's Supervisor.
- Preserved an existing non-namespaced Supervisor layout for a true
  single-node upgrade when legacy plugin state or sockets are present. A fresh
  single-node installation uses the namespaced layout; multi-node startup
  rejects ambiguous legacy state and requires an explicit migration.

### Fixed

- Made controller startup and teardown track acquired limiter and core-node
  resources independently, preventing cleanup of resources that were never
  created after a partial failure and preserving deterministic retry behavior.
- Serialized Agent lifecycle and file-watcher reload transactions. A failed
  configuration load leaves the active configuration unchanged, while staged
  controller cleanup prevents leaked or double-removed resources during
  restart and reload failures.
- Bounded Supervisor shutdown per node and changed aggregate close failures
  from process panics to explicit error logs, so a stuck plugin cannot block a
  configuration reload indefinitely or crash the Agent teardown path.

### Known Gaps

- This remains an opt-in alpha Supervisor release. Declarative topology apply,
  Secret-ID materialization, composed GOST-to-NAT deployment, and sustained
  production canary evidence are not complete; production traffic cutover is
  not implied by this release.

## 4.0.0-alpha.2 - 2026-07-17

### Fixed

- Fixed the `nftables-forward` runtime and `--version` output to report the
  official signed package manifest version `1.0.0`.

## 4.0.0-alpha.1 - 2026-07-17

### Added

- Added authenticated, same-origin `plugin.install` delivery for official
  signed manifests and artifacts, with exact size/SHA-256/signature/key-ID
  checks, redirect rejection, 32 MiB bounds, immutable staging publication,
  and replay without a second download.

### Fixed

- Fixed update configuration ownership and same-revision interrupted-operation
  repair. Agent restart now defers automatic plugin restore while a mutating
  operation needs exact replay, joins terminal persistence failures with the
  operation error, and uses Linux parent-death signaling to avoid leaving the
  supervised plugin process running after an Agent crash.

## 3.1.0-alpha.1 - 2026-07-17

### Added

- Added the opt-in official plugin Supervisor with signed ZIP/tar/tar.gz Agent
  entrypoint extraction, immutable manifest/artifact verification, persisted
  lifecycle journal replay, Unix gRPC health checks, and the executable
  `machine-telemetry` reference package.
- Added `operation.cancel:v1` handling for running, queued, repeated, unknown,
  and session-teardown cases, plus unexpected plugin-process exit observation.
- Added the real `nat-egress` official plugin runtime with nftables IPv4/IPv6
  masquerade, fwmark policy routing, interface-bound marked health probes,
  strict conflict/configuration validation, and a crash-safe ownership journal.
- Added privileged `nat-egress` namespace acceptance proving marked forwarded
  traffic follows the plugin policy table and is masqueraded, wrong-mark
  traffic remains isolated, counters increment, normal exit removes the
  ownership journal, and rollback removes or restores owned host state.
- Added Supervisor `plugin.runtime-state` and `plugin.cleanup` capability
  enforcement with stable state paths, signed cleanup after crashes and
  lifecycle transitions, persisted `cleanup_pending`/cleanup-version recovery,
  and per-plugin serialization. A failed update-target cleanup leaves the old
  version disabled; automatic rollback starts it only after cleanup succeeds.
- Added signed auxiliary runtime entrypoints such as
  `runtime-gost-<goos>-<goarch>`, materialized into the immutable plugin
  version directory and reverified byte-for-byte before every start.
- Added the independent `gost-mesh` official plugin runtime. One signed plugin
  process manages aggregate entry/exit tunnels, starts pinned GOST v3.2.6
  children, owns TUN/source-policy state through a crash-safe journal, exposes
  gRPC health, and performs bounded restart with fail-closed cleanup.
- Added mandatory QUIC/WSS mutual TLS, source-bound remote health probes, IPv4
  forwarding and reverse-path-filter preflight, and privileged namespace
  acceptance proving wrong-SNI and unauthorized-client rejection, TCP/UDP
  traffic, transport-family counters, rollback, and preservation of unrelated
  policy state.
- Added a side-effect-free `gost-mesh --anixops-validate` release gate, strict
  canonical config parsing, bounded CIDR arrays, and entry-only policy table and
  priority ownership.

- Added a tag-pinned release installation guide and legacy migration runbook for fresh installs, same-fork updates, upstream config mapping, WireGuard canaries, rollback, and operator evidence.
- Hardened the Linux release installer with ZIP SHA-256 verification, exact-tag management script retrieval, previous-binary backups, and automatic binary restoration when restart fails; it continues to install from GitHub Release assets without cloning or local builds.
- Added initial P0 WireGuard runtime support: REST/gRPC config parsing, runtime peer fields, Linux `ip`/`wg` interface application, peer validation, and `wg show <iface> transfer` traffic delta parsing.
- Added initial WireGuard peer online-state reporting by parsing recent `wg show <iface> dump` handshakes and merging them into the existing node `/alive` report path.
- Added a tested WireGuard GOST TUN relay runtime slice: entry nodes can start GOST TUN over `relay+quic`/`relay+wss` and install source-based policy routing for the WireGuard CIDR, while exit nodes can start the matching GOST TUN listener and apply iptables NAT for the WireGuard CIDR.
- Added per-peer and node-level Linux `tc` shaping with dynamic-limit convergence, traffic-cursor rollback after rejected panel reports, and IPv4-only relay validation.
- Added GOST process supervision with cleanup/restart backoff and panel-visible WireGuard runtime health reporting over REST and gRPC.
- Added a release-gated, privileged GitHub Actions acceptance path that drives a real client WireGuard interface through V2bX entry routing, GOST `relay+quic` and certificate-verified `relay+wss`, V2bX exit NAT, and an isolated HTTP target.
- Made the WireGuard exit role relay-only: it no longer creates a local WireGuard interface, receives peer credentials, or reports user-peer counters.
- Prevented unchanged gRPC node-config responses from repeatedly rebuilding the WireGuard runtime.
- Added secure WSS relay configuration: entry nodes require SNI/certificate verification, exit nodes require certificate/private-key paths, and the RC/tag namespace acceptance matrix verifies both QUIC and WSS routes.

### Fixed

- Made enabled plugin configuration restart and health-check the real process,
  restore the previous config/process on failure, and fail closed when recovery
  cannot be completed.
- Treated a process that exits after forced kill as successfully stopped instead
  of returning the already-expired graceful-shutdown context error.

### Known Gaps

- Control production release-signing wiring for `nat-egress` is present, but
  production activation still requires a signed release, topology prerequisites,
  staged canary evidence, and operator approval. `gost-mesh` now has real QUIC
  and WSS runtime evidence; TUIC is intentionally outside GOST Mesh v1 because
  pinned GOST v3.2.6 does not implement it. Control status execution is now
  version-bound; Secret-ID materialization, GOST-to-NAT composition, and
  sustained canary evidence are still pending.
- `v2.5.0-rc.6` passed the release-gated QUIC and WSS namespace acceptance jobs. Real geographically separated dual-node evidence and real-client import evidence are still not complete. Runtime health reporting and GOST process supervision do not replace those production observations.
