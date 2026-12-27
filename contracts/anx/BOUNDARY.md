# ANX 对外边界

驱动 anx-node / anx-server 需要知道的全部内容。没有列在这里的东西（协议细节、线上格式、整形参数、实验结果）都不对外。

## 1. anx-node 配置

anx-node 的配置文件与公开内核 anixcore 同构（`inbounds`、`management`、`allow_private_targets` 等字段见公开仓库 node-runtime），只多一种入站 `"type": "anx"`。除 `tag` / `type` / `listen` / `listen_port` 外，该入站接受以下字段，未知字段报错：

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `key_file` | string | 必填 | `anx-server keygen` 生成的密钥文件路径 |
| `server_names` | string[] | 必填（`allow_no_sni` 时可空） | 允许的 SNI |
| `allow_no_sni` | bool | false | 接受不带 SNI 的连接（客户端直连 IP）；`server_names` 为空时只接受不带 SNI 的 |
| `min_wire_gen` | 1 \| 2 | 1 | 接受的最低握手代：1 = 两代都收，2 = 只收第 2 代（公钥文本带 `@2` 的客户端）；只在所有客户端都已换到第 2 代后设为 2 |
| `dest` | string | 无 | 回落目标 `host:port`；可以写成逗号分隔的列表，第一项为主、其余备用（当前目标连续失败时换下一个） |
| `dest_stack` | string | `openssl` | 回落目标所用 TLS 栈的预设：`openssl`、`boringssl`、`go`、`rustls`；决定握手失败的连接在回落目标不可用时的行为（配置了 `dest` 时直接镜像回落目标，预设只在它不可用时生效） |
| `dest_behavior` | object | 无 | 在预设上逐项覆盖，键：`max_ccs`、`ccs_overflow`、`bad_ccs`、`bad_record`、`plaintext_handshake`、`plaintext_alert`、`unknown_content_type`、`plaintext_stage`、`unknown_type_stage`、`heartbeat_as_record`、`record_version`、`max_record_len`、`oversize_record`、`read_ahead`、`bad_finished`、`unexpected_handshake`、`handshake_timeout_secs`、`timeout`、`dest_close_grace_ms`、`session_tickets`、`flight_records`、`flight_gap_ms`、`ticket_lifetime`、`ticket_ids`、`ticket_prefix`、`ticket_reuse`、`resume_exts`、`resume_flight`、`resume_tickets`、`resume_ticket_ids`、`bad_binder`；值为 `close`、`alert:<名字或数字>`、`ignore`、`header` / `body`、整数或布尔（整数与布尔也可写成字符串），`session_tickets` 与 `flight_records` 的值是字符串 `none` 或 `长度/长度/…`（前者每项 35–16401、最多 8 项，后者每项 18–16401、最多 16 项）。`ticket_lifetime`（秒，0–604800，默认 0）非零时开启 TLS 会话恢复，此时 `ticket_ids`（与 `session_tickets` 等长的 `数/数/…`）与 `resume_exts`（`41`、`43`、`51` 各一次的 `数/数/数`）必填，`ticket_prefix` 是十六进制串或 `none`（最长 64 字节），`resume_flight`、`resume_tickets`、`resume_ticket_ids` 是 `none` 或 `数/数/…`（后两项等长），`bad_binder` 是 `close` 或 `alert:<名字或数字>`，`ticket_reuse` 是布尔（默认 true）；开启会话恢复而没给 `resume_flight` 时启动打一条 WARNING；这几项取值来自对回落目标的实测，缺项或互相对不上时启动失败。整组键值要么全部生效、要么全部拒绝。握手阶段的超时只由回落目标（配置了 `dest` 时）或 `handshake_timeout_secs` 决定，anx-node 引擎层的连接握手超时只约束 TLS 内的鉴权段；`handshake_timeout_secs` 为 0 表示不设模型超时，但等待握手完成最长 300 秒 |
| `dest_behaviors` | object | 无 | 按回落目标分别覆盖：键是 `dest` 列表里那一项的原文（`host:port`），值是与 `dest_behavior` 相同键的对象，叠在 `dest_behavior` 之上；主备不是同一个站点时各写各的。键不在 `dest` 列表里是配置错误 |
| `alpn` | string[] | `["h2","http/1.1"]` | |
| `max_streams` | u16 | 256 | 每连接最大子流数 |
| `require_device` | bool | false | 要求已签发设备 |
| `enroll_allowed` | bool | true | 允许设备在连接内申领 |
| `device_limit` | u32 | 0 | 每用户设备数上限，0 = 不限 |
| `license_ca` | string[] | [] | 授权 CA 公钥（64 位 hex），最多 2 个 |
| `require_license` | bool | false | 要求会话出示有效授权证书；不能与 `wg_listen_port` 同时开 |
| `license_revoked` | string[] | [] | 吊销的设备，每项 `"<user_id hex>:<device_id hex>"`；没有 `license_ca` 时忽略 |
| `shape_plain` | bool | false | 只用于互通调试 |
| `answer_pad` | string | 无 | 实验项，默认不开；形如 `delay_ms=<a>-<b>,size=<c>-<d>` |
| `state_file` | string | 无 | 设备 / CA 状态落盘路径（含密钥，0600） |
| `mgmt_listen` | `ip:port` | 无 | 本入站的 gRPC 管理面地址；不填不开放。默认只许回环地址，非回环须配 `mgmt_tls` 或 `mgmt_insecure_public` |
| `mgmt_tls` | `{cert_file, key_file, client_ca_file}` | 无 | 管理面 mTLS：服务端证书链、私钥、签发客户端证书的 CA（PEM，三项必填）；TLS 1.3，ALPN `h2`，客户端须出示链到该 CA 的证书 |
| `mgmt_insecure_public` | bool | false | 允许明文非回环管理面（过渡用，启动时警告） |
| `wg_listen_port` | u16 | 无 | 外衣 `wg` 的 UDP 端口；不填不开。密钥、用户、在线与流量与本入站共用 |
| `wg_listen` | ip | `0.0.0.0` | 外衣 `wg` 监听的本机地址，须同时给 `wg_listen_port` |
| `bare_listen_port` | u16 | 无 | 外衣 `bare` 的 TCP 端口（用户入口）；不填不开。密钥、用户、设备、在线与流量与本入站共用 |
| `bare_listen` | ip | `0.0.0.0` | 外衣 `bare` 监听的本机地址，须同时给 `bare_listen_port` |
| `users` | `{name, password}`[] | `[]` | `password` 为 64 位 hex 用户密钥 |

anx-node 形态下，用户 / 流量 / 在线（`AddUsers`、`RemoveUsers`、`GetTraffic`、`GetOnline`）走 node-runtime 管理接口，ANX-Line 链路 RPC 只在 anx-server 形态可用；这些在 anx-node 的 gRPC 上返回 `UNIMPLEMENTED`。

服务端长期密钥轮换：`GetServerKeys` 返回当前公钥文本、仍被接受的上一把公钥文本与它的失效时刻（Unix 秒）；`RotateServerKey(grace_secs)` 在本机生成新密钥并返回同样三项，上一把继续被接受 `grace_secs` 秒（0 = 604800，上限 2592000）。anx-server 与 anx-node 的 `"type": "anx"` 入站管理接口都提供，`anx_line` 管理接口返回 `UNIMPLEMENTED`。轮换不重启进程、不断开已有连接，对同一进程的全部监听同时生效；调用方负责把新公钥发给客户端与对端节点。密钥文件（`key_file` / `--key`）始终是当前密钥，上一把存放在同目录的 `<密钥文件>.prev`，失效后自动删除；两个文件都要随节点一起备份或一起丢弃，不得复制到别的节点。

多个进程共用同一个密钥文件时：`RotateServerKey` 只对被调用的进程立即生效，其余进程调 `ReloadServerKeys`（重新读密钥文件，返回同样三项与 `changed`，不断开已有连接；密钥环没有密钥文件时返回 `FAILED_PRECONDITION`），不调用也会在 30 秒内自动跟上。也可以用 `anx-server rotate-key --key <file>` 直接轮换文件，再让各进程重载：`--grace` 省略为 604800、上限 2592000，`--wire-gen` 只决定打印的公钥文本形式；成功时标准输出三行 `public: <新公钥文本>`、`previous: <上一把公钥文本>`、`previous_expires_unix: <秒>`，失败退出码 1。调用方应确认所有进程的 `GetServerKeys.public_key` 都已是新公钥（或等 60 秒以上）再对外发布新公钥。

### 受管组网（Linux）

anx-node 在 Linux 上与 anixcore 一样提供受管组网：node-runtime 管理接口的 `GET /v1/mesh`、`PUT /v1/mesh`，字段、能力名与错误码见公开仓库的组网状态说明（mesh-status）。状态目录缺省 `/var/lib/anx-node/mesh`，可用配置 `mesh_state_dir` 改。运维开关 `mesh_external_bridge`、`mesh_backbone`、`mesh_paths`、`mesh_regions`、`mesh_host_groups` 与 anixcore 同名同义；0.3.x 缺省全部关闭，从 0.4.0 起缺省全部开启（配置写 `false` 才关闭）；未开启的能力不出现在 `GET /v1/status` 的 `features` 中。其他平台不提供组网，`/v1/mesh` 答 404。

## 2. 命令行

```text
anx-node run   -c|--config <config.json>|-      # - = 从 stdin 读配置，文件不落盘
anx-node check -c|--config <config.json>
anx-node version          # 多打一行 features: config-stdin

anx-server keygen [--x25519-only] <key-file>
anx-server rotate-key --key <file> [--grace <secs>] [--wire-gen 1|2]
anx-server userkey
anx-server run --key <file> --sni <name>[,<name>…] [--allow-no-sni] [--wire-gen 1|2] [--min-wire-gen 1|2] [--listen <addr>] [--mgmt <addr>] [--allow-private-target <user-id>=<ip:port>]…
               [--mgmt-tls-cert <pem> --mgmt-tls-key <pem> --mgmt-client-ca <pem>] [--mgmt-insecure-public]
               [--bare-listen <addr>] [--reverse-listen <addr> [--reverse-quic] [--reverse-faketcp]] [--reverse-a2-listen <addr> --reverse-a2-sni <name>[,…] --reverse-a2-dest <host:port>] [--quic-listen <addr>] [--wg-listen <addr>] [--quic-sockbuf <bytes>] [--quic-dgram-buf <bytes>]
               [--faketcp-listen <ipv4:port>] [--mptcp]
               [--b2-listen <loopback addr> --b2-path <path> [--b2-token-header <name>] [--b2-fallback <@location|status>]]
               [--dest <host:port>[,<host:port>…]] [--dest-stack <name>] [--dest-behavior k=v[,k=v…]]… [--dest-behavior-for <host:port>=k=v[,k=v…]]… [--users <file>] [--user <hex>[:<name>]]…
               [--alpn h2,http/1.1] [--max-streams N] [--require-device] [--no-enroll] [--shape-plain]
               [--license-ca <hex>[,<hex>]] [--require-license]
               [--state <file>]
```

出口可重复配置 `--allow-private-target <user-id>=<ip:port>`，每项授权一个内网 IP 和端口。用户 ID 为 16 位十六进制，ANX-Line 使用出口认证的链路用户 ID。IPv6 使用 `[地址]:端口`。其他目标继续按默认过滤。

`--key` 必填，`--sni` 必填（给 `--allow-no-sni` 时可省，此时只接受不带 SNI 的连接），`--listen` 默认 `0.0.0.0:443`，不给 `--mgmt` 就不开管理接口；`--mgmt` 默认只许回环地址，非回环地址须同时给 `--mgmt-tls-cert` / `--mgmt-tls-key` / `--mgmt-client-ca`（mTLS，规则同入站 `mgmt_tls`）或 `--mgmt-insecure-public`，否则启动失败（退出码 1）。anx-node 配置的 `anx_line.mgmt_listen` 同样适用这条规则，对应字段 `anx_line.mgmt_tls` 与 `anx_line.mgmt_insecure_public`。`--quic-sockbuf` 是 `--quic-listen` 那个 UDP socket 的收发缓冲字节数（受主机 `net.core.rmem_max` / `wmem_max` 截断，启动时 stderr 打出实际值），`--quic-dgram-buf` 是每连接的 UDP 数据报接收缓冲字节数；都是 0 / 不给 = 默认。`--wg-listen` 开外衣 `wg` 的 UDP 监听，用户与计量与 `--listen` 共用。`--b2-listen` 开外衣 `h2` 的监听：明文 HTTP/2，只许回环地址，前面由本机的 nginx 终结 TLS 并把 `--b2-path` 这一个路径转发过来（给了 `--b2-listen` 就必填 `--b2-path`）；`--b2-token-header` 是携带凭据的请求头名（默认 `authorization`），`--b2-fallback` 是未通过鉴权的请求交回 nginx 时用的命名 location（默认 `@anx_site`，须与 nginx 配置一致）或一个三位状态码（不经 nginx 的测试用）；地址不是回环、缺 `--b2-path` 或取值写错时启动失败。用户与计量与 `--listen` 共用。`--reverse-listen` 开反向监听：出口节点主动连进来，`reverse = true` 的链路使用这些连接，出口节点因此不需要监听端口；出口节点经 `SetReverseDials` 下发要连的地址。`--reverse-quic` 让反向监听的 UDP 同号端口也接受 quic 回连（收发缓冲用 `--quic-sockbuf`），`--reverse-faketcp` 在反向监听端口 + 1 接受 faketcp 回连（只支持 IPv4 与 Linux，需要 `CAP_NET_RAW`）；两者都要求 `--reverse-listen`。`reverse` 链路按 `policy.order` 使用这些承载，`order` 为空时只用本节点开了的。`ReverseDial` 的 `quic` / `faketcp` 让出口节点也保持这两种回连（`faketcp` 要求 `addr` 是 IPv4）。`--reverse-a2-listen` 开 `reality` 外衣的反向监听，给 `egress = "l2"` 的 `reverse` 链路用，必须同时给 `--reverse-a2-sni`（回连可用的 SNI）与 `--reverse-a2-dest`（回落目标）；端口为 80 / 443 时启动打警告（建议高位端口）。`l2` 的 `reverse` 链路 `server_name` 可为空、`policy.order` 只能是 `c1`。`ReverseDial` 同时给 `a2_server_name` 与 `hub_public`（汇聚点公钥文本）时出口节点改用 `reality` 外衣回连，此时 `quic` / `faketcp` 必须为假、`idle` 为 0 时取 1；`l2` 反向链路的 `reverse_idle` / `reverse_accepted` 报这类回连。anx-node 配置的 `anx_line` 段对应 `reverse_listen`、`reverse_quic`、`reverse_faketcp`、`reverse_quic_sockbuf`（字节，0 = 默认）、`reverse_a2_listen`、`reverse_a2_key`（本节点长期密钥文件路径，`anx-server keygen` 生成，出口节点的 `hub_public` 填它的公钥；给了 `reverse_a2_listen` 就必填）、`reverse_a2_sni`、`reverse_a2_dest` 与链路的 `reverse`，回连项对应 `a2_server_name`、`hub_public`。`--dest-stack <name>` 选回落目标所用 TLS 栈的预设（`openssl`（默认）、`boringssl`、`go`、`rustls`），决定握手失败的连接在回落目标不可用时的行为，配置了 `--dest` 时直接镜像回落目标；`--dest-behavior k=v[,k=v…]`（可重复）在预设上逐项覆盖，键与取值形式同入站 `dest_behavior`，预设名或键值写错时启动失败。anx-node 配置的 `anx_line` 段对应 `reverse_a2_dest_stack`、`reverse_a2_dest_behavior`（作用于 `reverse_a2_listen` 那个监听，`anx-node check` 即校验）。退出码：0 成功；1 运行失败；`anx-server` 未知子命令为 2。

## 3. 指标

`Stats`：`handshake_failures`、`fallbacks`、`replay_rejects`、`probe_signatures`、`hello_replays`、`hello_stale`、`handshake_timeouts`、`handshake_alerts`、`dest_mirrored`、`dest_unsuitable`、`flight_unaligned`、`dest_connect_failures`、`mirror_lost`、`dest_switches`、`dest_active`、`dest_hello_wait_count`、`dest_hello_wait_p50_ms` / `p90_ms` / `p99_ms`、`auth_gen1`（按第 1 代握手通过的次数）、`auth_prev_key`（轮换后仍用上一把服务端公钥通过的次数）、`resumed` / `resume_declined` / `resume_replays` / `tickets_cached`（`reality` 外衣的 TLS 会话恢复：恢复完成的握手数、带了票据但走了完整握手的次数、对重放的恢复首包按恢复应答的次数、节点现存的票据数），按地区的 `regions[].{region, attempts, successes}`，以及 UDP 中继计数 `udp.{from_client, forwarded, forward_errors, from_upstream, to_client, to_client_errors}`。

`LinkStats` 每条链路：`link_id`、`default_route`、`connected`、`carrier`、`switches`、`probes[].{carrier, ok, handshake_ms}`、`rtt_ms`、`sent_packets`、`lost_packets`、`draining`、`egress`、`mptcp`、`fec_repairs_sent`、`fec_recovered`、`rebinds`、`routed_users`、`udp_lane_connected`、`udp_lane_carrier`、`reverse_idle`、`reverse_accepted`、`reverse_quic_idle`、`reverse_faketcp_idle`。`Link` 可带 `udp_lanes`（0 | 1）与 `reverse`。

`Stats` 与 `GetTraffic` 的计数器单调递增，请求带 `reset = true` 时读后清零。

## 4. 错误码（gRPC status）

| 码 | 何时 |
| --- | --- |
| `INVALID_ARGUMENT` | 字段格式或取值不合法（密钥长度、地址、`egress` 与承载地址组合、`RotateServerKey.grace_secs` 超过上限等） |
| `NOT_FOUND` | 未知用户 / 设备 / 链路；`SetLinkRoutes` 引用未添加的 `link_id`（整批拒绝） |
| `FAILED_PRECONDITION` | 本节点没开反向监听却添加 `reverse` 链路；`reverse` 链路的 `policy.order` 写了 `quic` / `faketcp` 而本节点没开 `--reverse-quic` / `--reverse-faketcp`；本节点不能处理回连却调用 `SetReverseDials`；`ReverseDial.faketcp` 在非 Linux 节点上；本节点没开 `--reverse-a2-listen` 却添加 `l2` 的 `reverse` 链路；本管理接口没有登记长期密钥却调用 `GetServerKeys` / `RotateServerKey` |
| `PERMISSION_DENIED` | 设备申领被拒 |
| `RESOURCE_EXHAUSTED` | 达到设备数上限 |
| `UNIMPLEMENTED` | 当前形态不提供该 RPC（见第 1 节） |

## 5. 能力名单

只列名字，取值的含义与线上形态不对外。

- 外衣：`reality`、`h2`、`bare`、`wg`
- 承载：`c1`/`tcp`、`c2`/`quic`、`c3`/`faketcp`
- 出口类别：`l1`、`l2`
- 实验开关：`multipath`、`fec`（`fec_group`）、`quic_ack_frequency`
- 运维开关：`no_rebind`、`port_hop_ms`
- 回落目标 TLS 栈预设：`openssl`、`boringssl`、`go`、`rustls`
- 握手失败反应：`close`、`alert:<名字或数字>`、`ignore`；检查时机：`header`、`body`
