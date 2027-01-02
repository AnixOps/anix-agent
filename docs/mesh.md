# 内网组网（mesh）：Agent 侧

接口约定在 Control 仓库 `docs/design/mesh-regions/agent-contract.md`；需求见本仓库
`docs/mesh-takeover-requirements.md` 与 Control 仓库 `docs/design/mesh-regions/README.md`。
组网数据面在内核（anixcore 的 mesh 模块）里，Agent 只下发配置、读状态、上报，并配合接管现有组网程序。

代称：功能统一叫「组网」，标识符 `mesh`；团队原来使用的组网程序在文档中称「现有组网程序」。
本仓库的代码、文档和提交不出现该程序的名字，也不包含其任何代码；它的进程名和服务名是部署数据，
由面板（成员 `takeover`）或部署工具（`anix-agent mesh takeover` 的参数）给出。

## 下发：配置成员 `mesh`

配置文档（`anixops.nodeconfig/v1` 与 v2）的成员 `mesh`。没有这个成员时，Agent 停止全部组网网络。

```json
{
  "mesh": {
    "networks": [{
      "id": "cn", "name": "…", "secret": "…", "secure_mode": true, "cipher": "aes-gcm",
      "address": "10.150.0.5/16", "role": "full",
      "listen": [{"transport": "tcp", "port": 11010}, {"transport": "udp", "port": 11010}],
      "peers": [{"server": "…", "port": 11010, "transport": "tcp"}],
      "subnets": {"accept": [], "advertise": []},
      "routing": {"policy": "latency", "paths": []},
      "dns": {"enabled": true, "suffix": "mesh.internal", "names": [{"name": "nas.cn", "address": "10.150.128.7"}]},
      "host_groups": [{"cidr": "10.127.0.0/24", "gateway": "<实例 ID>", "backup_gateway": "<实例 ID>"}]
    }],
    "takeover": {"process_names": [], "service_names": [], "config_paths": []}
  }
}
```

- `hold`（可选，布尔，缺省 `false`）：面板暂时无法解封某个网络密钥时用它继续下发节点的其余配置，只发给 `features` 含 `mesh_hold` 的 Agent。
  为 `true` 时 Agent 保持当前运行的网络与保留的本机旧网不变，忽略本次下发的 `networks`、`region` 与 `takeover`：不调用内核的 `ApplyMesh` / `SetMeshRegion`，不做接管检测与旧网合并，
  也不替换上一次成员（`hold` 结束后的第一个成员与实际在运行的比较：不同则应用，相同则不重复应用，不会移除网络）。没有上一次成员（如 Agent 刚启动）时同样什么都不应用，不会当作「无成员」而下发空列表。
  `hold` 开始和结束各记一条 Info 日志，期间 `mesh.status` 带 `held: true`。
  `hold` 状态只在内存里：Agent 与内核都重启后（内核已没有组网网络），若面板仍在下发 `hold`，节点在 `hold` 结束之前没有任何组网网络。面板应尽量缩短 `hold`，并在节点上报不含网络且 `held: true` 时提示管理员。
- `networks` 每项是一个地区网络，`id` 为地区代码（1–32 位小写字母、数字或 `-`），边界节点可有多项。
- Agent 只检查 `id`、`name`（成员内不可重复：内核按网络名给出静态公钥）、`secret`、`address` 和 `takeover` 的名字；
  其余字段原样交给内核，由内核校验。
- `kind`（`managed` 或 `legacy`，缺省 `managed`）与 `native_keys`（我方节点在该网络的静态公钥清单）属于内核配置的 `network` 层，
  Agent 原样放进去，不检查、不重排、不去重；`null` 视同未下发，`[]` 原样下发。`managed` 网络的 `native_keys` 缺省、为空或不含本机公钥时，
  内核只暂缓该网络（`native_keys_pending`，其他网络不受影响，静态公钥照常生成）；只有某项格式错误时内核拒绝整份配置，
  本节点全部网络都带该错误。
- 内核 `features` 没有 `mesh_native_keys` 时它不认识 `native_keys`，也就无法只接纳我方节点：Agent 不把 `managed` 网络交给它，
  该网络上报告警 `native_keys_unsupported`；`legacy` 网络照常下发，去掉 `native_keys`（只影响成员实现的判定）。内核升级后，
  Agent 在下一分钟自动补发。内核重启后的重发与首次下发走同一检查：重启后的内核（例如降级）没有 `mesh_native_keys` 时，
  `managed` 网络不再重发，同样上报 `native_keys_unsupported`。
- `kind` 既不是 `managed` 也不是 `legacy`（含大小写不同的写法）时，Agent 不把该网络交给内核（旧内核会拒绝整份配置），
  上报告警 `invalid_kind`，其他网络照常运行；该网络等面板改正后的配置。
- **发布顺序：** 带上述检查的 Agent 必须在内核列出 `mesh_native_keys` 之后发布，否则节点上全部 `managed`（地区）网络都会被扣下。
- `dns`（内网域名，R28）与 `host_groups`（宿主组，R21、R25；网关以实例 ID 指定）由面板始终下发。内核拒绝未知字段，
  所以 Agent 只把本机内核支持的节交给内核：`features` 有 `mesh_dns`（内核 0.3 起）才带 `dns`（另有 `mesh_resolver_address` 才保留其中的 `resolver_address`，否则只去掉这一项），有 `mesh_host_groups`
  （内核 0.4 起）才带 `host_groups`，有 `mesh_external_bridge`（内核 0.4 起）才带 `external_bridge`（桥接节点才有此节）；值为 `null` 视同未下发；没有 `mesh_paths`（内核 0.5 起）时把非空的 `routing.paths` 列表置为 `[]`，有则原样下发；`paths` 不是列表时一律原样下发，新旧内核同样拒绝。内核升级重启后，Agent 按新的 `features` 重新发送，补上新支持的节。
- `waypoint_relay`（布尔，节点层字段，与 `address`、`role`、`listen` 同级；Control 在每个网络条目里下发，缺省或 `false` 为关）：
  为 `true` 时 Agent 把 `node.waypoint_relay: true` 放进 `PUT /v1/mesh` 的该网络，使本节点可作为他人自定义路径的途经点。
  只在内核 `features` 列出 `mesh_paths` 且网络 `role` 不是 `access` 时才下发，否则省略该字段（内核拒绝未知字段，接入端带它会被拒绝整份配置），
  并在该网络上报告警 `paths_unsupported`（内核无 `mesh_paths` 时）。`false` 或缺省一律不下发（内核默认关）。内核重启后的重发按重新读取的 `features` 决定。
- `region_info`（地区显示信息；`null` 或 `{code, directory, border_addresses}`）与 `dns`、`host_groups` 同级，属于每个网络，Agent 原样透传，不解释其字段。只有内核 `features` 列出 `mesh_region_info` 时才放进 `PUT /v1/mesh` 的网络，否则丢弃（内核拒绝未知字段，带它会使整份配置被拒）；只有 `managed`（或未写 `kind`）的网络才带它：内核对 `legacy` 网络带非 `null` 的 `region_info` 会拒绝整份配置，所以其他 `kind` 一律丢弃，并按网络 ID 记一次 Debug 日志；值为 `null` 视同未下发。内核重启后的重发按重新读取的 `features` 决定。
- `address_allocations` 是本地区网络的限时地址分配信息，与 `region_info` 同级。Agent 仅在面板明确下发 `kind: managed` 且内核列出 `mesh_address_allocations` 时原样透传。字段缺省或为 `null` 时省略。内核重启后的重发按重新读取的能力办理，Agent 不改写有效期。
- 一个 Agent 进程里由第一个带内核的节点驱动组网（内核只运行一套网络）。

`mesh.legacy_forwarding` v1 候选须来自当前已认证的 Control 配置。Agent 只在该会话与所选的自主管理内核均明确支持 `mesh_legacy_forwarding_v1` 时，才合并转发与当前组网配置，两个网项都必须来自 Control 并与最终提交的数据一致。hold 撤回已有转发并沿用内核确认过的组网配置。Control 短时离线时继续保留内核已应用的有效转发。只有内核返回明确表示整份配置未应用的 HTTP 400 后才可恢复性重试。其他未经确认的结果阻止当前内核代次继续提交。Linux 管理员可在本机 Agent 配置的 `Cores` 中，为 `Type: anixcore` 项设置 `"MeshLegacyForwarding": true`。默认关闭。只有 Agent 启动的内核同时支持启动配置和管理接口时，Agent 才在建立或重连 Control 会话时声明此能力。配置快照可保留原字段，从缓存启动时不恢复转发。受管目的网关可通过 `managed_gateways` 绑定到桥接节点所在受管网络的登记公钥。跨仓库样例见 [配对契约](../contracts/agent/v1/mesh-legacy-forwarding.json)和[受管网关契约](../contracts/agent/v1/r30-managed-gateways-v1.json)。

## 内核接口（需内核提供）

内核在 `GET /v1/status` 的 `features` 里列出 `mesh` 时，Agent 才下发组网；否则每个网络上报
`running: false` 与告警 `unsupported`，配置照常应用，不判为失败。内核更新后 Agent 在下一分钟自动重试。

| 方法与路径 | 请求 | 应答 |
|---|---|---|
| `PUT /v1/mesh` | `{"networks": [MeshConfig], "region": {…}}`，`[]` 停止全部；`region` 只在内核列出 `mesh_region_probe` 时发送 | 与 `GET` 相同 |
| `GET /v1/mesh` | | `{"instance_id": "…", "static_keys": [{"network", "static_key"}], "networks": [MeshNetworkStatus], "region_requests": [MeshRegionRequest], "region_probe": null 或 {…}}` |
| `DELETE /v1/mesh/region_requests/{id}` | | 删除一条已转交的申请；不存在时 404，Agent 视同成功 |

`MeshConfig` 是内核 `"type": "mesh"` 的分层配置（`config_version` 1）：`network{name, secret, secure_mode, cipher, kind, native_keys}`、
`node{address, address_v6, role, listen}`、`peers`、`subnets`、`routing`，内核支持时另有 `dns`、`host_groups`（原样取自面板），
另加 `tag`（`mesh-<id>`）。内核重启后 Agent 重新发送最后一次的网络。

`features` 中与组网有关的名字：

| feature | 含义 | 自哪个内核版本 |
|---|---|---|
| `mesh` | 有 `/v1/mesh` | 0.3 |
| `mesh_dns` | 网络配置接受 `dns` | 0.3 |
| `mesh_resolver_address` | `dns` 节接受 `resolver_address`（固定解析地址） | 0.4 |
| `mesh_host_groups` | 网络配置接受 `host_groups` | 0.4 |
| `mesh_external_bridge` | 网络配置接受 `external_bridge`（外部网络桥接，R36），`GET /v1/mesh` 的网络带 `externalBridge`（摘要） | 0.4 |
| `mesh_paths` | 网络配置的 `routing.paths`（自定义路径）由内核应用，`GET /v1/mesh` 的网络带 `paths[]`（路径状态，Agent 原样透传） | 0.5 |
| `mesh_region_requests` | `GET /v1/mesh` 带 `region_requests`，并有 `DELETE /v1/mesh/region_requests/{id}` | 0.4 |
| `mesh_region_probe` | `PUT /v1/mesh` 接受顶层 `region`，`GET /v1/mesh` 带 `region_probe` | 0.4 |
| `mesh_region_request_state` | 网络配置接受 `region_request`（本机迁区申请的状态，面板只在本机所在区域网络下发）；申请待批时内核不给迁区建议 | 0.4 |
| `mesh_region_info` | 网络配置接受 `region_info`（地区显示信息，只用于显示，不改变路由与访问控制） | 0.4（规划中） |
| `mesh_native_keys` | 网络配置的 `network` 层接受 `native_keys`，`GET /v1/mesh` 带 `static_keys` | 0.3 |

`region` 取自面板配置 `mesh` 成员中与 `networks` 同级的 `region`，Agent 原样放进 `PUT /v1/mesh` 的顶层（内核重启后的重发同样），不解释其字段，
只检查它是 JSON 对象或 `null`，其他值丢弃并记一条告警日志；内核未列出 `mesh_region_probe` 时不发送。`region_probe` 原样（`null` 或对象）放进 `mesh.status` 载荷的顶层
`region_probe`；内核未列出该 feature 或读取失败时不带这个键。`region_requests[]` 中带 `"withdraw": true` 的记录，Agent 以载荷 `{"withdraw": true}` 作为
`mesh.region_request` 上报（不带 `region`、`reason`），之后与普通申请一样删除。

面板以自动选区加入、尚无区域的节点，`mesh` 只有空的 `networks` 和 `current` 为 `null` 的 `region`。Agent 仍把 `region` 交给内核测量；内核列出 `mesh_region_probe` 且 `region_probe` 已有一轮结果时，Agent 上报只含 `region_probe`（`networks` 为空）的 `mesh.status`，面板据此选区并下发网络。这类节点不发送迁区申请。

`instance_id` 是本机的组网实例 ID，即组网状态快照的 `self.id`（首次启动生成，重启与升级不变），1–64 位字母、数字或 `-`，首字符须为字母或数字；
不合规时 Agent 按未给出处理。网络暂缓启动（`takeover_pending`）时内核也应给出。

`static_keys` 是本机各安全模式网络的静态公钥，`network` 为该网络的 `network.name`，`static_key` 为 32 字节 X25519 公钥的标准 base64
（带填充，44 个字符）。不合规的项 Agent 丢弃。内核在保存网络配置时生成该网络的静态密钥，所以只有内核已收到的网络才有公钥。

`MeshRegionRequest`：`id`（1–64 位字母、数字或 `-`，首字符须为字母或数字，内核生成，用于删除）、`network`（发起申请的网络的 `network.name`）、`region`（目标地区代码）、
`reason`（可省略）。节点所有者在本机执行内核命令 `mesh_request_region`（R24）时由内核记下，一直保留到 Agent 删除。

`MeshNetworkStatus`：`tag`、`running`、`error`、`address`、`forward_secrecy`、`peers[{address, subnets, via, hops, latency_ms, forward_secrecy}]`、
`rejected_advertisements`、`overlaps`、`alerts[{code, address, peer, detail}]`、`failure{code, detail}`。告警码 `address_conflict`、
`address_unmanaged`（R29）和 `start_refused`（R12：端口占用、虚拟网卡或路由冲突、同一身份已在线）由内核给出。`failure` 是内核暂缓或
未能启动该网络的原因（与状态快照的 `network.failure` 同一取值，例如 `native_keys_pending`，`detail` 为 `empty` 或 `self_missing`），
Agent 把它转成同码的告警上报，不上报 `failure` 本身。

## 上报：`mesh.status`

会话协商了能力 `mesh` v1 与 `package-reports.v1` 时，Agent 每次应用后和每 60 秒发送一次 PackageReport：
`plugin_id` `mesh`，`kind` `mesh.status`，`version` `v1`。

```json
{
  "instance_id": "2f6d7c1e-0b8a-4c55-9e0e-6a1f3b9d2c10",
  "networks": [{"id": "cn", "running": true, "address": "10.150.0.5/16", "forward_secrecy": true,
    "peers": [{"address": "10.150.0.1", "subnets": [], "via": ["10.150.0.3"], "hops": 1, "latency_ms": 12, "forward_secrecy": true}],
    "rejected_advertisements": 0, "alerts": []}],
  "takeover": {"found": true, "stopped": ["old.service"], "error": ""}
}
```

顶层 `platform` 是节点的操作系统，取 Go 的 `runtime.GOOS`（`linux`、`windows`、`darwin` 等），由 Agent 自己填写，内核给出的值不会覆盖它；面板据此判断哪些节点可以桥接旧网。

顶层 `kernel_features` 是本机内核的组网能力名单（字符串数组，没有时省略）：取自内核 `GET /v1/status` 的 `features` 中的 `mesh` 与 `mesh_*`，名字原样给出，去重后排序，最多 64 项、每项最多 64 字节（更长的项丢弃）；它与下面的 `features` 分开，内核的能力从不并入 `features`。内核每次重新读取 `features`（启动、重启）时一并刷新，不另设轮询；面板据此判断内核是否支持 `mesh_region_info` 等。

顶层 `features` 是 Agent 的能力名单（字符串数组，没有能力时省略）；目前有 `mesh_legacy_keep`（仅 Linux：Agent 保留本机旧网并撤下面板不再下发的旧网，见「保留本机旧网」）和 `mesh_hold`（所有平台：Agent 认成员的 `hold`）。该名单由 Agent 自己填写，等待分配的上报也带它；`mesh_hold` 在所有上报 `mesh.status` 的平台上都有，`mesh_legacy_keep` 仅在 Agent 保留本机旧网时有。

顶层 `held: true`（为假时省略）表示 Agent 正在执行面板的 `hold`，网络仍按内核的实际状态上报。
在 Linux 上（`mesh_legacy_keep`），面板要先看到 `platform` 与 `features` 才会下发，所以 Agent 总是上报 `mesh.status`，不论节点有没有成员 `mesh`、成员里有没有网络、内核有没有组网能力、等待分配时有没有延迟数据：
没有网络时 `networks` 是空列表，也不带区域请求（内核继续保留它们），内核没有组网能力时只报 `platform`、`features` 与空的 `networks`，不声称任何网络。非 Linux 的节点没有成员或没有网络时仍不上报（Control 以 `not_assigned` 拒绝）。

Agent 自己给出的告警码：`unsupported`（内核没有组网）、`takeover_pending`（现有组网程序仍在运行，网络暂缓启动）、
`native_keys_unsupported`（内核不认识 `native_keys`，`managed` 网络暂不下发）、`invalid_kind`（网络 `kind` 未知，暂不下发）、`external_bridge_unsupported`（内核未列出 `mesh_external_bridge`，网络照常运行但不带 `external_bridge`）、`external_bridge_downgrade_residue`（仅 Linux。列出 `mesh_external_bridge` 的内核曾报告本节点在该网络上已应用桥接（`externalBridge` 为对象），而现在的内核没有这项能力，不会清除新内核留下的桥接规则。带这个告警的网络不再报 `external_bridge_unsupported`，也不报 `"externalBridge": null`，而是不带该键（表示未知），面板因此继续保留为桥接所做的保留。请先清除规则，或在降级前让新内核正常退出，然后删除 `/var/lib/anixops-agent/mesh/bridged.json`（Agent 自己的状态目录）。具备这项能力的内核对该网络报告 `null` 后，告警自动消失）。`paths_unsupported`（内核未列出 `mesh_paths`，网络照常运行但不应用自定义路径，`routing.paths` 下发为 `[]`）。`legacy_network_unmanaged`（仅 Linux。该网络是 Agent 从本机独立安装器配置里保留下来的旧网，面板没有下发；或面板网络与保留的旧网同名、同 `id`，面板项不下发；本机配置不可用时，所有面板网络都带这个告警，`detail` 按原因固定，`reason` 为 `config_permission`、`config_invalid`、`config_io`、`name_taken`、`kept` 或 `kernel_refused`，保留项的 `networks[].name` 为旧网名称。见「保留本机旧网」）。内核暂缓网络的原因（如 `native_keys_pending`）也作为告警上报。内核在任一网络上（或在节点级告警里）报告 `external_bridge_lock_held`（同一主机上另有进程持有桥接锁，可能是卡住的旧实例，其规则仍在生效）或 `external_bridge_cleanup_failed`（内核启动时的桥接清理失败，此前的规则可能仍在生效，同时内核不再列出 `mesh_external_bridge`）时，所有网络都不报 `"externalBridge": null`，也不加 `external_bridge_unsupported`，而是不带该键，表示未知；两个告警的处理完全相同，内核自己给出的 `null` 也同样丢弃。

- 内核 0.4 起，本机在某网络上担任宿主组网关或备用网关时，内核 `GET /v1/mesh` 的该网络带 `hostGroups[]`（每项 `cidr`、`role`、`advertising`、`withheld`）：Agent 不解释，原样透传到 `mesh.status` 的 `networks[].hostGroups`；内核没有给出（本机不担任任何组的网关）时整个键省略。
- 运行外部网络桥接的网络带 `externalBridge`（`{allowDigest, routesDigest, allowCount, appliedAt}`）：内核 `GET /v1/mesh` 中该网络
  已生效桥接配置的摘要，Agent 原样转述，不改写、不校验；面板对自己下发的名单按同一算法计算，相等即视为已应用。三种状态：摘要；
  内核明确给出 `null`（该网络没有运行桥接）时原样上报 `null`；Agent 不知道内核当前桥接时（网络被扣下、下发失败、等待接管、读不到内核、
  内核未给出该键）不带该键。面板只把显式 `null` 当作「无桥接」，缺省不能据此释放地址。
- 每个网络带 `static_key`：本机在该网络的静态公钥，按网络名取自内核 `GET /v1/mesh` 的 `static_keys`；面板只采信 Agent 通道的值，
  汇总为各网络的 `native_keys`。旧模式网络、内核读取失败时没有该字段，面板不应把缺省当作移除。
- 公钥由内核在收到网络配置时生成，所以首次接管时（现有组网程序仍在运行，网络从未交给内核）还没有公钥。顺序是：接管完成后 Agent
  把网络交给内核；面板尚未列入本机公钥，内核按 `native_keys_pending` 暂缓该网络并生成公钥；Agent 随即上报公钥（告警
  `native_keys_pending`）；面板推送含本机公钥的清单，内核自动启动该网络。内核已收到过该网络、之后现有程序又运行起来时，
  暂缓期间照常上报公钥。这一顺序依赖内核按网络暂缓而不是拒绝整份配置（AnixOps-core #326）。
- `instance_id` 取自内核 `GET /v1/mesh`；内核没有组网或未给出合规值时省略。面板据此确定宿主组网关，未上报前不下发以该节点为网关的宿主组。
- 节点不在任何地区（配置没有成员 `mesh`，或成员没有网络）时不上报：面板会按 `not_assigned` 拒绝。
- 状态里 `peers[].address` 由面板用来刷新设备地址的最近使用时间（R29），Agent 照内核原样上报。

## 原生协议 `native`

接口以 anix-control `docs/design/mesh-regions/agent-contract.md` 第 7 节为准。Agent 只在两端之间转交，不解析证书、请求与网络图，也不接触私钥。

- 会话协商 `mesh-native.v1`；`mesh.status` 的 `features` 列出 `mesh_native`，内核能力 `mesh_native_protocol_v1` 经 `kernel_features` 转报。
- 受管网络项的 `native` 节只交给列出该能力的内核；其他内核得到的配置不变。例外：`state` 为 `active` 而内核未列出能力时，该网络不交给内核，告警 `native_unsupported`。
- `preparing` 与 `active` 的网络：Agent 经 `AgentMeshNative` 取入网参数、提交内核生成的请求、取证书交给内核；首次见到一张证书时起，到其到期时间过半时续签（时间记录在状态目录 `mesh/native.json`）。
- 网络图：订阅新图提示，另每 10 分钟（±20%）读一次头；每 10 秒向内核询问所缺内容，按需取清单与页（内核重启后据此补交），失败退避。
- `mesh.status` 网络项带内核的 `native`；Control 拒绝签发时 `failure.code` 为 `certificate_refused`，`detail` 为 Control 的错误码。与 `native.failure.code` 同名的告警不重复列出。

## 上报：`mesh.region_request`

每次发出 `mesh.status` 后，Agent 把内核保留的地区申请逐条发送为 PackageReport：`plugin_id` `mesh`，`kind` `mesh.region_request`，
`version` `v1`，协商规则与 `mesh.status` 相同。

```json
{"region": "eu", "reason": "节点已迁至法兰克福"}
```

- 发出后 Agent 从内核删除该申请。面板不回执：它记为成员申请，批准后经配置推送生效，拒绝时配置不变。
- `region` 不是地区代码（1–32 位小写字母、数字或 `-`）的申请面板永远不会接受，Agent 不发送，直接删除并记日志。
  `reason` 去掉首尾空白与无效 UTF-8，超过 500 个字符时截断。
- 会话不可用或节点不在任何地区时申请留在内核，下一次上报（至多一分钟）再发送。

## 接管现有组网程序（R12）

Agent 以非特权用户运行，所以只负责检测，停止与恢复由 root 执行：

1. Agent 按成员 `takeover` 检测：`systemctl is-active` 查服务，`/proc/<pid>/comm` 查进程名。
   仍在运行时不启动网络（避免两个节点占用同一地址），上报 `takeover_pending`，每分钟复查。
2. 部署工具以 root 运行 `anix-agent mesh takeover --service <名字> --process <名字>`：
   先停开机自启（`systemctl disable`），再停服务，再按进程名结束进程（SIGTERM，5 秒后 SIGKILL）。
   文件与配置不删除。停掉的服务记录在 `/var/lib/<安装名>-mesh/takeover.json`（root 所有）。
   名字只取命令行参数，不读 Agent 用户可写的文件，因此 Agent 被攻破也不能借它停掉别的服务。
3. Agent 下一次复查发现已停，启动网络。

回滚：先在面板把节点移出组网（成员消失，Agent 停止网络），再以 root 运行 `anix-agent mesh restore`：
按记录恢复开机自启并启动服务，然后删除记录。手动启动的进程不会自动恢复。

## 保留本机旧网

由我方独立安装器接管过的节点，本机配置里有一个 `kind` 为 `legacy` 的旧网。节点改由 Agent 管理时，Agent 不会默默丢掉它（仅 Linux）：

1. 来源是 `/etc/anixops-mesh/mesh.json`，即内核的单网络分层配置（`config_version` 为 1，上限 1 MiB）。安装器写出的文件没有 `type`、`tag`；
   出现时 `type` 只能是 `mesh`，两者读入后都去掉。只有 `network.kind` 明确为 `legacy` 的网络被保留，且 `network.name`、`network.secret`、`node.address`
   必须是非空字符串。`native_keys` 与 `region_request` 不取，其余部分（`node.hostname`、`mtu`、`relay`、`listen`、`peers`、`subnets`、`routing` 等）按分层原文保留，
   下发时原样交给内核，只补上标签。文件不存在则无事可保留，也不写记录。
2. 该目录与文件属 root（0700 / 0600），以非特权用户运行的 Agent 读不了。所以由 root 一侧读取：`anix-agent mesh takeover` 在停掉任何程序**之前**读源文件，
   写出 `/var/lib/anixops-agent/mesh/legacy-kept.json`（0600，目录 0700），并把记录及其目录交给状态目录的属主，Agent 只读这个记录，不读 `/etc`。
   源文件读不出来或格式不对时，接管直接拒绝，什么都不停；先修好文件再运行。以 root 运行的 Agent 在没有记录时自己读一次，效果相同。记录已存在时再次运行 `mesh takeover` 会重新把记录及其目录交给状态目录的属主（修复属主为 root 的记录）；
   目录是符号链接或不是目录时拒绝写入；记录本身不是普通文件、是符号链接或有多个硬链接时也拒绝（读取与修复属主都一样，记录按无效处理）。
3. 记录是 `{"version":1,"networks":[{"id","name","config"}],"retired":[],"delivered":[]}`（后两项可省略，见第 11 条），**含网络密钥**，只在本机，不上报面板，也不出现在日志和状态里。`id` 在第一次保留时分配：
   取 `legacy-local`，面板已有同名 `id` 的网络时依次取 `legacy-local-2`、`legacy-local-3`……；写入记录后只在面板网络占用它时改名（见第 6 条）。`id` 须为 2 到 16 位小写字母、数字或 `-`，
   以字母开头、不以 `-` 结尾；记录版本不是 1、条目不合法或重复都算记录无效。记录文件存在即表示已读过，之后不再读源文件；列表为空时文件也保留。
4. 每次下发时，Agent 把面板的网络和记录里的网络合并后一起交给内核，不改动面板成员本身。保留的网络在状态里照常上报，并带告警 `legacy_network_unmanaged`，
   `detail` 只有旧网名称，没有其他文字，也不含密钥（含义由 `reason` 为 `kept` 表达）。
5. 面板之后下发同名（`name`）的网络时：只有面板项 `kind` 为 `legacy` 且内核可以运行（没有被暂缓）才取代本机项。取代期间本机项不下发（同名不能并存），但留在记录里；
   等内核状态里面板那一项 `running` 为真，才把本机项从记录中删除，告警随之消失。`running` 只表示内核已启动该网络，**不证明面板里的网络名、密钥正确**：
   面板的密钥录错时，实例照样 `running`，只是没有成员，这时记录里的本机项已经删除，节点就离开了旧网。所以录入前先在面板核对成员关系；
   需要回退时，按顺序：先在面板修正或撤下同名的面板项（否则本机项一加回，面板项仍是 `running`，会再次取代并删除它）；
   然后删除记录，以 root 运行 `anix-agent mesh takeover`，从 `/etc/anixops-mesh/mesh.json` 重新读取并写出记录（源文件须还在）；最后重启 Agent。
   源文件已不在时，只能把原条目手工加回记录的 `networks`（条目含密钥，须自己有副本）并重启 Agent，同样要先处理面板项。
6. 同名但面板项不是 `legacy`（`managed`、未指定或未知 `kind`）或被暂缓时，保留项继续下发，面板项不交给内核，其状态带告警 `legacy_network_unmanaged`，
   `detail` 为 `a local legacy network has this name; the panel's network is not applied`。保留项的 `id` 只在本机使用：面板网络占用它时，保留项让路，
   按 `legacy-local`、`legacy-local-2`……中第一个不被面板网络、记录内其他保留项和本轮已分配的 `id` 占用的 `id` 改名一次（同一轮里两个保留项不会得到同一个 `id`）并写回记录（其内核实例因标签变化重启一次），面板网络照常下发。
   `anix-agent mesh takeover` 不知道面板的 `id`，只写首选 `id`，冲突由 Agent 在合并时处理。
7. 本机配置不可用时**不再暂缓**面板的网络：Agent 只下发面板的网络，并给每个面板网络加告警 `legacy_network_unmanaged`，不写记录，每分钟重试一次
   （修好文件或以 root 运行接管后即被保留）；同一错误只记一次警告日志。`detail` 按原因固定为：
   - 权限不足：`the local legacy configuration cannot be read by the Agent; run anix-agent mesh takeover as root`
   - 格式或内容无效（含记录文件损坏）：`the local legacy configuration is invalid; the legacy network is not kept`
   - 其他读取错误：`the local legacy configuration could not be read; retrying`
8. 内核拒绝含保留项的合并结果时，内核原文只写本地日志，Agent 立即去掉保留项、只重新下发面板的网络：成功则面板网络照常运行，保留项的状态带告警
   `legacy_network_unmanaged`，`detail` 为 `the kernel refused the kept local legacy network; it is not applied`，并每分钟重试一次（修好记录后自动带上保留项）；
   同名的面板项（原本因保留项而不下发）此时随面板网络一起重新下发，不再带同名告警。同一状态的降级警告日志只记一次，状态变化才再记。
   第二次也失败时，状态里的错误是固定文案 `the kernel refused the mesh configuration; see the Agent log`。
9. 告警 `legacy_network_unmanaged` 的 `alerts[].reason` 是机器可读的子代码（只有这个告警带 `reason`，其他告警没有）：
   `config_permission`（权限不足）、`config_invalid`（格式或内容无效）、`config_io`（其他读取错误）、`name_taken`（同名保留项使面板项不下发）、
   `kept`（保留项本身）、`kernel_refused`（内核拒绝保留项）、`port_conflict`（面板网络与保留项监听同一协议、同一端口且地址重叠，面板项不下发，见下）。保留项在 `networks[]` 里另带 `name`（旧网名称，不含密钥）；面板网络没有 `name`，内核自己给出的 `name` 也不会上报。
9a. 端口冲突：保留项与面板网络可能监听同一端口（内核默认 11010），内核会让后启动的那个失败。合并时 Agent 按各网络的 `node.listen`（保留项取分层配置的 `node.listen`，面板网络取 `listen`）算出监听端点：
   条目只认对象 `{"transport": "tcp"|"udp", "port": N, "address": "<ip>"}`（与内核 `ListenConfig` 一致），其他形式（如 URL 字符串）视为不可读并跳过；缺 `transport` 视为 tcp（不含 udp），缺 `port` 取默认端口 11010，端口为 0 内核会拒绝，视为不可读并跳过；缺 `address` 是通配地址，显式的 `0.0.0.0`、`::` 也按通配处理。
   没有 `listen` 列表或列表为空的网络不监听，不算冲突。协议和端口相同、且地址重叠（有通配，或同一个 IP）才算冲突；tcp 与 udp 同端口、或互不重叠的具体 IP 不冲突。
   冲突时保留项继续运行，面板网络不交给内核，状态带告警 `legacy_network_unmanaged`、`reason` 为 `port_conflict`，`detail` 只写端口（不含密钥），告警挂在被暂缓的面板网络 `id` 上；日志只在冲突集合变化时记一次。
   之后的下发把端口改掉（例如改为 11012）即不再冲突，该网络随那次下发自动启动。只在面板网络与保留项之间检查；面板网络之间的冲突不处理。
9. 安装器（`anixops-mesh.service`，进程 `anixops-mesh`）已安装时（`/etc/systemd/system/anixops-mesh.service` 或 `/etc/init.d/anixops-mesh` 存在），
   它的服务和进程自动并入接管名单：Agent 不论面板是否配置 `takeover` 都会检测它，仍在运行时按 `takeover_pending` 暂不下发，不会与它同时占用同一地址；
   `anix-agent mesh takeover` 也会自动停掉它并在输出中说明。停止仍只由 root 执行。
10. 要重新读取源文件：删除 `legacy-kept.json`（Agent 或下一次 `mesh takeover` 会重读）。要让节点有意离开这个旧网：编辑记录，删掉对应条目
    （文件保留，`networks` 为空列表），然后重启 Agent。
11. 旧网撤下：面板曾下发的 `kind` 为 `legacy` 的网络之后不再下发时，Agent 把它的名称写入记录的 `retired`（名称列表，去重、排序，至多 64 个；没有记录时先建一个 `networks` 为空的记录）。
    「曾下发」取自 Agent 内存里上一次应用的面板旧网名称，并持久化在记录的 `delivered`（只存名称，集合变化时更新），所以下发与撤下之间重启也照样撤下；取代了保留项的面板旧网同样算已下发。只有 `kind` 为 `legacy` 的面板网络计入。
    `retired` 里的名称：合并时不再保留同名项（记录里有也不下发），`mesh takeover` 与 Agent 读取源文件时同样不保留该名称的源网络，因此安装器留下的本机副本不会在之后的接管里被并回。
    面板之后再次下发同名网络时，该名称从 `retired` 移除（重新进入下发集合）。Agent 从不删除、改写源文件 `/etc/anixops-mesh/mesh.json`（无论是否以 root 运行）：撤下只记录名称，并对每个新撤下的名称记一次日志（Info），说明面板不再下发该旧网、安装器的本机副本仍在并被忽略。
    是否下线并删除该文件由运维人员确认后手动处理（面板漏发、解密失败被跳过、改名、改 kind、从备份恢复数据库等都可能让名称暂时消失，所以不自动删除）。
    要撤销撤下：编辑记录，从 `retired` 里删掉该名称并重启 Agent；记录里的保留项或源文件仍在，才会再被保留。
12. 面板没有为节点下发组网成员时，Agent 不读本机配置，也不下发保留的网络；面板成员没有网络时，保留的网络照常下发，但面板不接收这类节点的上报，因此不上报。

## 后续（不在本版）

- 配置自动导入与导入报告（R13、R15）：需要先由另一方写出现有程序配置格式的说明，再照说明实现（净室）。
- 无 Agent 机器的安装命令与只读上报（R31、R32、R35）。
- 内核尚未提供 `/v1/mesh` 的 `instance_id`、`region_requests` 与 `mesh_*` 细分 feature；在此之前 Agent 不上报实例 ID、
  不下发 `dns` 与 `host_groups`、不转交地区申请，其余照常。
- 由安装脚本提供 root 的接管单元，免去部署工具手动执行第 2 步。
