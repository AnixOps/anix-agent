package node

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	agentapi "github.com/AnixOps/anix-agent/v5/api/agent"
	"github.com/AnixOps/anix-agent/v5/api/agent/state"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/conf"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	"github.com/AnixOps/anix-agent/v5/diagnostic"
	"github.com/AnixOps/anix-agent/v5/forward"
	"github.com/AnixOps/anix-agent/v5/plugin"
	"github.com/AnixOps/anix-agent/v5/reachprobe"
	"github.com/AnixOps/anix-agent/v5/realityprobe"
	"github.com/AnixOps/anix-agent/v5/upgrade"
	agentcontrol "github.com/AnixOps/anix-control/sdk/agentcontrol"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
	log "github.com/sirupsen/logrus"
)

// newAgentControlClientForSupervisor binds the control stream to the
// node-scoped Supervisor. The pointer is kept in
// the controller's operation handler as well, so a duplicate configuration
// for another node can never route plugin operations through a shared runtime.
func newAgentControlClientForSupervisor(apiConfig *conf.ApiConfig, controller *Controller, core vCore.Core, supervisor *plugin.Supervisor, dataPlane *nodeDataPlane) (*agentapi.Client, error) {
	if controller == nil {
		return nil, fmt.Errorf("agent control node configuration is missing")
	}
	if controller.pluginSupervisor != supervisor {
		return nil, fmt.Errorf("agent control Supervisor does not match controller node scope")
	}
	if apiConfig == nil || controller == nil {
		return nil, fmt.Errorf("agent control node configuration is missing")
	}
	nodeID := controller.nodeID
	if nodeID <= 0 {
		return nil, fmt.Errorf("agent control requires the node ID")
	}
	target, useTLS, serverName, err := resolveAgentControlTarget(apiConfig)
	if err != nil {
		return nil, err
	}

	if !useTLS {
		// The client certificate is the only credential (an enrollment
		// credential, then the enrolled identity), and it needs TLS.
		return nil, fmt.Errorf("agent control needs TLS (GRPCUseTLS or an https ApiHost): the agent identity is the node's only credential")
	}
	owner := "proxy-" + strconv.Itoa(nodeID)
	route, err := newControlRoute(owner, apiConfig, target, serverName)
	if err != nil {
		return nil, err
	}
	identity, err := agentControlIdentity(apiConfig)
	if err != nil {
		return nil, err
	}
	if dataPlane == nil {
		return nil, fmt.Errorf("agent control node %d has no data plane", nodeID)
	}
	dataPlaneConfig, err := agentControlDataPlane(apiConfig, nodeID, target, dataPlane)
	if err != nil {
		return nil, err
	}

	// Control-pushed upgrades (upgrade.v1): listed only when the
	// privileged updater is installed.
	controller.upgrader = agentUpgrader()
	if controller.upgrader != nil {
		// newControlRoute set the upgrade route.
		dataPlaneConfig.Upgrade = controller.upgrader.Available(context.Background())
	}

	capabilities := agentCapabilities(core, supervisor != nil)
	controller.diagnostics = proxyNodeDiagnostics(dataPlane.forward)
	capabilities = append(capabilities, forward.DiagnosticCapabilities(capabilities)...)
	// The proxy node probes Reality targets from its own network.
	capabilities = append(capabilities, &agentv1pb.Capability{Name: realityprobe.Capability, Version: agentcontrol.CapabilityVersionV1})
	// It also tells Control whether other nodes answer from its network.
	capabilities = append(capabilities, &agentv1pb.Capability{Name: reachprobe.Capability, Version: agentcontrol.CapabilityVersionV1})

	hostname, _ := os.Hostname()
	keepaliveTime := time.Duration(apiConfig.GRPCKeepalive) * time.Second
	client, err := agentapi.NewClient(agentapi.Config{
		Target:        target,
		NodeID:        nodeID,
		UseTLS:        useTLS,
		ServerName:    serverName,
		RelaySwitch:   route.dial,
		Identity:      identity,
		AgentVersion:  panel.Version,
		InstanceID:    agentapi.InstanceID(hostname, strconv.Itoa(nodeID)),
		Capabilities:  capabilities,
		Labels:        helloLabels(core.Type(), apiConfig.NodeType, installedKernel()),
		KeepaliveTime: keepaliveTime,
		RootCAs:       agentControlRootCAs,
		Handler:       agentapi.OperationHandlerFunc(controller.handleAgentOperation),
		Admit:         controller.admitAgentOperation,
		MetricsProvider: func(ctx context.Context) (map[string]float64, error) {
			return agentMetrics(ctx, core, supervisor)
		},
		PluginObservationsProvider: func(ctx context.Context) ([]*agentv1pb.PluginObservedState, error) {
			if supervisor == nil {
				return nil, nil
			}
			return supervisor.PluginObservations(ctx)
		},
		DataPlane: dataPlaneConfig,
	})
	if err != nil {
		return nil, err
	}
	dataPlane.client = client
	dataPlane.route = route
	route.attach(client)
	if dataPlane.forward != nil {
		attachForward(dataPlane.forward, client)
	}
	if dataPlane.network != nil {
		dataPlane.network.attach(client)
	}
	if dataPlane.mesh != nil {
		dataPlane.mesh.attach(client)
	}
	controller.agentClient = client
	return client, nil
}

// mainlandBlockedMetric is the heartbeat metric of the connections the
// exit policy refused to mainland-China addresses since the previous
// heartbeat.
const mainlandBlockedMetric = "agent_dataplane_mainland_blocked"

// agentMetrics are the heartbeat's metrics: the plugins' telemetry and the
// connections the exit policy refused since the previous heartbeat.
func agentMetrics(ctx context.Context, core vCore.Core, supervisor *plugin.Supervisor) (map[string]float64, error) {
	var metrics map[string]float64
	if supervisor != nil {
		telemetry, err := supervisor.TelemetryMetrics(ctx)
		if err != nil {
			return nil, err
		}
		metrics = telemetry
	}
	counter, ok := core.(vCore.MainlandCounter)
	if !ok {
		return metrics, nil
	}
	blocked, err := counter.MainlandBlocked(ctx)
	if err != nil {
		log.WithError(err).Warn("Could not read the connections refused to mainland-China destinations")
	}
	if blocked > 0 {
		if metrics == nil {
			metrics = map[string]float64{}
		}
		metrics[mainlandBlockedMetric] = float64(blocked)
	}
	return metrics, nil
}

// proxyNodeDiagnostics is a proxy node's agent.diagnostic executor: the
// generic tasks on the Agent's own unit, the Reality target and
// reachability probes, and, when the node forwards with component,
// Control's forward checks.
func proxyNodeDiagnostics(component *forward.Component) *diagnostic.Executor {
	executor := &diagnostic.Executor{Units: map[string]string{}}
	if component != nil {
		executor = forward.NodeDiagnostics(component)
	}
	for service, unit := range diagnostic.AgentUnits() {
		executor.Units[service] = unit
	}
	executor.Self = diagnostic.AgentService
	executor.Reality = &realityprobe.Prober{}
	executor.Reach = &reachprobe.Prober{}
	return executor
}

// agentControlDataPlane is the stream's data-plane configuration (AG-3):
// the node's state directory and the appliers of dataPlane.
func agentControlDataPlane(apiConfig *conf.ApiConfig, nodeID int, target string, dataPlane *nodeDataPlane) (*agentapi.DataPlaneConfig, error) {
	settings := apiConfig.AgentStream
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	store, err := state.Open(settings.Dir(), agentcontrol.AgentNode{Kind: agentcontrol.NodeKindProxy, ID: uint32(nodeID)}) // #nosec G115 -- node IDs are uint32 on the wire.
	if err != nil {
		return nil, err
	}
	config := &agentapi.DataPlaneConfig{
		State: store, Control: target, Config: dataPlane, Users: dataPlane, Alive: dataPlane, PendingGrace: streamPendingGrace,
		Reports: &agentapi.ReportsConfig{
			TrafficMaxBytes: settings.SpoolBytes(), LogsMaxBytes: settings.LogSpoolBytes(), MaxAge: settings.SpoolMaxAge(),
			Status: dataPlane.nodeStatus,
			// Each user's traffic by destination: Control records it
			// only while an administrator has it on.
			Destinations: true,
		},
	}
	if dataPlane.forward != nil {
		// The stream carries the node's forwarding (forward.v1), and the
		// controller runs Control's forward checks (diag.v1).
		config.Forward = dataPlane.forward
		config.Diagnostics = true
	}
	if dataPlane.network != nil {
		// The stream carries the device's network plan (network.v1).
		config.Network = dataPlane.network
	}
	if dataPlane.mesh != nil {
		// The stream carries the mesh status; the networks ride in
		// config.v1.
		config.Mesh = dataPlane.mesh
		if forwarding, ok := dataPlane.mesh.core.(vCore.MeshForwardingAdvertiser); ok {
			config.MeshForwardingSupported = forwarding.MeshForwardingSupported
		}
	}
	if supervisor := dataPlane.supervisor(); supervisor != nil {
		// The plugin supervisor's maintenance outbox (maintenance.v1) and
		// its release downloads (artifacts.v1) ride the stream.
		config.PackageReports = &agentapi.PackageReportsConfig{Collect: supervisor.PackageReports}
		if store := supervisor.MaintenanceStore(); store != nil {
			config.Maintenance = &agentapi.MaintenanceConfig{Outbox: maintenanceOutbox{store: store}, Interval: streamMaintenanceInterval}
		}
		config.Artifacts = true
	}
	return config, nil
}

// agentControlRelays answers the region relays list of node identity
// owner (its route, controlRoute; anix-control docs/design/region-relay),
// nil without any. Every node identity of the process with the same list
// shares one dialer, so the relays are measured once and a failed relay is
// passed over by all; a list no identity uses any more is dropped.
func agentControlRelays(owner string, list []string) (*agentapi.Relays, error) {
	key := strings.Join(list, ",")
	if strings.TrimSpace(key) == "" {
		key = ""
	}
	relaysMu.Lock()
	defer relaysMu.Unlock()
	if previous, ok := relaysOwners[owner]; ok && previous != key {
		delete(relaysOwners, owner)
		if !relaysListInUse(previous) {
			delete(relaysByList, previous)
		}
	}
	if key == "" {
		return nil, nil
	}
	relays, ok := relaysByList[key]
	if !ok {
		var err error
		if relays, err = agentapi.NewRelays(list); err != nil {
			return nil, fmt.Errorf("GRPCRelays: %w", err)
		}
		if relays == nil {
			return nil, nil
		}
		relaysByList[key] = relays
	}
	relaysOwners[owner] = key
	return relays, nil
}

// releaseRelayOwner forgets node identity owner's relay list and upgrade
// route, when the identity stops (it may not come back after a reload).
func releaseRelayOwner(owner string) {
	relaysMu.Lock()
	if previous, ok := relaysOwners[owner]; ok {
		delete(relaysOwners, owner)
		if !relaysListInUse(previous) {
			delete(relaysByList, previous)
		}
	}
	relaysMu.Unlock()
	if upgrader := agentUpgrader(); upgrader != nil {
		upgrader.SetRoute(owner, upgrade.RelayRoute{})
	}
}

// relaysListInUse reports whether a node identity uses the relay list key;
// the caller holds relaysMu.
func relaysListInUse(key string) bool {
	for _, used := range relaysOwners {
		if used == key {
			return true
		}
	}
	return false
}

var (
	relaysMu     sync.Mutex
	relaysByList = map[string]*agentapi.Relays{}
	// relaysOwners is the relay list key of each node identity.
	relaysOwners = map[string]string{}
)

// relayRoute is the upgrade route of a node identity: its release caches,
// and, when it reaches Control through relays, Control's host names, which
// a release is then never downloaded from directly.
func relayRoute(apiConfig *conf.ApiConfig, caches []string, relays *agentapi.Relays, target, serverName string) upgrade.RelayRoute {
	route := upgrade.RelayRoute{Caches: caches}
	if relays == nil {
		return route
	}
	hosts := []string{agentControlTargetHost(target), serverName}
	if parsed, err := url.Parse(strings.TrimSpace(apiConfig.APIHost)); err == nil {
		hosts = append(hosts, parsed.Hostname())
	}
	for _, host := range hosts {
		if host = strings.TrimSpace(host); host != "" {
			route.ControlHosts = append(route.ControlHosts, host)
		}
	}
	return route
}

// agentUpgrader answers the process's agent.upgrade handler (tests
// replace it; nil turns upgrades off).
var agentUpgrader = func() *upgrade.Agent { return upgrade.Shared(panel.Version) }

// installedKernel answers the anx-node release installed next to the
// Agent binary, "" when there is none.
var installedKernel = func() string { return upgrade.InstalledKernel(upgrade.DefaultLibDir) }

// KernelVersionLabel is the Hello label that tells Control which anx-node
// release the node has installed, so the panel can show it and offer a
// kernel-only upgrade. It is left out when no kernel is installed.
const KernelVersionLabel = "kernel.anx-node"

// The protocol revision and kernel minimum this Agent names in its Hello
// (Control's sdk/agentcontrol/compat.go and
// docs/reference/agent-versioning.md, which own the label names). Control
// judges every session with them: an Agent below the revisions it serves,
// or running an anx-node older than KernelMinVersion, is shown as
// incompatible.
const (
	// ProtocolRevisionLabel carries ProtocolRevision.
	ProtocolRevisionLabel = "protocol.revision"
	// KernelMinVersionLabel carries KernelMinVersion.
	KernelMinVersionLabel = "kernel.anx-node.min"
	// ProtocolRevision is the anix.agent.v1 revision this Agent implements.
	// Raise it when the Agent implements the contract change of a newer
	// revision (Control's revision table).
	ProtocolRevision = 3
	// KernelMinVersion is the oldest anx-node release this Agent works
	// with (destination counting and QoS need alpha.15). Raise it when the
	// Agent starts to rely on a newer kernel.
	KernelMinVersion = "0.1.0-alpha.15"
)

// helloLabels are the labels of the Agent's Hello.
func helloLabels(coreType, nodeType, kernel string) map[string]string {
	labels := map[string]string{
		"core":                coreType,
		"node_type":           nodeType,
		ProtocolRevisionLabel: strconv.Itoa(ProtocolRevision),
		KernelMinVersionLabel: KernelMinVersion,
	}
	if kernel != "" {
		labels[KernelVersionLabel] = kernel
	}
	return labels
}

// admitAgentOperation refuses an agent.upgrade before its acknowledgement
// when it does not parse or another upgrade runs.
func (c *Controller) admitAgentOperation(operation *agentv1pb.DesiredOperation) error {
	if c.upgrader == nil {
		return nil
	}
	return c.upgrader.Admit(operation)
}

// agentControlRootCAs verifies Control's TLS certificate; nil uses the
// system roots. Tests point it at their in-process Control's CA.
var agentControlRootCAs *x509.CertPool

// agentControlIdentity is the stream's mTLS identity configuration (AG-2).
func agentControlIdentity(apiConfig *conf.ApiConfig) (*agentapi.IdentityConfig, error) {
	settings := apiConfig.AgentIdentity
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return &agentapi.IdentityConfig{
		Dir:                  settings.Dir(),
		Enroll:               settings.EnrollMode() == conf.AgentIdentityEnrollAuto,
		EnrollCredentialFile: strings.TrimSpace(settings.EnrollCredentialFile),
		Cluster:              strings.TrimSpace(settings.Cluster),
	}, nil
}

func resolveAgentControlTarget(config *conf.ApiConfig) (target string, useTLS bool, serverName string, err error) {
	if config == nil {
		return "", false, "", fmt.Errorf("agent control configuration is missing")
	}

	rawAPIHost := strings.TrimSpace(config.APIHost)
	apiURL, apiURLErr := url.Parse(rawAPIHost)
	apiUsesTLS := apiURLErr == nil && strings.EqualFold(apiURL.Scheme, "https")
	useTLS = config.GRPCUseTLS || apiUsesTLS

	target = strings.TrimSpace(config.GRPCHost)
	if target != "" {
		serverName = strings.TrimSpace(config.GRPCServerName)
		if serverName == "" {
			serverName = agentControlTargetHost(target)
		}
		if err := validateAgentControlTransport(target, useTLS, config.AgentControlAllowInsecure); err != nil {
			return "", false, "", err
		}
		return target, useTLS, serverName, nil
	}

	rawHost := rawAPIHost
	if rawHost == "" {
		return "", false, "", fmt.Errorf("agent control target is empty")
	}
	parsed, parseErr := url.Parse(rawHost)
	if parseErr == nil && parsed.Hostname() != "" {
		serverName = parsed.Hostname()
		target = net.JoinHostPort(serverName, "50051")
	} else {
		host := rawHost
		if strings.Contains(host, "://") {
			return "", false, "", fmt.Errorf("invalid agent control API host %q", rawHost)
		}
		if parsedHost, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = parsedHost
		}
		serverName = strings.Trim(host, "[]")
		target = net.JoinHostPort(serverName, "50051")
	}
	if config.GRPCServerName != "" {
		serverName = strings.TrimSpace(config.GRPCServerName)
	}
	if err := validateAgentControlTransport(target, useTLS, config.AgentControlAllowInsecure); err != nil {
		return "", false, "", err
	}
	return target, useTLS, serverName, nil
}

func validateAgentControlTransport(target string, useTLS, allowInsecure bool) error {
	if useTLS || allowInsecure || isLoopbackAgentControlTarget(target) {
		return nil
	}
	return fmt.Errorf(
		"agent control refuses plaintext credentials to non-loopback target %q; enable TLS or set AgentControlAllowInsecure=true explicitly",
		target,
	)
}

func isLoopbackAgentControlTarget(target string) bool {
	host := agentControlTargetHost(target)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func agentControlTargetHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if parsed, err := url.Parse(target); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		return strings.Trim(target, "[]")
	}
	return strings.Trim(target, "[]")
}

func agentCapabilities(core vCore.Core, pluginSupervisorEnabled bool) []*agentv1pb.Capability {
	capabilities := []*agentv1pb.Capability{
		{Name: "agent.control", Version: agentcontrol.CapabilityVersionV1},
		{Name: "operation.cancel", Version: agentcontrol.CapabilityVersionV1},
		{Name: "agent.ping", Version: agentcontrol.CapabilityVersionV1},
		{Name: "node.reload", Version: agentcontrol.CapabilityVersionV1},
		{Name: "users.reload", Version: agentcontrol.CapabilityVersionV1},
		{Name: "core." + core.Type(), Version: agentcontrol.CapabilityVersionV1},
	}
	for _, protocol := range core.Protocols() {
		capabilities = append(capabilities, &agentv1pb.Capability{
			Name:    "proxy.protocol." + strings.ToLower(protocol),
			Version: agentcontrol.CapabilityVersionV1,
		})
	}
	if pluginSupervisorEnabled {
		capabilities = append(capabilities, &agentv1pb.Capability{Name: "kernel.observed-state", Version: agentcontrol.CapabilityVersionV1})
		for _, operation := range []string{"plugin.install", "plugin.inspect", "plugin.configure", "plugin.enable", "plugin.disable", "plugin.update", "plugin.rollback", "plugin.health"} {
			capabilities = append(capabilities, &agentv1pb.Capability{Name: operation, Version: agentcontrol.CapabilityVersionV1})
		}
	}
	return capabilities
}

func (c *Controller) handleAgentOperation(ctx context.Context, operation *agentv1pb.DesiredOperation) (json.RawMessage, error) {
	if operation == nil {
		return nil, fmt.Errorf("desired operation is nil")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	switch operation.Kind {
	case "plugin.install":
		if c.pluginSupervisor == nil {
			return nil, fmt.Errorf("plugin supervisor is not enabled")
		}
		envelope, err := agentapi.DecodeOperationEnvelopeContext(ctx, operation)
		if err != nil {
			return nil, err
		}
		installer, err := c.pluginInstaller()
		if err != nil {
			return nil, err
		}
		return installer.Handle(ctx, envelope)
	case "plugin.inspect", "plugin.configure", "plugin.enable", "plugin.disable", "plugin.update", "plugin.rollback", "plugin.health":
		if c.pluginSupervisor == nil {
			return nil, fmt.Errorf("plugin supervisor is not enabled")
		}
		envelope, err := agentapi.DecodeOperationEnvelopeContext(ctx, operation)
		if err != nil {
			return nil, err
		}
		return c.pluginSupervisor.Handle(ctx, operation.Kind, envelope)
	case agentcontrol.OperationKindAgentUpgrade:
		if c.upgrader == nil {
			return nil, fmt.Errorf("unsupported desired operation %q", operation.Kind)
		}
		if c.agentClient != nil {
			ctx = upgrade.WithFetch(ctx, func(ctx context.Context, kind, version, asset string, size int64) ([]byte, error) {
				releases, err := c.agentClient.Releases()
				if err != nil {
					return nil, err
				}
				return releases.DownloadRelease(ctx, kind, version, asset, size)
			})
		}
		return c.upgrader.Handle(ctx, operation)
	case diagnostic.Operation:
		if c.diagnostics == nil {
			return nil, fmt.Errorf("unsupported desired operation %q", operation.Kind)
		}
		return c.diagnostics.Handle(ctx, operation)
	case "agent.ping":
		return json.Marshal(map[string]any{
			"node_id": c.nodeID,
			"tag":     c.tag,
			"time":    time.Now().UnixMilli(),
		})
	case "node.reload", "users.reload":
		if !c.isStarted() {
			return nil, fmt.Errorf("node %d is still starting", c.nodeID)
		}
		// Control pushes the configuration and users on the stream; a
		// reload re-pulls nothing and reports the runtime health again.
		c.reportRuntimeHealth()
		return json.Marshal(map[string]any{
			"node_id":  c.nodeID,
			"tag":      c.tag,
			"revision": operation.Revision,
			"config":   c.stream.mode(agentcontrol.CapabilityConfig).String(),
		})
	default:
		return nil, fmt.Errorf("unsupported desired operation %q", operation.Kind)
	}
}

// pluginInstaller downloads plugin releases from AgentArtifacts by the
// client certificate (artifacts.v1).
func (c *Controller) pluginInstaller() (*plugin.RemoteInstaller, error) {
	if c.agentClient == nil {
		return nil, fmt.Errorf("plugin downloads need the Agent control stream")
	}
	artifacts, err := c.agentClient.PluginArtifacts()
	if err != nil {
		return nil, err
	}
	return plugin.NewRemoteInstaller(plugin.RemoteInstallerConfig{Supervisor: c.pluginSupervisor, Artifacts: artifacts})
}
