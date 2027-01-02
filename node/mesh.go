package node

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"sync"
	"time"

	agentapi "github.com/AnixOps/anix-agent/v5/api/agent"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/common/layout"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	"github.com/AnixOps/anix-agent/v5/internal/legacyforwarding"
	"github.com/AnixOps/anix-agent/v5/mesh"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
	log "github.com/sirupsen/logrus"
)

// The intranet mesh (docs/mesh.md): the member "mesh" of the configuration
// lists the networks the kernel joins. While the node's existing mesh
// program the member names still runs, the networks wait for it to be
// taken over (as root, `anix-agent mesh takeover`); the
// kernel's state goes to Control as the PackageReport "mesh.status" after
// each change and every meshStatusInterval, followed by the node owner's
// region requests the kernel holds ("mesh.region_request"). A node in no
// region reports nothing. One node of an Agent drives it: the kernel runs
// one set of networks.

// meshStatusInterval spaces out the status reports.
var meshStatusInterval = time.Minute

// meshPlatform is the operating system reported in mesh.status; tests
// override it.
var meshPlatform = runtime.GOOS

// meshComponent runs the mesh member on the kernel.
type meshComponent struct {
	core     vCore.MeshApplier
	takeover *mesh.Takeover

	// runMu serializes snapshot decisions, retry and kernel mesh apply.
	runMu      sync.Mutex
	mu         sync.Mutex
	client     *agentapi.Client
	negotiated bool
	// member is the member applied last, nil for none; err why the kernel
	// does not run it.
	member *panel.Mesh
	err    error
	// took is what the takeover found, nil for nothing.
	took *panel.MeshTakeoverResult
	// held are the networks held back from the kernel (MeshHold), by id.
	held map[string]bool
	// hold: the panel's last delivery asked to keep the networks as they
	// are (panel.Mesh.Hold); member stays the one applied before it.
	hold bool
	// heldRevokeCtx carries the live delivery of an unconfirmed withdrawal.
	// It is protected by runMu.
	heldRevokeCtx context.Context
	// bridgedPath records the networks that ran an external bridge on a
	// kernel that takes external_bridge; empty is defaultBridgedPath.
	bridgedPath string
	bridgedMu   sync.Mutex
	// legacySource is the standalone installer's configuration and
	// legacyPath the record of the local legacy networks kept from it;
	// empty are the defaults (mesh_legacy.go). legacyWarned is the error
	// text last logged, under runMu.
	legacySource string
	legacyPath   string
	legacyWarned string
	// keptRefusalWarned is the state of the kept network's refusal last
	// logged (the kernel's text and the outcome), under runMu; empty when
	// the kernel takes the list with it.
	keptRefusalWarned string
	// legacyKeep keeps the local configuration into the record; nil is
	// mesh.KeepLegacy. installerFiles tell the standalone installer is
	// installed; nil is mesh.InstallerFiles. legacyMu serializes the
	// record's changes.
	legacyKeep     func(source, record string, used map[string]bool) error
	installerFiles []string
	legacyMu       sync.Mutex
	// delivered are the names of the panel's legacy networks as last
	// applied (nil before the first), retiredHandled the retired names
	// that were logged as retired. Both under legacyMu.
	delivered      []string
	retiredHandled map[string]bool
	// trackLimitWarned: the warning for more than 64 legacy names was logged.
	trackLimitWarned bool
	// merged are the networks the status covers (the panel's and the kept
	// local ones), keptIDs the ids of the kept ones; dropped the panel
	// networks not given to the kernel for a kept one (by id, with the
	// alert detail); replaced the kept ones a panel network replaces (kept
	// name to its id); legacyAlert the alert on every panel network while
	// the local configuration cannot be used.
	merged      []panel.MeshNetwork
	keptIDs     map[string]bool
	dropped     map[string]string
	replaced    map[string]string
	legacyAlert string
	// legacyAlertReason is the reason code of legacyAlert.
	legacyAlertReason string
	// droppedReason is the alert reason of a dropped panel network that is
	// not name_taken (port_conflict), by id.
	droppedReason map[string]string
	// portWarned is the port conflicts last logged (under runMu); empty
	// for none.
	portWarned string
	// keptRefused: the kernel refused the list with the kept networks and
	// runs the panel's alone.
	keptRefused bool
	// sendReport sends a mesh PackageReport; nil sends it on client's
	// data plane (tests set it).
	sendReport func(*agentv1pb.PackageReport) error

	// relay carries the native protocol between Control and the kernel;
	// nil on a core without it.
	relay *meshNativeRelay

	wake    chan struct{}
	stop    chan struct{}
	stopped chan struct{}
	once    sync.Once
}

// newMeshComponent answers the mesh component of core, nil when no kernel
// of it can run the mesh.
func newMeshComponent(core vCore.Core) *meshComponent {
	applier, ok := core.(vCore.MeshApplier)
	if !ok {
		return nil
	}
	component := &meshComponent{
		core: applier, takeover: &mesh.Takeover{},
		wake: make(chan struct{}, 1), stop: make(chan struct{}), stopped: make(chan struct{}),
	}
	if native, ok := core.(vCore.MeshNativeApplier); ok {
		component.relay = newMeshNativeRelay(component, native)
	}
	return component
}

func (c *meshComponent) logger() *log.Entry {
	return log.WithField("component", "agent-mesh")
}

// MeshSession implements agentapi.MeshHandler.
func (c *meshComponent) MeshSession(negotiated bool) {
	c.mu.Lock()
	c.negotiated = negotiated
	c.mu.Unlock()
	if negotiated {
		c.signal()
	}
}

func (c *meshComponent) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *meshComponent) attach(client *agentapi.Client) {
	c.mu.Lock()
	c.client = client
	c.mu.Unlock()
	if c.relay != nil {
		c.relay.start(func() (meshNativeControl, error) { return client.MeshNative() })
	}
	go c.loop()
}

func (c *meshComponent) close() {
	c.once.Do(func() {
		close(c.stop)
		c.mu.Lock()
		started := c.client != nil
		c.mu.Unlock()
		if started {
			<-c.stopped
		}
		if c.relay != nil {
			c.relay.close()
		}
	})
}

func (c *meshComponent) loop() {
	defer close(c.stopped)
	ticker := time.NewTicker(meshStatusInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-c.wake:
		case <-ticker.C:
			c.retry()
		}
		c.report()
	}
}

// retry checks for a pending withdrawal during a hold. Otherwise it
// reapplies the member once the kernel or takeover allows it.
func (c *meshComponent) retry() {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	c.mu.Lock()
	member, err, held, legacyAlert, keptRefused := c.member, c.err, c.held, c.legacyAlert, c.keptRefused
	onHold := c.hold
	c.mu.Unlock()
	if onHold {
		if c.heldRevokeCtx != nil {
			if _, snapshot, _, _ := agentapi.LiveConfigDelivery(c.heldRevokeCtx); snapshot == nil {
				c.heldRevokeCtx = nil
			} else if _, err := c.applyForwarding(c.heldRevokeCtx, nil, nil, vCore.MeshForwardingHold); err == nil {
				c.heldRevokeCtx = nil
			}
		}
		return
	}
	// A held network waits for an updated kernel: no reapplying the others
	// every minute until one of them may go.
	freed := false
	if member != nil && len(held) > 0 {
		nativeKeys := c.core.MeshNativeKeysSupported()
		for _, network := range member.Networks {
			freed = freed || (held[network.ID] && !holdNow(network, nativeKeys, c.nativeSupported()))
		}
	}
	if legacyAlert != "" || keptRefused || (member != nil && (freed || errors.Is(err, vCore.ErrMeshUnsupported) || errors.Is(err, errTakeoverPending))) {
		_ = c.runLocked(context.Background(), member, nil)
	}
}

// apply runs the snapshot's member "mesh"; a snapshot without it stops the
// networks. A kernel without the mesh fails nothing: the report says so.
func (c *meshComponent) apply(snapshot *agentv1pb.ConfigSnapshot) error {
	return c.applySnapshot(snapshot, false)
}

func (c *meshComponent) applySnapshot(snapshot *agentv1pb.ConfigSnapshot, fromControl bool) error {
	return c.applySnapshotContext(context.Background(), snapshot, fromControl)
}

func (c *meshComponent) applySnapshotContext(ctx context.Context, snapshot *agentv1pb.ConfigSnapshot, fromControl bool) error {
	if !fromControl {
		ctx = context.Background()
	}
	if snapshot == nil {
		return nil
	}
	member, err := panel.ParseMesh(snapshot.GetConfigJson())
	if err != nil {
		return agentapi.InvalidConfig(err)
	}
	if member != nil && member.DropInvalidRegion() {
		c.logger().Warn("Dropped the mesh region: it is not an object or null")
	}
	c.runMu.Lock()
	defer c.runMu.Unlock()
	c.heldRevokeCtx = nil
	c.mu.Lock()
	if member != nil && member.Hold {
		// Hold ignores delivered networks, region and takeover. A live
		// withdrawal keeps the kernel's acknowledged ordinary body. With
		// no prior forwarding, there is no kernel operation.
		started := !c.hold
		c.hold = true
		c.mu.Unlock()
		if started {
			c.logger().Info("The panel holds the mesh networks: keeping them as they are and ignoring this delivery")
			c.signal()
		}
		handled, revokeErr := c.applyForwarding(ctx, nil, nil, vCore.MeshForwardingHold)
		if handled && revokeErr != nil {
			// The delivery itself expires independently of the caller.
			retryCtx := context.WithoutCancel(ctx)
			if _, liveSnapshot, _, _ := agentapi.LiveConfigDelivery(retryCtx); liveSnapshot == snapshot {
				c.heldRevokeCtx = retryCtx
			}
		}
		return revokeErr
	}
	ended := c.hold
	c.hold = false
	// A member equal to the one applied before the hold is not applied
	// again: the kernel still runs it.
	same := reflect.DeepEqual(member, c.member)
	if _, _, _, forwarding := agentapi.LiveConfigDelivery(ctx); forwarding && c.err != nil {
		same = false
	}
	checkForwarding := fromControl && c.negotiated
	c.mu.Unlock()
	if ended {
		c.logger().Info("The panel's hold on the mesh networks ended")
		c.signal()
	}
	var candidate *legacyforwarding.Plan
	if checkForwarding && member != nil {
		var candidateErr error
		candidate, candidateErr = legacyforwarding.Parse(snapshot.GetConfigJson(), member.Networks)
		if candidateErr != nil {
			c.logger().WithError(candidateErr).Warn("Ignored invalid legacy forwarding candidate")
		}
	}
	if same {
		if c.relay != nil {
			c.relay.configDelivered(false)
		}
		_, err = c.applyForwarding(ctx, nil, nil, vCore.MeshForwardingUnchanged)
		return err
	}
	err = c.runLocked(ctx, member, candidate)
	c.signal()
	if c.relay != nil {
		c.relay.configDelivered(true)
	}
	if errors.Is(err, vCore.ErrMeshUnsupported) || errors.Is(err, errTakeoverPending) {
		return nil
	}
	return err
}

// nativeSupported tells whether the running kernel takes the native protocol.
func (c *meshComponent) nativeSupported() bool {
	native, ok := c.core.(vCore.MeshNativeApplier)
	return ok && native.MeshNativeSupported()
}

// errTakeoverPending holds the networks back while the existing program
// runs: joining its network next to it would put two nodes on one address.
var errTakeoverPending = errors.New("the existing mesh program still runs; take it over with `anix-agent mesh takeover` (as root)")

func (c *meshComponent) applyForwarding(ctx context.Context, networks []panel.MeshNetwork, region json.RawMessage, mode vCore.MeshForwardingMode) (bool, error) {
	if applier, ok := c.core.(vCore.MeshForwardingApplier); ok && meshPlatform == "linux" {
		return applier.ApplyMeshForwarding(ctx, networks, region, mode)
	}
	return false, nil
}

func (c *meshComponent) run(member *panel.Mesh, candidate *legacyforwarding.Plan) error {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	return c.runLocked(context.Background(), member, candidate)
}

// runLocked gives the kernel the final merged/admissible networks with the
// associated forwarding generation when available. c.runMu is held.
func (c *meshComponent) runLocked(ctx context.Context, member *panel.Mesh, candidate *legacyforwarding.Plan) error {
	var networks []panel.MeshNetwork
	took := &panel.MeshTakeoverResult{}
	if member != nil {
		networks = member.Networks
	}
	// The panel's networks plus the local legacy networks it does not
	// deliver, in a slice of their own: the member stays as parsed.
	// Only with a member: without one the node is not in the mesh, and
	// the old program's takeover is not checked either.
	var plan legacyPlan
	if member != nil {
		plan = c.mergeLegacy(networks)
		networks = plan.submit
	}
	merged := plan.report
	if member != nil {
		// The standalone installer's program, when installed, is part of
		// the takeover whether or not the panel names it: two programs
		// must never share the address.
		spec := member.Takeover
		if legacyKeeping && mesh.InstallerInstalled(c.installerFiles) {
			spec, _ = mesh.WithInstaller(spec)
		}
		if running := c.takeover.Detect(spec); len(running) > 0 {
			took = &panel.MeshTakeoverResult{Found: true, Error: errTakeoverPending.Error()}
		}
	}
	took.Stopped = c.takeover.Stopped()
	if !took.Found && len(took.Stopped) > 0 {
		took.Found = true
	}
	var err error
	var held map[string]bool
	keptRefused := false
	switch {
	case len(networks) > 0 && !c.core.MeshSupported():
		_, err = c.applyForwarding(ctx, nil, nil, vCore.MeshForwardingHold)
		if err == nil {
			err = vCore.ErrMeshUnsupported
		}
	case len(networks) > 0 && took.Error != "":
		_, err = c.applyForwarding(ctx, nil, nil, vCore.MeshForwardingHold)
		if err == nil {
			err = errTakeoverPending
		}
	default:
		networks, held = c.admissible(networks)
		var region json.RawMessage
		if member != nil {
			region = member.Region
		}
		handled, applyErr := c.applyForwarding(ctx, networks, region, vCore.MeshForwardingReplace)
		err = applyErr
		if !handled {
			c.core.SetMeshRegion(region)
			err = c.core.ApplyMesh(networks)
		}
		if err == nil || plan.kept == 0 {
			c.keptRefusalWarned = ""
		}
		if !handled && err != nil && plan.kept > 0 && !errors.Is(err, vCore.ErrMeshUnsupported) {
			// The kept network comes from the node, not the panel: the
			// kernel's text goes to the log only.
			refusal := err
			err = errKernelRefusedKept
			// Once more without the kept ones: the panel's networks run,
			// those that a kept one held back (same name) included.
			var panelOnly []panel.MeshNetwork
			for _, network := range plan.report {
				if network.Layered == nil {
					panelOnly = append(panelOnly, network)
				}
			}
			panelOnly, panelHeld := c.admissible(panelOnly)
			retryErr := c.core.ApplyMesh(panelOnly)
			// Logged once for each distinct state, not on every retry.
			state := refusal.Error() + "\x00"
			if retryErr == nil {
				state += "applied"
			} else {
				state += retryErr.Error()
			}
			if warn := state != c.keptRefusalWarned; warn {
				c.keptRefusalWarned = state
				c.logger().WithError(refusal).Warn("The kernel refused the mesh networks, a kept local legacy network among them")
				if retryErr != nil {
					c.logger().WithError(retryErr).Warn("The kernel also refused the panel's mesh networks alone")
				} else {
					c.logger().Warn("Applied the panel's mesh networks without the kept local legacy network; retrying with it every minute")
				}
			}
			if retryErr == nil {
				err, networks, held, keptRefused = nil, panelOnly, panelHeld, true
				plan.dropped, plan.droppedReason = nil, nil // applied now: the kept network does not hold them back.
			}
		}
	}
	// Validate against what this invocation actually submitted and accepted.
	// The staged contract does not send, retain, or report forwarding grants.
	if err == nil && member != nil && candidate != nil && meshPlatform == "linux" && c.core.MeshNativeKeysSupported() {
		if err := candidate.Bind(member.Networks, networks); err != nil {
			c.logger().WithError(err).Warn("Ignored legacy forwarding candidate without matching Control networks")
		}
	}
	if !took.Found {
		took = nil
	}
	c.mu.Lock()
	c.member, c.err, c.took, c.held = member, err, took, held
	c.merged, c.keptIDs, c.dropped, c.replaced, c.legacyAlert, c.legacyAlertReason, c.keptRefused = merged, plan.keptIDs, plan.dropped, plan.replaced, plan.alert, plan.alertReason, keptRefused
	c.droppedReason = plan.droppedReason
	c.mu.Unlock()
	if err == nil && len(networks) > 0 {
		c.logger().WithField("networks", len(networks)).Info("Applied the mesh networks")
	}
	return err
}

// admissible splits networks into those the kernel may run and those
// it may not (MeshHold), by id.
func (c *meshComponent) admissible(networks []panel.MeshNetwork) ([]panel.MeshNetwork, map[string]bool) {
	nativeKeys, native := c.core.MeshNativeKeysSupported(), c.nativeSupported()
	var run []panel.MeshNetwork
	held := map[string]bool{}
	for _, network := range networks {
		if code, detail := network.MeshHold(nativeKeys, native); code != "" {
			held[network.ID] = true
			c.logger().WithField("network", network.ID).WithField("reason", code).Warn("Held back a mesh network: " + detail)
			continue
		}
		run = append(run, network)
	}
	if len(held) == 0 {
		return networks, nil
	}
	return run, held
}

// status is the report payload now and the region requests the kernel
// holds. Where the Agent keeps the local legacy network (legacyKeeping) ok
// is always true: the panel waits for platform and features
// (mesh_legacy_keep) before it delivers anything, so a node in no region
// (no member, or one without networks) still reports them, with no
// networks and no region requests (the kernel keeps those). Elsewhere ok
// is false for such a node: Control refuses its reports (not_assigned). A
// node waiting for its region reports its latencies as well
// (waitingStatus).
func (c *meshComponent) status(ctx context.Context) (status panel.MeshStatus, requests []panel.MeshRegionRequest, ok bool) {
	c.mu.Lock()
	member, applyErr, took, held := c.member, c.err, c.took, c.held
	onHold := c.hold
	networks, keptIDs, dropped, legacyAlert, legacyReason, keptRefused := c.merged, c.keptIDs, c.dropped, c.legacyAlert, c.legacyAlertReason, c.keptRefused
	droppedReason := c.droppedReason
	c.mu.Unlock()
	status = panel.MeshStatus{Networks: []panel.MeshNetworkStatus{}, Takeover: took, Platform: meshPlatform}
	// mesh_hold is generic, so every platform reports it; mesh_legacy_keep
	// only where the Agent keeps the local legacy network.
	if legacyKeeping {
		status.Features = append(status.Features, panel.MeshFeatureLegacyKeep)
	}
	status.Features = append(status.Features, panel.MeshFeatureHold)
	if _, ok := c.core.(vCore.MeshNativeApplier); ok {
		status.Features = append(status.Features, panel.MeshFeatureNative)
	}
	// The kernel's own mesh capabilities, apart from the Agent's.
	status.KernelFeatures = c.core.MeshKernelFeatures()
	status.Held = onHold
	if member == nil {
		// A held node is assigned (the panel delivered a member), so
		// Control takes its report on every platform.
		return status, nil, legacyKeeping || onHold
	}
	// Without a panel network Control refuses reports (not_assigned),
	// so a kept local network alone is not reported either.
	if len(member.Networks) == 0 {
		return c.waitingStatus(ctx, member, status)
	}
	// A kernel with the mesh answers its instance id and region requests
	// even while the networks wait for the takeover.
	var state panel.MeshState
	var readErr error
	if c.core.MeshSupported() {
		state, readErr = c.core.MeshStatus(ctx)
	} else if applyErr == nil {
		readErr = vCore.ErrMeshUnsupported
	}
	status.InstanceID = state.InstanceID
	if readErr == nil && c.core.MeshRegionProbeSupported() {
		status.RegionProbe = state.RegionProbe
	}
	nativeKeys, native := c.core.MeshNativeKeysSupported(), c.nativeSupported()
	// residue: networks that ran a bridge on a kernel that took
	// external_bridge, now read on one that does not (a downgrade). The
	// newer kernel clears its rules when it exits; the older one does not
	// know them (docs/protocols/intranet-mesh.md §15.12 item 9).
	var residue map[string]bool
	if readErr == nil && c.core.MeshSupported() {
		residue = c.trackBridges(networks, state.Networks, c.core.MeshExternalBridgeSupported())
	}
	// lockHeld: the kernel reports external_bridge_lock_held (another
	// process on the host holds the bridge lock; it may be a hung older
	// instance whose rules still apply) or external_bridge_cleanup_failed
	// (its start-up cleanup failed, so earlier rules may still apply); see
	// bridgeUndecidable. Either way (§15.12 items 8 and 9) no network's
	// bridge state is known: externalBridge stays out, never null, and
	// external_bridge_unsupported is not raised.
	// The kernel gives it in every network's alerts and in its node-level
	// alerts, which show while it runs no network.
	lockHeld := false
	if readErr == nil {
		lockHeld = bridgeUndecidable(state.Alerts)
		for _, network := range state.Networks {
			if bridgeUndecidable(network.Alerts) {
				lockHeld = true
				break
			}
		}
	}
	// bridge: the kernel was given the networks and does not take
	// external_bridge.
	bridge := applyErr == nil && !lockHeld && c.core.MeshSupported() && !c.core.MeshExternalBridgeSupported()
	// noBridge: the kernel, read just now, does not take external_bridge,
	// so no bridge runs in any of its networks. Each network then reports
	// an explicit null, whether or not Control sent a bridge: Control
	// releases what it held for a bridge deleted since, which the alert
	// alone (sent only while a bridge is configured) never lets it do.
	noBridge := readErr == nil && !lockHeld && c.core.MeshSupported() && !c.core.MeshExternalBridgeSupported()
	// paths: the kernel was given the networks and does not apply
	// routing.paths (mesh_paths).
	paths := applyErr == nil && c.core.MeshSupported() && !c.core.MeshPathsSupported()
	var running map[string]panel.MeshNetworkStatus
	if applyErr == nil {
		applyErr = readErr
		running = make(map[string]panel.MeshNetworkStatus, len(state.Networks))
		for _, network := range state.Networks {
			running[network.ID] = network
		}
	}
	// The static keys come by network name: the node's key in each
	// network, read even while the networks wait, for Control's
	// native_keys.
	keys := make(map[string]string, len(state.StaticKeys))
	for _, key := range state.StaticKeys {
		keys[key.Network] = key.StaticKey
	}
	for _, network := range networks {
		entry, found := running[network.ID]
		// A panel network not given to the kernel for a kept one is not
		// the kernel's network of its id.
		_, notGiven := dropped[network.ID]
		if notGiven {
			entry, found = panel.MeshNetworkStatus{}, false
		}
		if !found {
			entry = panel.MeshNetworkStatus{ID: network.ID, Peers: []panel.MeshPeerStatus{}}
			switch {
			case notGiven:
				reason := panel.MeshLegacyReasonNameTaken
				if other := droppedReason[network.ID]; other != "" {
					reason = other
				}
				entry.Alerts = []panel.MeshAlert{{Code: panel.MeshAlertLegacyNetworkUnmanaged, Detail: dropped[network.ID], Reason: reason}}
			case keptRefused && keptIDs[network.ID]:
				entry.Alerts = []panel.MeshAlert{{Code: panel.MeshAlertLegacyNetworkUnmanaged, Detail: legacyDetailRefused, Reason: panel.MeshLegacyReasonKernelRefused}}
			case applyErr == nil && held[network.ID]:
				code, detail := network.MeshHold(nativeKeys, native)
				if code == "" {
					// Held by an earlier kernel.
					code, detail = network.MeshHold(false, false)
				}
				entry.Alerts = []panel.MeshAlert{{Code: code, Detail: detail}}
			case applyErr == nil && holdNow(network, nativeKeys, native):
				// Given while the kernel took native_keys; a restarted,
				// older kernel does not get it again (meshBody).
				code, detail := network.MeshHold(nativeKeys, native)
				entry.Alerts = []panel.MeshAlert{{Code: code, Detail: detail}}
			case errors.Is(applyErr, vCore.ErrMeshUnsupported):
				entry.Alerts = []panel.MeshAlert{{Code: panel.MeshAlertUnsupported, Detail: applyErr.Error()}}
			case errors.Is(applyErr, errTakeoverPending):
				entry.Alerts = []panel.MeshAlert{{Code: panel.MeshAlertTakeoverPending, Detail: applyErr.Error()}}
			case applyErr != nil:
				entry.Error = applyErr.Error()
			default:
				entry.Error = "the kernel does not run this network"
			}
		}
		if entry.Peers == nil {
			entry.Peers = []panel.MeshPeerStatus{}
		}
		// Only a kept network carries its name; the kernel's own is dropped.
		entry.Name = ""
		if keptIDs[network.ID] && !notGiven {
			entry.Name = network.Name
		}
		// Why the kernel holds the network (native_keys_pending, ...)
		// goes as an alert.
		if failure := entry.Failure; failure != nil {
			entry.Failure = nil
			if failure.Code != "" && !hasAlert(entry.Alerts, failure.Code) {
				entry.Alerts = append(entry.Alerts, panel.MeshAlert{Code: failure.Code, Detail: failure.Detail})
			}
		}
		// The kernel runs the network without the bridge it does not take.
		if bridge && !notGiven && !residue[network.ID] && meshSent(network.ExternalBridge) && !held[network.ID] && !holdNow(network, nativeKeys, native) && !hasAlert(entry.Alerts, panel.MeshAlertExternalBridgeUnsupported) {
			entry.Alerts = append(entry.Alerts, panel.MeshAlert{
				Code:   panel.MeshAlertExternalBridgeUnsupported,
				Detail: "the kernel does not take external_bridge, so it runs this network without the bridge; update it",
			})
		}
		// The kernel runs the network on default routing, without the
		// custom paths it does not take.
		if paths && !notGiven && (hasPaths(network.Routing) || (network.WaypointRelay && network.Role != "access")) && !held[network.ID] && !holdNow(network, nativeKeys, native) && !hasAlert(entry.Alerts, panel.MeshAlertPathsUnsupported) {
			entry.Alerts = append(entry.Alerts, panel.MeshAlert{
				Code:   panel.MeshAlertPathsUnsupported,
				Detail: "the kernel does not apply custom paths (mesh_paths), so it runs this network on default routing and does not serve as a waypoint; update it",
			})
		}
		// A legacy network kept from the node's local configuration; or the
		// local configuration cannot be used, which goes on every panel
		// network.
		if !hasAlert(entry.Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
			switch {
			case keptIDs[network.ID] && !notGiven:
				entry.Alerts = append(entry.Alerts, panel.MeshAlert{Code: panel.MeshAlertLegacyNetworkUnmanaged, Detail: legacyKeptDetail(network.Name), Reason: panel.MeshLegacyReasonKept})
			case legacyAlert != "":
				entry.Alerts = append(entry.Alerts, panel.MeshAlert{Code: panel.MeshAlertLegacyNetworkUnmanaged, Detail: legacyAlert, Reason: legacyReason})
			}
		}
		if residue[network.ID] && !hasAlert(entry.Alerts, panel.MeshAlertExternalBridgeDowngradeResidue) {
			entry.Alerts = append(entry.Alerts, panel.MeshAlert{
				Code: panel.MeshAlertExternalBridgeDowngradeResidue,
				Detail: "this node bridged the network on a kernel that takes external_bridge; the kernel now running does not, " +
					"so bridge rules left by the newer kernel stay in place: clear them, or let the newer kernel exit cleanly before downgrading, " +
					"then remove " + c.bridgedFile(),
			})
		}
		// A network that may keep a newer kernel's bridge rules has no known
		// bridge state: externalBridge stays out, never null, so Control
		// keeps what it holds for the bridge.
		if noBridge && entry.ExternalBridge == nil && !residue[network.ID] {
			entry.ExternalBridge = json.RawMessage("null")
		}
		// Nor does a null the kernel gives itself stand then: the lock's
		// holder, or the newer kernel's leftover rules, may still bridge.
		if (lockHeld || residue[network.ID]) && string(entry.ExternalBridge) == "null" {
			entry.ExternalBridge = nil
		}
		if c.relay != nil {
			c.relay.annotate(network, &entry)
		}
		entry.StaticKey = keys[network.Name]
		status.Networks = append(status.Networks, entry)
	}
	if running != nil {
		c.finishReplaced(running)
	}
	return status, state.RegionRequests, true
}

// waitingStatus is the report of a node Control added without a region
// (a member with no networks and a region object): Control places it by
// the latencies its kernel measured, so the status goes with region_probe
// once the kernel reports a round. Otherwise (no region object, a kernel
// without mesh_region_probe, a failed read, or no round yet) the status
// goes without it where the Agent keeps the local legacy network, and not
// at all elsewhere, as for a node in no region. A waiting node holds no
// network, so it has no region requests to send.
func (c *meshComponent) waitingStatus(ctx context.Context, member *panel.Mesh, status panel.MeshStatus) (panel.MeshStatus, []panel.MeshRegionRequest, bool) {
	if len(member.Region) == 0 || string(member.Region) == "null" || !c.core.MeshSupported() || !c.core.MeshRegionProbeSupported() {
		return status, nil, legacyKeeping
	}
	state, err := c.core.MeshStatus(ctx)
	if err != nil || len(state.RegionProbe) == 0 || string(state.RegionProbe) == "null" {
		return status, nil, legacyKeeping
	}
	status.InstanceID = state.InstanceID
	status.RegionProbe = state.RegionProbe
	return status, nil, true
}

// report sends the status, then the kernel's region requests, on a
// session that negotiated the mesh.
func (c *meshComponent) report() {
	c.mu.Lock()
	send, negotiated := c.sendReport, c.negotiated
	if client := c.client; send == nil && client != nil {
		send = client.DataPlane().SendMeshReport
	}
	c.mu.Unlock()
	if send == nil || !negotiated {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	status, requests, ok := c.status(ctx)
	cancel()
	if !ok {
		return
	}
	payload, err := json.Marshal(status)
	if err != nil {
		c.logger().WithError(err).Warn("Could not build the mesh status")
		return
	}
	if err := c.send(send, agentapi.MeshStatusKind, agentapi.MeshStatusVersion, payload); err != nil {
		if !errors.Is(err, agentapi.ErrSessionGone) {
			c.logger().WithError(err).Warn("Could not send the mesh status")
		}
		return
	}
	for _, request := range requests {
		if !c.sendRegionRequest(send, request) {
			return
		}
	}
}

// sendRegionRequest sends one region request the kernel holds and then
// drops it from the kernel; it answers false when the session is gone.
// Control never acknowledges it: it records the request for the network
// manager, and the decision comes back as the configuration. A request
// Control can never take (no region code) is dropped unsent; one that
// could not be sent stays in the kernel for the next report.
func (c *meshComponent) sendRegionRequest(send func(*agentv1pb.PackageReport) error, request panel.MeshRegionRequest) bool {
	logger := c.logger().WithField("region_request", request.ID)
	report, err := request.Report()
	if err == nil {
		var payload []byte
		if payload, err = json.Marshal(report); err == nil {
			err = c.send(send, agentapi.MeshRegionRequestKind, agentapi.MeshRegionRequestVersion, payload)
			if errors.Is(err, agentapi.ErrSessionGone) {
				return false
			}
			if err != nil {
				logger.WithError(err).Warn("Could not send the mesh region request")
				return true
			}
			logger.WithField("region", report.Region).WithField("withdraw", report.Withdraw).Info("Sent the mesh region request to Control")
		}
	}
	if err != nil {
		logger.WithError(err).Warn("Dropped a mesh region request Control cannot take")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.core.DoneMeshRegionRequest(ctx, request.ID); err != nil {
		logger.WithError(err).Warn("Could not drop the sent mesh region request from the kernel")
	}
	return true
}

// send sends one mesh PackageReport.
func (c *meshComponent) send(send func(*agentv1pb.PackageReport) error, kind, version string, payload []byte) error {
	return send(&agentv1pb.PackageReport{
		PluginId: agentapi.MeshPluginID, Kind: kind, Version: version,
		PayloadJson: payload, ObservedAtUnixMs: time.Now().UnixMilli(),
	})
}

// bridgeUndecidable tells whether alerts hold a code after which the
// bridge state cannot be told: the bridge lock is held by another process,
// or the kernel's start-up cleanup failed. Both leave rules that may still
// apply, so neither may be read as "no bridge".
func bridgeUndecidable(alerts []panel.MeshAlert) bool {
	return hasAlert(alerts, panel.MeshAlertExternalBridgeLockHeld) ||
		hasAlert(alerts, panel.MeshAlertExternalBridgeCleanupFailed)
}

// hasAlert tells whether alerts has one of code.
func hasAlert(alerts []panel.MeshAlert, code string) bool {
	for _, alert := range alerts {
		if alert.Code == code {
			return true
		}
	}
	return false
}

// holdNow tells whether the kernel as it runs now may not run network.
func holdNow(network panel.MeshNetwork, nativeKeys, native bool) bool {
	code, _ := network.MeshHold(nativeKeys, native)
	return code != ""
}

// defaultBridgedPath records the bridged networks in the Agent's own state
// directory, which the Agent's user may write under the unit's sandbox
// (the takeover's record is root's).
func defaultBridgedPath() string {
	return filepath.Join(layout.StateDir, "mesh", "bridged.json")
}

// bridgeTracking: bridge rules exist on Linux only (§15.12).
var bridgeTracking = runtime.GOOS == "linux"

func (c *meshComponent) bridgedFile() string {
	if c.bridgedPath != "" {
		return c.bridgedPath
	}
	return defaultBridgedPath()
}

// bridgedRecord is the file bridgedFile holds.
type bridgedRecord struct {
	Networks []string `json:"networks"`
}

// trackBridges keeps the record of the networks whose external bridge a
// kernel that takes external_bridge applied, read just now: capable tells
// whether it does. On such a kernel a network the kernel reports with a
// bridge (an externalBridge object) is added, one it reports with null is
// dropped, one whose bridge it does not report stays as it was, and one no
// longer in the member is dropped; nothing is answered. On a kernel
// without it the record stays as it was, so it outlives an Agent
// restarted with the older kernel, and is answered: those networks may
// keep the newer kernel's rules. The record is cleared by a capable kernel
// reporting null, or when the operator removes the file.
func (c *meshComponent) trackBridges(networks []panel.MeshNetwork, running []panel.MeshNetworkStatus, capable bool) map[string]bool {
	if !bridgeTracking {
		return nil
	}
	path := c.bridgedFile()
	// The file is read each time, so removing it takes effect at once.
	c.bridgedMu.Lock()
	defer c.bridgedMu.Unlock()
	recorded := readBridged(path)
	if !capable {
		return recorded
	}
	member := make(map[string]bool, len(networks))
	for _, network := range networks {
		member[network.ID] = true
	}
	now := map[string]bool{}
	for id := range recorded {
		if member[id] {
			now[id] = true
		}
	}
	for _, network := range running {
		switch {
		case !member[network.ID]:
		case bridgeApplied(network.ExternalBridge):
			now[network.ID] = true
		case string(network.ExternalBridge) == "null":
			delete(now, network.ID)
		}
	}
	if !reflect.DeepEqual(now, recorded) {
		if err := writeBridged(path, now); err != nil {
			log.WithField("component", "agent-mesh").WithError(err).Warn("cannot record the bridged networks")
		}
	}
	return nil
}

// bridgeApplied tells whether the kernel reports a bridge it applies: an
// object, not null nor left out.
func bridgeApplied(raw json.RawMessage) bool {
	var digest map[string]json.RawMessage
	return len(raw) > 0 && json.Unmarshal(raw, &digest) == nil && digest != nil
}

// readBridged reads the record at path; missing or unreadable is empty.
func readBridged(path string) map[string]bool {
	out := map[string]bool{}
	data, err := os.ReadFile(path) // #nosec G304 -- the Agent's own state file.
	if err != nil {
		return out
	}
	var record bridgedRecord
	if json.Unmarshal(data, &record) != nil {
		return out
	}
	for _, id := range record.Networks {
		out[id] = true
	}
	return out
}

// writeBridged writes the record, removing the file when it is empty.
func writeBridged(path string, bridged map[string]bool) error {
	if len(bridged) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	record := bridgedRecord{Networks: make([]string, 0, len(bridged))}
	for id := range bridged {
		record.Networks = append(record.Networks, id)
	}
	sort.Strings(record.Networks)
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return mesh.WriteAtomic(path, ".bridged-*.json", data)
}

// hasPaths tells whether routing is an object whose paths is a non-empty
// JSON array.
func hasPaths(routing json.RawMessage) bool {
	var fields struct {
		Paths []json.RawMessage `json:"paths"`
	}
	return json.Unmarshal(routing, &fields) == nil && len(fields.Paths) > 0
}

// meshSent tells whether the panel sent a section, not empty nor null.
func meshSent(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null"
}
