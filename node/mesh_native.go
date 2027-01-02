package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"time"

	agentapi "github.com/AnixOps/anix-agent/v5/api/agent"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/common/layout"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	agentcontrol "github.com/AnixOps/anix-control/sdk/agentcontrol"
	log "github.com/sirupsen/logrus"
)

// The native protocol of the managed mesh networks (anix-control
// docs/design/mesh-regions/agent-contract.md section 7): for each network
// whose section native is preparing or active, the Agent carries enrollment
// requests, certificates and graph data between Control and the kernel. It
// does not read them and never sees a private key.

// meshNativeControl is Control's AgentMeshNative (agentapi.MeshNative).
type meshNativeControl interface {
	Parameters(ctx context.Context, networkID string) (panel.MeshNativeParameters, error)
	RequestCertificate(ctx context.Context, networkID string, request []byte) error
	Certificate(ctx context.Context, networkID string) ([]byte, error)
	GraphHead(ctx context.Context, networkID string) ([]byte, error)
	GraphManifest(ctx context.Context, networkID string) ([]byte, error)
	GraphPages(ctx context.Context, networkID string, hashes []string) (map[string][]byte, error)
	WatchGraphHeads(ctx context.Context, networkID string, head func([]byte)) error
}

// Timing of the relay.
const (
	// meshNativeStep is how often the kernel is looked at.
	meshNativeStep = 10 * time.Second
	// meshNativePoll is how often the head and the certificate are read
	// without a reason to, and the longest wait after a failure.
	meshNativePoll = 10 * time.Minute
	// A submitted request is asked about every meshNativeStep for
	// meshNativeQuick, then every minute.
	meshNativeQuick = 2 * time.Minute
)

// meshNativeHeadLen is the graph version (8 bytes) and manifest hash.
const meshNativeHeadLen = 40

const (
	// meshNativePagesPerCall is the most pages one call to Control asks for.
	meshNativePagesPerCall = 512
	// meshNativeCachedPages bounds the pages kept for a kernel that lost
	// its state.
	meshNativeCachedPages = 1024
)

// meshNativeNetwork is the relay's state of one network, by network_id.
type meshNativeNetwork struct {
	stopWatch context.CancelFunc

	// Shared with the watch, the status report and configChanged, under
	// meshNativeRelay.mu; the other fields belong to step.
	head   []byte    // the latest graph head known
	headAt time.Time // next read of the head
	hinted bool      // a new head arrived
	reset  bool      // a changed configuration arrived
	again  bool      // a configuration arrived, perhaps the same one
	// refused is Control's code for refusing a certificate, "" for none.
	refused string

	// Graph: the manifest and pages fetched.
	manifest     []byte
	manifestHead []byte
	pages        map[string][]byte
	graphAt      time.Time // not before
	graphFails   int
	headFails    int

	// Certificate.
	certAt      time.Time // not before
	checkAt     time.Time // next read without a reason
	certFails   int
	delivered   []byte // the certificate last given to the kernel
	delivery    panel.MeshNativeDelivery
	submittedAt time.Time // zero: no request is waiting
	heldBefore  uint64    // the generation held when it was submitted
	stopped     bool      // Control said to wait for the next configuration
	renewal     meshNativeRenewal
}

type meshNativeRelay struct {
	component *meshComponent
	kernel    vCore.MeshNativeApplier
	control   func() (meshNativeControl, error)
	now       func() time.Time
	// renewPath records when each certificate is renewed; empty is
	// defaultMeshNativePath.
	renewPath string

	// mu guards networks and their shared fields; never held across a call.
	mu       sync.Mutex
	networks map[string]*meshNativeNetwork

	wake    chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	started bool
	wg      sync.WaitGroup
}

func newMeshNativeRelay(component *meshComponent, kernel vCore.MeshNativeApplier) *meshNativeRelay {
	ctx, cancel := context.WithCancel(context.Background())
	return &meshNativeRelay{
		component: component, kernel: kernel, now: time.Now,
		networks: map[string]*meshNativeNetwork{}, wake: make(chan struct{}, 1), ctx: ctx, cancel: cancel,
	}
}

func (r *meshNativeRelay) logger() *log.Entry {
	return log.WithField("component", "agent-mesh-native")
}

func (r *meshNativeRelay) start(control func() (meshNativeControl, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return
	}
	r.control, r.started = control, true
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(meshNativeStep)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-r.wake:
			case <-ticker.C:
			}
			r.step(r.ctx)
		}
	}()
}

func (r *meshNativeRelay) close() {
	r.cancel()
	r.wg.Wait()
}

func (r *meshNativeRelay) signal() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// configDelivered lets a certificate request Control stopped go on, when it
// is due. A changed configuration ends every other wait too.
func (r *meshNativeRelay) configDelivered(changed bool) {
	r.mu.Lock()
	for _, network := range r.networks {
		network.again = true
		network.reset = network.reset || changed
	}
	r.mu.Unlock()
	r.signal()
}

// targets are the networks to carry the protocol for, network_id to id. A
// configuration the kernel refused does not end it: the networks it still
// runs need their certificates and graphs.
func (r *meshNativeRelay) targets() map[string]string {
	c := r.component
	c.mu.Lock()
	member, held, dropped := c.member, c.held, c.dropped
	c.mu.Unlock()
	targets := map[string]string{}
	if member == nil || !r.kernel.MeshNativeSupported() {
		return targets
	}
	for _, network := range member.Networks {
		section := network.NativeSection()
		_, notGiven := dropped[network.ID]
		if !network.Managed() || held[network.ID] || notGiven || section.NetworkID == "" ||
			(section.State != panel.MeshNativePreparing && section.State != panel.MeshNativeActive) {
			continue
		}
		targets[section.NetworkID] = network.ID
	}
	return targets
}

// step brings every target one step further.
func (r *meshNativeRelay) step(ctx context.Context) {
	targets := r.targets()
	r.mu.Lock()
	for id, network := range r.networks {
		if _, ok := targets[id]; !ok {
			if network.stopWatch != nil {
				network.stopWatch()
			}
			delete(r.networks, id)
		}
	}
	for id := range targets {
		if r.networks[id] == nil {
			r.networks[id] = &meshNativeNetwork{pages: map[string][]byte{}}
		}
	}
	r.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	control, err := r.control()
	if err != nil {
		return
	}
	state, err := r.component.core.MeshStatus(ctx)
	if err != nil {
		return
	}
	statuses := map[string]json.RawMessage{}
	for _, network := range state.Networks {
		statuses[network.ID] = network.Native
	}
	for networkID, id := range targets {
		if len(statuses[id]) == 0 {
			continue // the kernel does not have it
		}
		r.mu.Lock()
		network := r.networks[networkID]
		if network.again {
			network.again, network.stopped = false, false
		}
		if network.reset {
			network.reset, network.certAt, network.graphAt = false, time.Time{}, time.Time{}
			if network.headFails > 0 {
				network.headFails, network.headAt = 0, time.Time{}
			}
		}
		if network.stopWatch == nil {
			watchCtx, stop := context.WithCancel(r.ctx)
			network.stopWatch = stop
			r.wg.Add(1)
			go r.watch(watchCtx, networkID)
		}
		r.mu.Unlock()
		// The certificate goes first: the graph may depend on the request.
		r.certificate(ctx, control, networkID, network, statuses[id])
		r.graph(ctx, control, networkID, network)
	}
}

// watch follows Control's new graph hints; without them the head is read
// every meshNativePoll.
func (r *meshNativeRelay) watch(ctx context.Context, networkID string) {
	defer r.wg.Done()
	wait := meshNativeStep
	for ctx.Err() == nil {
		control, err := r.control()
		if err == nil {
			err = control.WatchGraphHeads(ctx, networkID, func(head []byte) {
				r.mu.Lock()
				if network := r.networks[networkID]; network != nil && len(head) == meshNativeHeadLen {
					network.hinted = network.hinted || !bytes.Equal(network.head, head)
					network.head, network.headAt = bytes.Clone(head), r.now().Add(jittered(meshNativePoll))
				}
				r.mu.Unlock()
				wait = meshNativeStep
				r.signal()
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(jittered(wait)):
		}
		if errors.Is(err, agentapi.ErrSessionGone) {
			// Nothing was asked; follow the graphs soon after the session
			// is back.
			wait = meshNativeStep
			continue
		}
		wait = min(wait*2, meshNativePoll)
	}
}

// jittered is d with ±20%.
func jittered(d time.Duration) time.Duration {
	return d*4/5 + rand.N(d*2/5+1) // #nosec G404 -- spreads the polls.
}

// backoff is the wait after the fails-th failure in a row.
func backoff(fails int) time.Duration {
	wait := meshNativeStep << min(fails-1, 6)
	return jittered(min(wait, meshNativePoll))
}

// graph brings the kernel to the latest graph.
func (r *meshNativeRelay) graph(ctx context.Context, control meshNativeControl, networkID string, network *meshNativeNetwork) {
	now := r.now()
	r.mu.Lock()
	if network.hinted {
		network.hinted, network.graphAt, network.graphFails = false, time.Time{}, 0
	}
	head, due := network.head, !now.Before(network.headAt)
	r.mu.Unlock()
	if now.Before(network.graphAt) {
		return
	}
	if due {
		read, err := control.GraphHead(ctx, networkID)
		next := now.Add(jittered(meshNativePoll))
		// Without an answer (no graph yet, or Control is away) what was
		// fetched before can still go to the kernel.
		if err != nil || len(read) != meshNativeHeadLen {
			network.headFails++
			read, next = nil, now.Add(backoff(network.headFails))
		} else {
			network.headFails = 0
		}
		r.mu.Lock()
		if read != nil {
			network.head, head = read, read
		}
		network.headAt = next
		r.mu.Unlock()
	}
	if len(head) != meshNativeHeadLen {
		return
	}
	if err := r.deliverGraph(ctx, control, networkID, network, head); err != nil {
		network.graphFails++
		network.graphAt = now.Add(backoff(network.graphFails))
		// The version may be gone: read the head again.
		r.mu.Lock()
		network.headAt = time.Time{}
		r.mu.Unlock()
		r.logger().WithError(err).WithField("network_id", networkID).Debug("Could not update the network graph")
		return
	}
	network.graphFails = 0
}

// deliverGraph hands the kernel what it misses of the graph of head. The
// kernel is asked each time, so one that lost its state is filled again.
func (r *meshNativeRelay) deliverGraph(ctx context.Context, control meshNativeControl, networkID string, network *meshNativeNetwork, head []byte) error {
	wanted := hex.EncodeToString(head[8:])
	held, err := r.kernel.MeshNativeGraph(ctx, networkID)
	if err != nil || adopted(held, wanted) {
		return err
	}
	fetched := bytes.Equal(network.manifestHead, head)
	if !fetched {
		manifest, err := control.GraphManifest(ctx, networkID)
		if err != nil {
			return err
		}
		network.manifest, network.manifestHead = manifest, bytes.Clone(head)
	}
	if !fetched || held.Pending == nil {
		if held, err = r.kernel.MeshNativeDeliverGraph(ctx, networkID, network.manifest, nil); err != nil {
			network.manifestHead = nil
			return err
		}
	}
	for len(held.Wanted) > 0 {
		before := len(held.Wanted)
		if held, err = r.deliverPages(ctx, control, networkID, network, held.Wanted); err != nil {
			return err
		}
		if len(held.Wanted) >= before {
			return errors.New("the kernel did not take the pages")
		}
	}
	if !adopted(held, wanted) {
		network.manifestHead = nil
		return errors.New("the kernel did not adopt the graph")
	}
	return nil
}

func adopted(graph panel.MeshNativeGraph, hash string) bool {
	return graph.Adopted.ManifestHash != nil && *graph.Adopted.ManifestHash == hash
}

// deliverPages fetches the pages of hashes it does not have and gives the
// kernel one batch after the other.
func (r *meshNativeRelay) deliverPages(ctx context.Context, control meshNativeControl, networkID string, network *meshNativeNetwork, hashes []string) (graph panel.MeshNativeGraph, err error) {
	hashes = hashes[:min(len(hashes), meshNativePagesPerCall)]
	var missing []string
	for _, hash := range hashes {
		if network.pages[hash] == nil {
			missing = append(missing, hash)
		}
	}
	if len(missing) > 0 {
		fetched, err := control.GraphPages(ctx, networkID, missing)
		if err != nil {
			return graph, err
		}
		if len(network.pages)+len(fetched) > meshNativeCachedPages {
			network.pages = map[string][]byte{}
		}
		for hash, page := range fetched {
			network.pages[hash] = page
		}
	}
	var batch [][]byte
	for _, hash := range hashes {
		if page := network.pages[hash]; page != nil {
			batch = append(batch, page)
		}
	}
	if len(batch) == 0 {
		return graph, errors.New("Control sent none of the wanted pages")
	}
	for len(batch) > 0 {
		n := min(len(batch), vCore.MeshNativePagesMax)
		if graph, err = r.kernel.MeshNativeDeliverGraph(ctx, networkID, nil, batch[:n]); err != nil {
			return graph, err
		}
		batch = batch[n:]
	}
	return graph, nil
}

// meshNativeReport is what the relay reads of the kernel's native status.
type meshNativeReport struct {
	Failure *struct {
		Code string `json:"code"`
	} `json:"failure"`
	Certificate *struct {
		Generation uint64 `json:"generation"`
		NotAfter   int64  `json:"not_after"`
	} `json:"certificate"`
}

// certificate enrolls the node, renews its certificate and delivers it.
func (r *meshNativeRelay) certificate(ctx context.Context, control meshNativeControl, networkID string, network *meshNativeNetwork, status json.RawMessage) {
	var report meshNativeReport
	if len(status) == 0 || json.Unmarshal(status, &report) != nil {
		return
	}
	now := r.now()
	var held uint64
	var renew, expired bool
	if certificate := report.Certificate; certificate != nil {
		held = certificate.Generation
		renew = !now.Before(r.renewAt(network, networkID, held, time.Unix(certificate.NotAfter, 0)))
		expired = !now.Before(time.Unix(certificate.NotAfter, 0))
	}
	if network.stopped || now.Before(network.certAt) {
		return
	}
	logger := r.logger().WithField("network_id", networkID)

	if !network.submittedAt.IsZero() {
		// A request waits: Control delivers once a graph lists it.
		delivery, ok, err := r.deliverCertificate(ctx, control, networkID, network, report.Certificate != nil, held)
		switch {
		case ok && delivery.Generation > network.heldBefore:
			network.submittedAt, network.certFails = time.Time{}, 0
			r.setRefused(network, "")
			return
		case err != nil:
			logger.WithError(err).Debug("Could not get the certificate")
		}
		waited := now.Sub(network.submittedAt)
		network.certAt = now.Add(meshNativeStep)
		if waited > meshNativeQuick {
			network.certAt = now.Add(time.Minute)
		}
		if waited > meshNativePoll {
			network.submittedAt = time.Time{}
		}
		return
	}

	pending := report.Failure != nil && report.Failure.Code == "certificate_pending"
	if report.Certificate != nil && !renew && !expired && !pending && now.Before(network.checkAt) {
		return
	}
	network.checkAt = now.Add(jittered(meshNativePoll))
	// Read the certificate first: an answer may have been lost.
	delivery, ok, err := r.deliverCertificate(ctx, control, networkID, network, report.Certificate != nil, held)
	switch {
	case errors.Is(err, vCore.ErrMeshNativeRefused):
		// Not for this node's keys: request one.
	case err != nil:
		r.failCertificate(network, agentapi.MeshNativeCode(err), err)
		return
	case ok && (delivery.Generation > held || (!renew && !expired)):
		network.certFails = 0
		network.certAt = now.Add(time.Minute)
		r.setRefused(network, "")
		return
	}
	err = r.request(ctx, control, networkID)
	if agentapi.MeshNativeCode(err) == agentcontrol.ErrorCodeMeshNonceInvalid {
		err = r.request(ctx, control, networkID)
	}
	if err != nil {
		r.failCertificate(network, agentapi.MeshNativeCode(err), err)
		return
	}
	network.submittedAt, network.heldBefore, network.certAt = now, held, now.Add(meshNativeStep)
	r.setRefused(network, "")
}

// deliverCertificate gives the kernel Control's certificate; ok is false
// while there is none. One the kernel uses already is not sent again; held is
// the generation it uses.
func (r *meshNativeRelay) deliverCertificate(ctx context.Context, control meshNativeControl, networkID string, network *meshNativeNetwork, holds bool, held uint64) (delivery panel.MeshNativeDelivery, ok bool, err error) {
	certificate, err := control.Certificate(ctx, networkID)
	if err != nil || len(certificate) == 0 {
		return delivery, false, err
	}
	known := holds && bytes.Equal(network.delivered, certificate)
	if known && held >= network.delivery.Generation {
		return network.delivery, true, nil
	}
	delivery, err = r.kernel.MeshNativeCertificate(ctx, networkID, certificate)
	if err != nil {
		return delivery, false, err
	}
	network.delivered, network.delivery = certificate, delivery
	if !known {
		r.logger().WithField("network_id", networkID).WithField("generation", delivery.Generation).Info("Delivered the native mesh certificate")
	}
	return delivery, true, nil
}

// request submits one enrollment or renewal request with fresh parameters.
func (r *meshNativeRelay) request(ctx context.Context, control meshNativeControl, networkID string) error {
	parameters, err := control.Parameters(ctx, networkID)
	if err != nil {
		return err
	}
	request, err := r.kernel.MeshNativeRequest(ctx, parameters)
	if err != nil {
		return err
	}
	return control.RequestCertificate(ctx, networkID, request)
}

// failCertificate waits as Control's code asks.
func (r *meshNativeRelay) failCertificate(network *meshNativeNetwork, code string, err error) {
	now := r.now()
	network.certFails++
	network.certAt = now.Add(jittered(meshNativePoll))
	switch code {
	case agentcontrol.ErrorCodeMeshMemberSuspended, agentcontrol.ErrorCodeMeshNativeDisabling, agentcontrol.ErrorCodeMeshNotFound:
		network.stopped = true
	case agentcontrol.ErrorCodeMeshRateLimited:
		network.certAt = now.Add(jittered(time.Minute))
	case agentcontrol.ErrorCodeMeshGenerationConflict:
		network.certAt = now.Add(backoff(network.certFails))
	}
	switch code {
	case agentcontrol.ErrorCodeMeshInvalidRequest, agentcontrol.ErrorCodeMeshGenerationConflict,
		agentcontrol.ErrorCodeMeshKeyConflict, agentcontrol.ErrorCodeMeshMemberSuspended:
		r.setRefused(network, code)
	}
	r.logger().WithError(err).WithField("error_code", code).Warn("Could not get a native mesh certificate")
}

func (r *meshNativeRelay) setRefused(network *meshNativeNetwork, code string) {
	r.mu.Lock()
	changed := network.refused != code
	network.refused = code
	r.mu.Unlock()
	if changed {
		r.component.signal()
	}
}

// annotate completes a network's status: a certificate Control refused is
// certificate_refused, and an alert the native status already gives is not
// repeated.
func (r *meshNativeRelay) annotate(network panel.MeshNetwork, entry *panel.MeshNetworkStatus) {
	if len(entry.Native) == 0 {
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(entry.Native, &fields) != nil || fields == nil {
		return
	}
	var failure *panel.MeshFailure
	_ = json.Unmarshal(fields["failure"], &failure)

	refused := ""
	r.mu.Lock()
	if state := r.networks[network.NativeSection().NetworkID]; state != nil {
		refused = state.refused
	}
	r.mu.Unlock()
	if refused != "" && (failure == nil || failure.Code == "certificate_pending" || failure.Code == "certificate_expired") {
		failure = &panel.MeshFailure{Code: "certificate_refused", Detail: refused}
		raw, err := json.Marshal(map[string]string{"code": failure.Code, "detail": failure.Detail})
		if err != nil {
			return
		}
		fields["failure"] = raw
		if entry.Native, err = json.Marshal(fields); err != nil {
			return
		}
	}
	if failure == nil {
		return
	}
	var alerts []panel.MeshAlert
	for _, alert := range entry.Alerts {
		if alert.Code != failure.Code {
			alerts = append(alerts, alert)
		}
	}
	entry.Alerts = alerts
}

// defaultMeshNativePath records the renewal times in the Agent's state
// directory.
func defaultMeshNativePath() string {
	return filepath.Join(layout.StateDir, "mesh", "native.json")
}

type meshNativeRenewal struct {
	Generation uint64 `json:"generation"`
	RenewAt    int64  `json:"renew_at"`
}

// renewAt is halfway from when a certificate is first seen to its end. It is
// recorded, so that restarts do not move it, and kept in memory, so that it
// stands when the record cannot be written. A time not before the end comes
// from a clock that was wrong and is not used.
func (r *meshNativeRelay) renewAt(network *meshNativeNetwork, networkID string, generation uint64, notAfter time.Time) time.Time {
	now := r.now()
	if !now.Before(notAfter) {
		return now
	}
	valid := func(renewal meshNativeRenewal) bool {
		return renewal.Generation == generation && renewal.RenewAt > 0 && renewal.RenewAt < notAfter.Unix()
	}
	if valid(network.renewal) {
		return time.Unix(network.renewal.RenewAt, 0)
	}
	path := r.renewPath
	if path == "" {
		path = defaultMeshNativePath()
	}
	record := map[string]meshNativeRenewal{}
	if raw, err := os.ReadFile(path); err == nil { // #nosec G304 -- the Agent's own state file.
		if json.Unmarshal(raw, &record) != nil || record == nil {
			record = map[string]meshNativeRenewal{}
		}
	}
	if known := record[networkID]; valid(known) {
		network.renewal = known
		return time.Unix(known.RenewAt, 0)
	}
	at := now.Add(notAfter.Sub(now) / 2)
	network.renewal = meshNativeRenewal{Generation: generation, RenewAt: at.Unix()}
	record[networkID] = network.renewal
	raw, err := json.Marshal(record)
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
			err = os.WriteFile(path, raw, 0o600)
		}
	}
	if err != nil {
		r.logger().WithError(err).Warn("Could not record the certificate renewal time")
	}
	return at
}
