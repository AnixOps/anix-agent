package anxserver

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AnixOps/anix-agent/v5/anxmtls"
	anxmgmtpb "github.com/AnixOps/anix-agent/v5/api/anxmgmt/v1"
	networkv1 "github.com/AnixOps/anix-control/sdk/api/network/v1"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

// Files in the Manager's directory.
const (
	keyFile    = "server.key"
	publicFile = "server.pub"
	// ReverseA2KeyFile is the key of anx-node's reverse rendezvous
	// (anx_line.reverse_a2_key), with its public half beside it. It starts
	// as a copy of the server key and never rotates, so l2 egresses that
	// were handed its public half keep working when the server key rotates.
	ReverseA2KeyFile   = "reverse-a2.key"
	reverseA2PublicKey = "reverse-a2.pub"
)

// ReverseA2PublicKind is the kind the reverse rendezvous key is reported under
// (NetworkStatus public_keys); Control hands it to l2 egresses as
// server_public.
const ReverseA2PublicKind = "anx_reverse_a2"

// Supervision timings.
var (
	// readyTimeout bounds how long a started process may take to answer on
	// its management endpoint.
	readyTimeout = 10 * time.Second
	readyPoll    = 200 * time.Millisecond
	rpcTimeout   = 5 * time.Second
	// restartDelay grows from its first to its last value while a process
	// keeps failing.
	restartDelays = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second}
)

// Process is a started anx-server.
type Process interface {
	// Done is closed when the process has exited; Err then tells why.
	Done() <-chan struct{}
	Err() error
	// Stop ends the process and waits for it.
	Stop()
}

// Launcher starts binary with args.
type Launcher func(binary string, args []string) (Process, error)

// Connector opens the management client of the process at addr, with
// creds (nil: plaintext).
type Connector func(addr string, creds credentials.TransportCredentials) (anxmgmtpb.ManagementClient, func() error, error)

// Runner runs a command and answers its standard output (keygen).
type Runner func(name string, args ...string) ([]byte, error)

// Manager runs the accepting anx_line ends.
type Manager struct {
	// Binary is the anx-server executable, Dir its directory (server key).
	Binary string
	Dir    string
	// Launch, Connect and Run reach the host; nil uses the real one.
	Launch  Launcher
	Connect Connector
	Run     Runner
	// Buffers lets the host's sockets have QUICSocketBuffer bytes before a
	// QUIC listener starts; nil leaves the host alone.
	Buffers func() error
	// MTLS secures each process's loopback management API with mutual
	// TLS: a one-off CA per process start, the Agent holds
	// the client certificate. Set it when Binary supports it
	// (anxmtls.Supports with anxmtls.ServerMarker).
	MTLS bool
	// PrivateTargets: Binary takes private targets per link
	// (User.private_targets; PrivateTargetsMarker). Without it the private
	// targets of the plan are not passed on and stay refused.
	PrivateTargets bool

	mu      sync.Mutex
	servers map[listener]*server
}

// PublicKey answers the server's public key, generating the key pair the
// first time.
func (m *Manager) PublicKey() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.publicKey()
}

// publicKey reads server.pub each time: a key rotation (rotate.go)
// replaces it once every process serves the new key.
func (m *Manager) publicKey() (string, error) {
	key, pub := filepath.Join(m.Dir, keyFile), filepath.Join(m.Dir, publicFile)
	if data, err := os.ReadFile(pub); err == nil {
		if _, keyErr := os.Stat(key); keyErr == nil {
			if public := strings.TrimSpace(string(data)); public != "" {
				return public, nil
			}
		}
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return "", fmt.Errorf("anx-server directory: %w", err)
	}
	// A key without its public half is made again: the dialing ends get
	// the new public key with the next plan.
	_ = os.Remove(key)
	out, err := m.run()(m.Binary, "keygen", key)
	if err != nil {
		return "", fmt.Errorf("anx-server keygen: %w", err)
	}
	public := ""
	for _, line := range strings.Split(string(out), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "public:"); ok {
			public = strings.TrimSpace(value)
		}
	}
	if public == "" {
		return "", errors.New("anx-server keygen printed no public key")
	}
	if err := os.WriteFile(pub, []byte(public+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("anx-server public key: %w", err)
	}
	return public, nil
}

// ReverseA2PublicKey answers the public key of the reverse A2 key, making
// the key first as a copy of the server key (so an existing rendezvous keeps
// the key its egresses pinned).
func (m *Manager) ReverseA2PublicKey() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reverseA2PublicKey()
}

func (m *Manager) reverseA2PublicKey() (string, error) {
	key, pub := filepath.Join(m.Dir, ReverseA2KeyFile), filepath.Join(m.Dir, reverseA2PublicKey)
	if data, err := os.ReadFile(pub); err == nil {
		if _, keyErr := os.Stat(key); keyErr == nil {
			if public := strings.TrimSpace(string(data)); public != "" {
				return public, nil
			}
		}
	}
	public, err := m.publicKey()
	if err != nil {
		return "", err
	}
	secret, err := os.ReadFile(filepath.Join(m.Dir, keyFile))
	if err != nil {
		return "", fmt.Errorf("anx-server key: %w", err)
	}
	// The public half last: it marks the copy complete.
	if err := writeFileAtomic(key, secret); err != nil {
		return "", fmt.Errorf("reverse A2 key: %w", err)
	}
	if err := writeFileAtomic(pub, []byte(public+"\n")); err != nil {
		return "", fmt.Errorf("reverse A2 public key: %w", err)
	}
	return public, nil
}

// writeFileAtomic writes data to path through a temporary file, mode 0600.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Apply runs exactly accepts: processes whose listener is gone stop, new
// ones start, and each running process admits exactly its links. Processes
// start and admit links in the background; Status tells how they are.
func (m *Manager) Apply(accepts []Accept) error {
	groups, err := group(accepts)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(groups) > 0 {
		if _, err := m.publicKey(); err != nil {
			return err
		}
	}
	if m.Buffers != nil {
		for l := range groups {
			if l.QUIC != "" {
				if err := m.Buffers(); err != nil {
					// anx-server still runs, with the buffer the kernel allows.
					log.WithError(err).Warn("Could not raise the host's socket buffer limits for anx-server's QUIC listener")
				}
				break
			}
		}
	}
	if m.servers == nil {
		m.servers = map[listener]*server{}
	}
	for l, s := range m.servers {
		if _, keep := groups[l]; !keep {
			s.close()
			delete(m.servers, l)
		}
	}
	for l, group := range groups {
		s := m.servers[l]
		if s == nil {
			s = m.newServer(l)
			m.servers[l] = s
			s.want(group)
			go s.run()
			continue
		}
		s.want(group)
	}
	m.warnTargets(accepts)
	return nil
}

// warnTargets says which private targets of accepts are not granted, once
// per applied plan.
func (m *Manager) warnTargets(accepts []Accept) {
	unsupported := false
	for _, accept := range accepts {
		unsupported = unsupported || !m.PrivateTargets && len(accept.PrivateTargets) > 0
		if len(accept.SkippedTargets) > 0 {
			log.WithFields(log.Fields{"component": "anx-server", "transport": accept.Transport, "targets": accept.SkippedTargets}).
				Warn("Private targets must be a host name or a private address with a port: these are not granted")
		}
	}
	if unsupported {
		log.WithField("component", "anx-server").Warn("This anx-server does not take private targets: the plan's private targets stay refused")
	}
}

// Close stops every process.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for l, s := range m.servers {
		s.close()
		delete(m.servers, l)
	}
}

// Status answers one component per accepted transport, in id order.
func (m *Manager) Status() []*networkv1.ComponentStatus {
	m.mu.Lock()
	servers := make([]*server, 0, len(m.servers))
	for _, s := range m.servers {
		servers = append(servers, s)
	}
	m.mu.Unlock()
	var components []*networkv1.ComponentStatus
	for _, s := range servers {
		components = append(components, s.status()...)
	}
	sort.Slice(components, func(i, j int) bool { return components[i].GetId() < components[j].GetId() })
	return components
}

func (m *Manager) run() Runner {
	if m.Run != nil {
		return m.Run
	}
	return run
}

func (m *Manager) newServer(l listener) *server {
	launch, connect := m.Launch, m.Connect
	if launch == nil {
		launch = launchProcess
	}
	if connect == nil {
		connect = connectGRPC
	}
	return &server{
		listener: l, binary: m.Binary, key: filepath.Join(m.Dir, keyFile), launch: launch, connect: connect, mtls: m.MTLS,
		privateTargets: m.PrivateTargets,
		wake:           make(chan struct{}, 1), stop: make(chan struct{}), stopped: make(chan struct{}),
	}
}

// server supervises the process of one listener.
type server struct {
	listener listener
	binary   string
	key      string
	launch   Launcher
	connect  Connector
	mtls     bool
	// privateTargets: the binary takes private targets per link.
	privateTargets bool

	mu sync.Mutex
	// wanted are the accepts the process serves.
	wanted []Accept
	// state is the process's: ready once its links are admitted, detail
	// says what is wrong otherwise.
	ready  bool
	detail string
	since  time.Time
	// client is the process's management endpoint while it runs.
	client anxmgmtpb.ManagementClient

	wake    chan struct{}
	stop    chan struct{}
	stopped chan struct{}
	once    sync.Once
}

func (s *server) logger() *log.Entry {
	return log.WithFields(log.Fields{"component": "anx-server", "tcp": s.listener.TCP, "quic": s.listener.QUIC, "faketcp": s.listener.FakeTCP})
}

func (s *server) want(accepts []Accept) {
	s.mu.Lock()
	s.wanted = accepts
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *server) close() {
	s.once.Do(func() {
		close(s.stop)
		<-s.stopped
	})
}

func (s *server) setState(ready bool, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready != ready || s.detail != detail || s.since.IsZero() {
		s.since = time.Now()
	}
	s.ready, s.detail = ready, detail
}

func (s *server) setClient(client anxmgmtpb.ManagementClient) {
	s.mu.Lock()
	s.client = client
	s.mu.Unlock()
}

// linkStats answers the process's LinkStats by link id, empty when it is
// not running or does not answer.
func (s *server) linkStats(client anxmgmtpb.ManagementClient) map[string]*anxmgmtpb.LinkStat {
	if client == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), statsTimeout)
	defer cancel()
	answer, err := client.LinkStats(ctx, &anxmgmtpb.LinkStatsRequest{})
	if err != nil {
		return nil
	}
	stats := make(map[string]*anxmgmtpb.LinkStat, len(answer.GetLinks()))
	for _, stat := range answer.GetLinks() {
		stats[stat.GetLinkId()] = stat
	}
	return stats
}

// statsTimeout bounds the link stats a status asks the process for.
const statsTimeout = 2 * time.Second

// withStat adds what the process measured of the link: its carrier, round
// trip and loss, once it is connected (links connect on their first flow).
func withStat(component *networkv1.ComponentStatus, stat *anxmgmtpb.LinkStat) *networkv1.ComponentStatus {
	if stat == nil || !stat.GetConnected() {
		return component
	}
	component.Carrier = stat.GetCarrier()
	component.RttMs = stat.GetRttMs()
	if component.RttMs == 0 {
		// Without a measured round trip, the carrier's last probe time
		// stands in for it.
		for _, probe := range stat.GetProbes() {
			if probe.GetCarrier() == stat.GetCarrier() && probe.GetOk() && probe.GetHandshakeMs() > 0 {
				component.RttMs = probe.GetHandshakeMs()
			}
		}
	}
	if sent := stat.GetSentPackets(); sent > 0 {
		component.LossPpm = uint32(min(stat.GetLostPackets()*1_000_000/sent, 1_000_000)) // #nosec G115 -- clamped.
	}
	return component
}

func (s *server) status() []*networkv1.ComponentStatus {
	s.mu.Lock()
	state := networkv1.ComponentState_COMPONENT_STATE_DOWN
	if s.ready {
		state = networkv1.ComponentState_COMPONENT_STATE_APPLIED
	}
	wanted, detail, since, client := s.wanted, s.detail, s.since, s.client
	s.mu.Unlock()
	var stats map[string]*anxmgmtpb.LinkStat
	if state == networkv1.ComponentState_COMPONENT_STATE_APPLIED {
		stats = s.linkStats(client)
	}
	var components []*networkv1.ComponentStatus
	relayed := map[string]bool{}
	for _, accept := range wanted {
		components = append(components, withStat(&networkv1.ComponentStatus{
			Component: networkv1.Component_COMPONENT_TRANSPORT, Id: accept.Transport, State: state,
			Detail: detail, ChangedAtUnixMs: since.UnixMilli(),
		}, stats[accept.LinkID]))
		// The dialing transport a relay hop relays into is this process's.
		if next := accept.Next.GetLinkId(); next != "" && !relayed[next] {
			relayed[next] = true
			components = append(components, withStat(&networkv1.ComponentStatus{
				Component: networkv1.Component_COMPONENT_TRANSPORT, Id: next, State: state,
				Detail: detail, ChangedAtUnixMs: since.UnixMilli(),
			}, stats[next]))
		}
	}
	return components
}

// run starts the process and keeps it running until close, admitting the
// wanted links after each start and after each want.
func (s *server) run() {
	defer close(s.stopped)
	failures := 0
	for {
		err := s.serve()
		if err == nil {
			return
		}
		s.setState(false, err.Error())
		s.logger().WithError(err).Warn("anx-server is down")
		delay := restartDelays[min(failures, len(restartDelays)-1)]
		failures++
		select {
		case <-s.stop:
			return
		case <-time.After(delay):
		}
	}
}

// serve runs one process: nil when closed, the reason it ended otherwise.
func (s *server) serve() error {
	mgmt, err := freePort()
	if err != nil {
		return err
	}
	args := []string{"run", "--key", s.key, "--mgmt", mgmt}
	var creds credentials.TransportCredentials
	if s.mtls {
		dir, err := os.MkdirTemp(filepath.Dir(s.key), "mgmt-")
		if err != nil {
			return fmt.Errorf("management mTLS: %w", err)
		}
		defer os.RemoveAll(dir)
		files, client, err := anxmtls.Generate(dir, "127.0.0.1")
		if err != nil {
			return fmt.Errorf("management mTLS: %w", err)
		}
		creds = client
		args = append(args, "--mgmt-tls-cert", files.Cert, "--mgmt-tls-key", files.Key, "--mgmt-client-ca", files.ClientCA)
	}
	if !s.listener.L2 {
		// anx-server always runs its --listen listener: an l1 server keeps
		// it on loopback, out of the hop ingress's way.
		jacket, err := freePort()
		if err != nil {
			return err
		}
		args = append(args, "--listen", jacket)
	}
	args = append(args, s.listener.args()...)
	process, err := s.launch(s.binary, args)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	defer process.Stop()
	client, closeClient, err := s.connect(mgmt, creds)
	if err != nil {
		return fmt.Errorf("management endpoint: %w", err)
	}
	s.setClient(client)
	defer func() {
		s.setClient(nil)
		_ = closeClient()
	}()
	admitted := map[string]admitted{}
	relay := &relaying{links: map[string]*anxmgmtpb.Link{}}
	var dials []*anxmgmtpb.ReverseDial
	first := true
	for {
		err := s.admit(client, admitted, process, first)
		if err == nil {
			err = s.relay(client, admitted, relay)
		}
		if err == nil {
			dials, err = s.dial(client, dials)
		}
		if err != nil {
			select {
			case <-process.Done():
				return exited(process)
			default:
			}
			return err
		}
		first = false
		s.setState(true, "")
		select {
		case <-s.stop:
			return nil
		case <-process.Done():
			return exited(process)
		case <-s.wake:
		}
	}
}

func exited(process Process) error {
	if err := process.Err(); err != nil {
		return fmt.Errorf("exited: %w", err)
	}
	return errors.New("exited")
}

// admitted is a link the process admits.
type admitted struct {
	key    []byte
	userID []byte
	// targets are the private targets granted to it.
	targets []string
}

// grants are the private targets to send for accept.
func (s *server) grants(accept Accept) []string {
	if !s.privateTargets {
		return nil
	}
	return accept.PrivateTargets
}

// admit makes the process admit exactly the wanted links, each with its
// private targets: a link whose targets alone changed is added again,
// which replaces them. The first call after a start retries until the
// process answers.
func (s *server) admit(client anxmgmtpb.ManagementClient, current map[string]admitted, process Process, first bool) error {
	s.mu.Lock()
	wanted := s.wanted
	s.mu.Unlock()
	keep := map[string]bool{}
	var add []*anxmgmtpb.User
	var adding []Accept
	for _, accept := range wanted {
		targets := s.grants(accept)
		if have, ok := current[accept.LinkID]; ok && bytes.Equal(have.key, accept.LinkKey) {
			keep[accept.LinkID] = true
			if slices.Equal(have.targets, targets) {
				continue
			}
		}
		add = append(add, &anxmgmtpb.User{UserKey: accept.LinkKey, ExternalId: accept.LinkID, PrivateTargets: targets})
		adding = append(adding, accept)
	}
	var remove [][]byte
	var removing []string
	for link, have := range current {
		if !keep[link] {
			remove = append(remove, have.userID)
			removing = append(removing, link)
		}
	}
	if len(remove) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
		_, err := client.RemoveUsers(ctx, &anxmgmtpb.RemoveUsersRequest{UserIds: remove})
		cancel()
		if err != nil {
			return fmt.Errorf("remove links: %w", err)
		}
		for _, link := range removing {
			delete(current, link)
		}
	}
	if len(add) == 0 && !first {
		return nil
	}
	deadline := time.Now().Add(readyTimeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
		answer, err := client.AddUsers(ctx, &anxmgmtpb.AddUsersRequest{Users: add})
		cancel()
		if err == nil {
			ids := answer.GetUserIds()
			if len(ids) != len(adding) {
				return fmt.Errorf("add links: %d user ids for %d links", len(ids), len(adding))
			}
			for i, accept := range adding {
				current[accept.LinkID] = admitted{key: accept.LinkKey, userID: ids[i], targets: s.grants(accept)}
			}
			return nil
		}
		if !first || time.Now().After(deadline) {
			return fmt.Errorf("add links: %w", err)
		}
		select {
		case <-process.Done():
			return exited(process)
		case <-s.stop:
			return errors.New("closed")
		case <-time.After(readyPoll):
		}
	}
}

// relaying is what a process relays: the links it holds and its route
// table, user id (hex) to link id.
type relaying struct {
	links  map[string]*anxmgmtpb.Link
	routes map[string]string
	set    bool
}

// relay makes the process hold exactly the links the wanted accepts relay
// into and route each such accept's link there (SetLinkRoutes). The
// admitted links are current.
func (s *server) relay(client anxmgmtpb.ManagementClient, current map[string]admitted, state *relaying) error {
	s.mu.Lock()
	wanted := s.wanted
	s.mu.Unlock()
	links := map[string]*anxmgmtpb.Link{}
	routes := map[string]string{}
	var table []*anxmgmtpb.LinkRoute
	for _, accept := range wanted {
		if accept.Next == nil {
			continue
		}
		if _, ok := links[accept.Next.GetLinkId()]; !ok {
			links[accept.Next.GetLinkId()] = accept.Next
		}
		have, ok := current[accept.LinkID]
		if !ok {
			return fmt.Errorf("relay %s: the link is not admitted", accept.Transport)
		}
		routes[hex.EncodeToString(have.userID)] = accept.Next.GetLinkId()
		table = append(table, &anxmgmtpb.LinkRoute{UserId: have.userID, LinkId: accept.Next.GetLinkId()})
	}
	var remove []string
	for id, link := range state.links {
		if want, ok := links[id]; !ok || !proto.Equal(want, link) {
			remove = append(remove, id)
		}
	}
	var add []*anxmgmtpb.Link
	for id, link := range links {
		if have, ok := state.links[id]; !ok || !proto.Equal(have, link) {
			add = append(add, link)
		}
	}
	if len(remove)+len(add) == 0 && maps.Equal(routes, state.routes) && (state.set || len(routes) == 0) {
		return nil
	}
	sort.Strings(remove)
	sort.Slice(add, func(i, j int) bool { return add[i].GetLinkId() < add[j].GetLinkId() })
	sort.Slice(table, func(i, j int) bool { return bytes.Compare(table[i].GetUserId(), table[j].GetUserId()) < 0 })
	call := func(do func(ctx context.Context) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
		defer cancel()
		return do(ctx)
	}
	if len(remove) > 0 {
		// No route may name a link that goes: clear them first.
		if err := call(func(ctx context.Context) error {
			_, err := client.SetLinkRoutes(ctx, &anxmgmtpb.SetLinkRoutesRequest{})
			return err
		}); err != nil {
			return fmt.Errorf("clear link routes: %w", err)
		}
		state.set = false
		if err := call(func(ctx context.Context) error {
			_, err := client.RemoveLinks(ctx, &anxmgmtpb.RemoveLinksRequest{LinkIds: remove})
			return err
		}); err != nil {
			return fmt.Errorf("remove relay links: %w", err)
		}
		for _, id := range remove {
			delete(state.links, id)
		}
	}
	if len(add) > 0 {
		if err := call(func(ctx context.Context) error {
			_, err := client.AddLinks(ctx, &anxmgmtpb.AddLinksRequest{Links: add})
			return err
		}); err != nil {
			return fmt.Errorf("add relay links: %w", err)
		}
		for _, link := range add {
			state.links[link.GetLinkId()] = link
		}
	}
	if err := call(func(ctx context.Context) error {
		_, err := client.SetLinkRoutes(ctx, &anxmgmtpb.SetLinkRoutesRequest{Routes: table})
		return err
	}); err != nil {
		return fmt.Errorf("set link routes: %w", err)
	}
	state.routes, state.set = routes, true
	return nil
}

// dial makes the process keep exactly the reverse dials of the wanted
// accepts (SetReverseDials), given those it keeps; it
// answers the dials it keeps now.
func (s *server) dial(client anxmgmtpb.ManagementClient, current []*anxmgmtpb.ReverseDial) ([]*anxmgmtpb.ReverseDial, error) {
	s.mu.Lock()
	wanted := s.wanted
	s.mu.Unlock()
	var dials []*anxmgmtpb.ReverseDial
	for _, accept := range wanted {
		if accept.ReverseDial == "" {
			continue
		}
		// Idle 0 is anx-server's default number of idle connections (1
		// for an l2 dial-back).
		dial := &anxmgmtpb.ReverseDial{DialId: accept.Transport, Addr: accept.ReverseDial, LinkKey: accept.LinkKey,
			Quic: accept.ReverseQUIC, Faketcp: accept.ReverseFakeTCP}
		if accept.L2 {
			// An l2 dial-back: the first server name is the SNI.
			dial.A2ServerName, _, _ = strings.Cut(accept.ServerName, ",")
			dial.HubPublic = accept.HubPublic
		}
		dials = append(dials, dial)
	}
	sort.Slice(dials, func(i, j int) bool { return dials[i].GetDialId() < dials[j].GetDialId() })
	same := len(dials) == len(current)
	for i := 0; same && i < len(dials); i++ {
		same = proto.Equal(dials[i], current[i])
	}
	// A fresh process starts with none (current is nil).
	if same {
		return current, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()
	if _, err := client.SetReverseDials(ctx, &anxmgmtpb.SetReverseDialsRequest{Dials: dials}); err != nil {
		return current, fmt.Errorf("set reverse dials: %w", err)
	}
	return dials, nil
}

// freePort answers a free loopback TCP address.
func freePort() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	address := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(address.Port)), nil
}

func connectGRPC(addr string, creds credentials.TransportCredentials) (anxmgmtpb.ManagementClient, func() error, error) {
	if creds == nil {
		creds = insecure.NewCredentials()
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, nil, err
	}
	return anxmgmtpb.NewManagementClient(conn), conn.Close, nil
}
