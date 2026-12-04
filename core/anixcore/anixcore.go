// Package anixcore drives the AnixOps node kernel, `anixcore` from
// networkcore_anixops, as an agent core. The core runs `anixcore run` with
// a generated config (or connects to one already running) and maps the core
// interface onto anixcore's local management API: one anixcore inbound per
// node tag, panel users by id, traffic slices and online IPs read back.
package anixcore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/AnixOps/anix-agent/v5/anxmtls"
	"github.com/AnixOps/anix-agent/v5/anxserver"
	anxmgmtpb "github.com/AnixOps/anix-agent/v5/api/anxmgmt/v1"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/conf"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/credentials"
)

const coreType = "anixcore"

// lineSupportsMTLS reports whether the anx-node at binary (a path or a
// name on PATH) knows `anx_line.mgmt_tls`; older releases reject it.
var lineSupportsMTLS = func(binary string) bool {
	if path, err := exec.LookPath(binary); err == nil {
		binary = path
	}
	return anxmtls.Supports(binary, anxmtls.NodeMarker)
}

// configOnStdin reports whether the anx-node at binary reads its config from
// stdin (`run -c -`), so that no file on the node holds it.
var configOnStdin = func(binary string) bool {
	if path, err := exec.LookPath(binary); err == nil {
		binary = path
	}
	return anxmtls.Supports(binary, []byte("features: config-stdin"))
}

// meshLegacyForwardingConfigSupported checks for the exact startup feature.
func meshLegacyForwardingConfigSupported(binary string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	version, err := exec.CommandContext(ctx, binary, "version").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(version), "\n") {
		if features, found := strings.CutPrefix(line, "features:"); found {
			for _, feature := range strings.Fields(features) {
				if feature == "mesh-legacy-forwarding-config" {
					return true
				}
			}
		}
	}
	return false
}

// revokesLicenses reports whether the anx-node at binary knows the
// inbound's license_revoked; older releases refuse the whole inbound.
var revokesLicenses = func(binary string) bool {
	if path, err := exec.LookPath(binary); err == nil {
		binary = path
	}
	return anxmtls.Supports(binary, []byte("license_revoked entries"))
}

var (
	_ vCore.Core                 = (*Core)(nil)
	_ vCore.OnlineDeviceProvider = (*Core)(nil)
)

func init() {
	vCore.Register(coreType, New)
}

// node is what the core keeps per tag so a restarted anixcore can be given
// its nodes and users again.
type node struct {
	info    *panel.NodeInfo
	inbound map[string]any
	users   map[string]apiUser
	// created is false while a Shadowsocks node waits for its first users:
	// anixcore picks the multi-user mode when the inbound is created.
	created bool
	// ingress is the network-model ingress the inbound joins, "" for none.
	ingress string
}

type Core struct {
	config *conf.AnixcoreConfig

	mu     sync.Mutex
	client *client
	nodes  map[string]*node
	// egress is the last configuration ApplyEgress sent, nil for none.
	egress *panel.EgressConfig
	// qos is the traffic priority configuration last given to anixcore
	// (ApplyQoS), nil before the first.
	qos json.RawMessage
	// rules are the block rules last given to anixcore (syncRules), nil
	// before the first.
	rules *rulesConfig
	// blockMainland is the exit policy (ApplyExitPolicy); warnedCIDRs
	// whether a kernel without block_cidrs was warned about.
	blockMainland, warnedCIDRs bool
	// network is the last plan ApplyNetwork sent, nil for none, and
	// ingresses its user ingresses by listen port.
	network   json.RawMessage
	ingresses map[int]string
	// line is anx-node's ANX-Line management client (AnxLine), nil
	// otherwise; links are the links it holds, wantedLinks those of the
	// last plan.
	line        anxmgmtpb.ManagementClient
	lineClose   func() error
	links       map[string]*anxmgmtpb.Link
	wantedLinks map[string]*anxmgmtpb.Link
	// linkEgress is the from egress of each link of the last plan: a link
	// whose egress moved (another uplink) is dialed again.
	linkEgress map[string]string
	// reverse is the rendezvous listener (`anx_line.reverse_listen`) the
	// started anx-node opens, Listen "" for none.
	reverse reverseListener
	// forwards are the forward inbounds anixcore runs for the plan's port
	// forwards, wantedForwards those of the last plan, by tag.
	forwards       map[string]map[string]any
	wantedForwards map[string]map[string]any
	// unsupportedProxies are the last plan's reverse proxies the kernel
	// cannot run (no reverse_proxy feature), by id.
	unsupportedProxies []string
	// proxies are the temporary proxies anixcore runs, wantedProxies
	// those of the last ApplyTemporaryProxies still to run, by tag.
	proxies, wantedProxies map[string]panel.TemporaryProxy
	// mesh is the networks of the last ApplyMesh, nil for none; the PUT
	// /v1/mesh body is made from them for the kernel's features at the
	// time, so a restarted, updated kernel gets what it now takes.
	mesh []panel.MeshNetwork
	// meshRegion is the region of the last SetMeshRegion, sent with mesh
	// to a kernel that takes it.
	meshRegion json.RawMessage
	// A supervised launch supplies a new local identity even if its mesh
	// instance ID is persisted by the kernel.
	meshKernelEpoch      uint64
	meshLegacyForwarding bool
	meshApplied          *meshPutInputs
	meshForwarding       meshForwardingState

	process *exec.Cmd
	stop    chan struct{}
	exited  chan struct{}
}

func New(c *conf.CoreConfig) (vCore.Core, error) {
	config := c.AnixcoreConfig
	if config == nil {
		config = conf.NewAnixcoreConfig()
	}
	return &Core{config: config, nodes: make(map[string]*node)}, nil
}

func (c *Core) Type() string {
	return coreType
}

func (c *Core) Protocols() []string {
	return []string{"shadowsocks", "trojan", "vless", "vmess", "hysteria2", "tuic", "iwan", "anytls", "snell", "anx"}
}

func (c *Core) Start() error {
	if c.config.ApiAddress != "" && c.config.ApiToken != "" {
		if c.config.AnxLine {
			if c.config.AnxLineApiAddress == "" {
				return errors.New("anixcore: AnxLine with ApiAddress needs AnxLineApiAddress")
			}
			var creds credentials.TransportCredentials
			if tls := c.config.AnxLineApiTLS; tls != nil {
				var err error
				if creds, err = anxmtls.Load(tls.CertFile, tls.KeyFile, tls.CAFile, tls.ServerName); err != nil {
					return fmt.Errorf("anixcore AnxLineApiTLS: %w", err)
				}
			}
			if err := c.connectLine(c.config.AnxLineApiAddress, creds); err != nil {
				return err
			}
		}
		c.client = newClient(c.config.ApiAddress, c.config.ApiToken)
		return c.waitReady()
	}
	if c.config.ApiAddress != "" || c.config.ApiToken != "" {
		return errors.New("anixcore: ApiAddress and ApiToken go together")
	}
	c.stop = make(chan struct{})
	return c.launch()
}

// connectLine opens the ANX-Line management client at addr (creds nil:
// plaintext); anx-node starts without links.
func (c *Core) connectLine(addr string, creds credentials.TransportCredentials) error {
	line, closeLine, err := connectLine(addr, creds)
	if err != nil {
		return fmt.Errorf("anx-node ANX-Line management api: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lineClose != nil {
		_ = c.lineClose()
	}
	c.line, c.lineClose, c.links = line, closeLine, nil
	return nil
}

// launch starts an anixcore process with a fresh token and API port.
func (c *Core) launch() error {
	address, err := freeLoopbackAddress()
	if err != nil {
		return err
	}
	token, err := randomToken()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.config.RuntimeDir, 0o700); err != nil {
		return fmt.Errorf("anixcore runtime dir: %w", err)
	}
	path := filepath.Join(c.config.RuntimeDir, "anixcore.json")
	config := map[string]any{
		"management":            map[string]any{"listen": address, "token": token},
		"allow_private_targets": c.config.AllowPrivateTargets,
	}
	// Keep false distinct from omission, including on supervised restart.
	if v := c.config.MeshRegions; v != nil {
		config["mesh_regions"] = *v
	}
	if v := c.config.MeshHostGroups; v != nil {
		config["mesh_host_groups"] = *v
	}
	if v := c.config.MeshBackbone; v != nil {
		config["mesh_backbone"] = *v
	}
	legacyForwarding := c.config.MeshLegacyForwarding && runtime.GOOS == "linux" &&
		meshLegacyForwardingConfigSupported(c.config.BinaryPath)
	if legacyForwarding {
		config["mesh_legacy_forwarding"] = true
	} else if c.config.MeshLegacyForwarding {
		log.WithField("core", coreType).Warn("Kernel does not advertise legacy forwarding startup support")
	}
	lineAddress := ""
	var lineCreds credentials.TransportCredentials
	if c.config.AnxLine {
		if lineAddress, err = freeLoopbackAddress(); err != nil {
			return err
		}
		line := map[string]any{"mgmt_listen": lineAddress}
		// A release that knows mgmt_tls gets an mTLS management API: a
		// one-off bundle per start, the client half here.
		if lineSupportsMTLS(c.config.BinaryPath) {
			files, creds, err := anxmtls.Generate(filepath.Join(c.config.RuntimeDir, "anx-line-mgmt"), "127.0.0.1")
			if err != nil {
				return fmt.Errorf("anx_line management mTLS: %w", err)
			}
			line["mgmt_tls"] = map[string]any{"cert_file": files.Cert, "key_file": files.Key, "client_ca_file": files.ClientCA}
			lineCreds = creds
		}
		c.mu.Lock()
		if c.reverse.Listen != "" {
			line["reverse_listen"] = c.reverse.Listen
			// The quic / faketcp dial-backs of reverse links; quic with
			// the UDP buffer of anx-server's QUIC listeners.
			if c.reverse.QUIC {
				line["reverse_quic"] = true
				line["reverse_quic_sockbuf"] = anxserver.QUICSocketBuffer
			}
			if c.reverse.FakeTCP {
				line["reverse_faketcp"] = true
			}
		}
		a2Listen, a2SNI := c.reverse.A2Listen, c.reverse.A2SNI
		c.mu.Unlock()
		if a2Listen != "" {
			// The rendezvous of reverse l2 links; its dest is the first
			// server name on 443. The key is a copy of the server key that
			// never rotates (anxserver.ReverseA2KeyFile).
			key, err := anxReverseA2KeyFile()
			if err != nil {
				return err
			}
			names := strings.Split(a2SNI, ",")
			line["reverse_a2_listen"] = a2Listen
			line["reverse_a2_key"] = key
			line["reverse_a2_sni"] = names
			line["reverse_a2_dest"] = net.JoinHostPort(names[0], "443")
		}
		config["anx_line"] = line
	}
	document, err := json.Marshal(config)
	if err != nil {
		return err
	}
	process := exec.Command(c.config.BinaryPath, "run", "-c", "-")
	if configOnStdin(c.config.BinaryPath) {
		process.Stdin = bytes.NewReader(document)
		_ = os.Remove(path) // what an earlier Agent wrote
	} else {
		if err := os.WriteFile(path, document, 0o600); err != nil {
			return fmt.Errorf("write anixcore config: %w", err)
		}
		process.Args[3] = path
	}
	process.Stdout = os.Stdout
	process.Stderr = os.Stderr
	if err := process.Start(); err != nil {
		return fmt.Errorf("start anixcore: %w", err)
	}
	exited := make(chan struct{})
	c.mu.Lock()
	c.client = newClient(address, token)
	c.meshKernelEpoch++
	c.meshLegacyForwarding = legacyForwarding
	c.meshApplied = nil
	c.meshForwarding = meshForwardingState{}
	c.process = process
	c.exited = exited
	c.mu.Unlock()
	go func() {
		err := process.Wait()
		close(exited)
		c.supervise(process, err)
	}()
	if err := c.waitReady(); err != nil {
		_ = process.Process.Kill()
		return err
	}
	if lineAddress != "" {
		if err := c.connectLine(lineAddress, lineCreds); err != nil {
			_ = process.Process.Kill()
			return err
		}
	}
	return nil
}

// supervise restarts an anixcore that exited on its own and gives it its
// nodes and users again.
func (c *Core) supervise(process *exec.Cmd, exitErr error) {
	select {
	case <-c.stop:
		return
	default:
	}
	c.mu.Lock()
	replaced := process != nil && c.process != process
	c.mu.Unlock()
	if replaced {
		// Stopped on purpose (reopen), which starts the next one.
		return
	}
	log.WithField("core", coreType).WithError(exitErr).Error("anixcore exited; restarting")
	for {
		delay := time.Duration(c.config.RestartDelaySeconds) * time.Second
		select {
		case <-c.stop:
			return
		case <-time.After(delay):
		}
		if err := c.launch(); err != nil {
			log.WithField("core", coreType).WithError(err).Error("restart anixcore")
			continue
		}
		if err := c.replay(); err != nil {
			log.WithField("core", coreType).WithError(err).Error("restore anixcore nodes")
		}
		return
	}
}

// replay adds the network plan, every known node with its users, and the
// egress routes to a fresh anixcore.
func (c *Core) replay() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var failed error
	// Links first: the plan's paths leave by them.
	c.links = nil
	if err := c.syncLinks(c.wantedLinks); err != nil {
		failed = errors.Join(failed, err)
	}
	if c.network != nil {
		if _, err := c.putNetwork(c.network); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	// Forwards after the plan: they leave by its egresses.
	c.forwards = nil
	if err := c.syncForwards(c.wantedForwards); err != nil {
		failed = errors.Join(failed, err)
	}
	for tag, n := range c.nodes {
		n.created = false
		if err := c.create(tag, n); err != nil {
			failed = errors.Join(failed, fmt.Errorf("%s: %w", tag, err))
		}
	}
	if c.egress != nil {
		if err := c.putEgress(c.egress); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	c.rules = nil
	if err := c.syncRules(); err != nil {
		failed = errors.Join(failed, err)
	}
	if c.qos != nil && !bytes.Equal(c.qos, offQoS) {
		if err := c.putQoS(c.qos); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	if err := c.replayTemporaryProxies(); err != nil {
		failed = errors.Join(failed, err)
	}
	if err := c.replayMesh(); err != nil {
		failed = errors.Join(failed, err)
	}
	return failed
}

func (c *Core) waitReady() error {
	timeout := time.Duration(c.config.StartTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := c.client.status(ctx)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("anixcore api is not ready: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (c *Core) Close() error {
	if c.stop != nil {
		select {
		case <-c.stop:
		default:
			close(c.stop)
		}
	}
	c.mu.Lock()
	process, exited := c.process, c.exited
	c.process = nil
	if c.lineClose != nil {
		_ = c.lineClose()
		c.line, c.lineClose = nil, nil
	}
	c.mu.Unlock()
	if process == nil {
		return nil
	}
	_ = process.Process.Signal(os.Interrupt)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		_ = process.Process.Kill()
		<-exited
	}
	return nil
}

func (c *Core) AddNode(tag string, info *panel.NodeInfo, options *conf.Options) error {
	inbound, err := inboundConfig(tag, info, options)
	if err != nil {
		return fmt.Errorf("anixcore node %s: %w", tag, err)
	}
	if _, ok := inbound["license_revoked"]; ok && !revokesLicenses(c.config.BinaryPath) {
		log.WithField("core", coreType).Warn("anx-node does not know license_revoked; revoked devices keep their licenses until they expire")
		delete(inbound, "license_revoked")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.nodes[tag]; exists {
		return fmt.Errorf("anixcore node %s already exists", tag)
	}
	n := &node{info: info, inbound: inbound, users: make(map[string]apiUser)}
	if info.Type == "snell" {
		// anixcore's Snell inbound serves anyone who holds the PSK while
		// it has no users: a user whose key nobody has keeps it checking
		// user keys before the first panel user and after the last.
		n.users[snellGuardUser] = apiUser{Name: snellGuardUser, Password: rand.Text()}
	}
	n.ingress = c.ingressOf(n)
	if info.Type != "shadowsocks" {
		if err := c.create(tag, n); err != nil {
			return fmt.Errorf("anixcore node %s: %w", tag, err)
		}
	}
	c.nodes[tag] = n
	if err := c.syncRules(); err != nil {
		log.WithField("core", coreType).WithError(err).Error("apply block rules")
	}
	return nil
}

// create adds n's inbound with its current users. A Shadowsocks node
// without users waits for them.
func (c *Core) create(tag string, n *node) error {
	if n.info.Type == "shadowsocks" && len(n.users) == 0 {
		return nil
	}
	inbound := make(map[string]any, len(n.inbound)+2)
	for key, value := range n.inbound {
		inbound[key] = value
	}
	if n.ingress != "" {
		inbound["ingress"] = n.ingress
	}
	users := make([]apiUser, 0, len(n.users))
	for _, user := range n.users {
		users = append(users, user)
	}
	inbound["users"] = c.client.forKernel(users)
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := c.client.addInbound(ctx, inbound); err != nil {
		return err
	}
	n.created = true
	return nil
}

func (c *Core) DelNode(tag string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.nodes[tag]
	if !ok {
		return nil
	}
	delete(c.nodes, tag)
	if err := c.syncRules(); err != nil {
		log.WithField("core", coreType).WithError(err).Error("apply block rules")
	}
	if !n.created {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := c.client.removeInbound(ctx, tag); err != nil && !isStatus(err, 404) {
		return fmt.Errorf("anixcore node %s: %w", tag, err)
	}
	return nil
}

func freeLoopbackAddress() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("pick anixcore api port: %w", err)
	}
	defer listener.Close()
	return listener.Addr().String(), nil
}

func randomToken() (string, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return "", err
	}
	return hex.EncodeToString(token), nil
}
