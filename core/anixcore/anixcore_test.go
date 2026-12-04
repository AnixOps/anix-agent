package anixcore

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/conf"
)

// fakeAPI records management API calls and answers like anixcore.
type fakeAPI struct {
	mu                 sync.Mutex
	inbounds           map[string]map[string]any
	users              map[string]map[string]apiUser
	calls              []string
	egress             []map[string]any
	network            []map[string]any
	rules              []rulesConfig
	qos                []string
	mesh               []map[string]any
	meshResponseStatus []int
	// meshInstance and meshRequests are what GET /v1/mesh answers beside
	// the networks; meshDone the region requests deleted.
	meshInstance string
	meshRequests []map[string]any
	meshDone     []string
	meshKeys     []map[string]any
	// meshBridge is the network's externalBridge in GET /v1/mesh, if set.
	meshBridge any
	// meshProbe is region_probe in GET /v1/mesh, if set.
	meshProbe any
	features  []string
	types     []string
}

func newFakeAPI(t *testing.T) (*fakeAPI, *httptest.Server) {
	api := &fakeAPI{inbounds: map[string]map[string]any{}, users: map[string]map[string]apiUser{}}
	server := httptest.NewServer(http.HandlerFunc(api.serve))
	t.Cleanup(server.Close)
	return api, server
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer secret" {
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
		return
	}
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	body, _ := io.ReadAll(r.Body)
	reply := func(status int, value any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(value)
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/v1/status":
		reply(200, map[string]any{"version": "test", "features": f.features, "types": f.types})
	case r.Method == "PUT" && r.URL.Path == "/v1/egress":
		var egress map[string]any
		_ = json.Unmarshal(body, &egress)
		f.egress = append(f.egress, egress)
		reply(200, map[string]any{"routes": []int{}, "relays": []any{}})
	case r.Method == "PUT" && r.URL.Path == "/v1/rules":
		var rules rulesConfig
		_ = json.Unmarshal(body, &rules)
		f.rules = append(f.rules, rules)
		reply(200, rules)
	case r.Method == "GET" && r.URL.Path == "/v1/rules/counters":
		reply(200, map[string]any{"blocked_cidrs": 3})
	case r.Method == "PUT" && r.URL.Path == "/v1/qos":
		f.qos = append(f.qos, string(body))
		reply(200, map[string]any{"active": true})
	case r.Method == "PUT" && r.URL.Path == "/v1/network":
		var plan map[string]any
		_ = json.Unmarshal(body, &plan)
		f.network = append(f.network, plan)
		reply(200, fakeNetworkStatus(plan))
	case r.Method == "GET" && r.URL.Path == "/v1/network":
		var plan map[string]any
		if len(f.network) > 0 {
			plan = f.network[len(f.network)-1]
		}
		reply(200, fakeNetworkStatus(plan))
	case r.Method == "PUT" && r.URL.Path == "/v1/mesh":
		var mesh map[string]any
		_ = json.Unmarshal(body, &mesh)
		f.mesh = append(f.mesh, mesh)
		if len(f.meshResponseStatus) > 0 {
			status := f.meshResponseStatus[0]
			f.meshResponseStatus = f.meshResponseStatus[1:]
			reply(status, map[string]any{"error": "synthetic forwarding response"})
			return
		}
		reply(200, map[string]any{"networks": []any{}})
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/v1/mesh/region_requests/"):
		f.meshDone = append(f.meshDone, segments[len(segments)-1])
		reply(200, map[string]any{})
	case r.Method == "GET" && r.URL.Path == "/v1/mesh":
		network := map[string]any{
			"tag": "mesh-cn", "running": true, "address": "10.150.0.5/16", "forward_secrecy": true,
			"peers": []any{map[string]any{"address": "10.150.0.1", "hops": 1, "via": []string{"10.150.0.3"}, "latency_ms": 12, "forward_secrecy": true}},
		}
		if f.meshBridge != nil {
			network["externalBridge"] = f.meshBridge
		}
		answer := map[string]any{"instance_id": f.meshInstance, "region_requests": f.meshRequests, "static_keys": f.meshKeys, "networks": []any{network}}
		if f.meshProbe != nil {
			answer["region_probe"] = f.meshProbe
		}
		reply(200, answer)
	case r.Method == "POST" && r.URL.Path == "/v1/inbounds":
		var inbound map[string]any
		_ = json.Unmarshal(body, &inbound)
		tag := inbound["tag"].(string)
		if _, ok := f.inbounds[tag]; ok {
			reply(409, map[string]any{"error": "exists"})
			return
		}
		f.inbounds[tag] = inbound
		f.users[tag] = map[string]apiUser{}
		var withUsers struct {
			Users []apiUser `json:"users"`
		}
		_ = json.Unmarshal(body, &withUsers)
		for _, user := range withUsers.Users {
			f.users[tag][user.Name] = user
		}
		reply(201, map[string]any{"tag": tag})
	case len(segments) >= 3 && segments[1] == "inbounds":
		tag := segments[2]
		if _, ok := f.inbounds[tag]; !ok {
			reply(404, map[string]any{"error": "no such inbound"})
			return
		}
		rest := strings.Join(segments[3:], "/")
		switch {
		case r.Method == "DELETE" && rest == "":
			delete(f.inbounds, tag)
			reply(200, map[string]any{})
		case r.Method == "POST" && rest == "users":
			var add struct {
				Users []apiUser `json:"users"`
			}
			_ = json.Unmarshal(body, &add)
			for _, user := range add.Users {
				f.users[tag][user.Name] = user
			}
			reply(200, map[string]any{"users": len(add.Users)})
		case r.Method == "POST" && rest == "users/remove":
			var remove struct {
				Names []string `json:"names"`
			}
			_ = json.Unmarshal(body, &remove)
			for _, name := range remove.Names {
				delete(f.users[tag], name)
			}
			reply(200, map[string]any{"removed": len(remove.Names)})
		case r.Method == "GET" && rest == "traffic":
			reply(200, map[string]any{"traffic": []map[string]any{
				{"name": "7", "up": 100, "down": 200},
				{"name": "8", "up": 0, "down": 0},
				{"name": "7.k", "up": 1, "down": 2},
				{"name": "not-a-panel-user", "up": 5, "down": 5},
				{"name": "2147483648", "up": 5, "down": 5},
			}, "inbound": map[string]any{"up": 110, "down": 210}})
		case r.Method == "GET" && rest == "targets" && tag == "forward-rt-2":
			// forward-rt-1 answers 404, as an anixcore without target health.
			reply(200, map[string]any{"targets": []map[string]any{
				{"address": "203.0.113.10", "port": 443, "state": "healthy", "consecutive_failures": 0, "circuit_open_until_unix_ms": 0, "rtt_us": 1800, "checked_at_unix_ms": 1761800000000},
				{"address": "a.example", "port": 443, "state": "circuit_open", "consecutive_failures": 3, "circuit_open_until_unix_ms": 1761800030000, "rtt_us": 0, "checked_at_unix_ms": 1761800000000},
				{"address": "", "port": 443, "state": "healthy"},
			}})
		case r.Method == "GET" && rest == "destinations":
			reply(200, map[string]any{"destinations": []map[string]any{
				{"name": "7", "host": "www.youtube.com", "protocol": "tls", "up": 10, "down": 100, "connections": 1},
				{"name": "7", "host": "i.ytimg.com", "protocol": "tls", "up": 1, "down": 2, "connections": 1},
				{"name": "7", "host": "m.youtube.com", "protocol": "tls", "up": 5, "down": 50, "connections": 2},
				{"name": "7", "host": "198.51.100.7", "protocol": "", "up": 3, "down": 4, "connections": 1},
				{"name": "8", "host": "", "protocol": "", "up": 1, "down": 1, "connections": 1},
				{"name": "not-a-panel-user", "host": "example.com", "up": 5, "down": 5, "connections": 1},
			}})
		case r.Method == "GET" && rest == "online":
			reply(200, map[string]any{"online": []map[string]any{
				{"name": "7", "ip": "203.0.113.9", "connections": 2},
				{"name": "7.k", "ip": "198.51.100.9", "connections": 1},
			}})
		default:
			reply(404, map[string]any{"error": "no such endpoint"})
		}
	default:
		reply(404, map[string]any{"error": "no such endpoint"})
	}
}

func externalCore(t *testing.T, server *httptest.Server) *Core {
	t.Helper()
	core, err := New(&conf.CoreConfig{Type: coreType, AnixcoreConfig: &conf.AnixcoreConfig{
		ApiAddress:          strings.TrimPrefix(server.URL, "http://"),
		ApiToken:            "secret",
		StartTimeoutSeconds: 5,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	return core.(*Core)
}

func shadowsocksNode() *panel.NodeInfo {
	return &panel.NodeInfo{
		Type:   "shadowsocks",
		Common: &panel.CommonNode{ServerPort: 8388},
		Shadowsocks: &panel.ShadowsocksNode{
			Cipher:    "2022-blake3-aes-128-gcm",
			ServerKey: "AAECAwQFBgcICQoLDA0ODw==",
		},
	}
}

func TestShadowsocksNodesStartWithTheirFirstUsers(t *testing.T) {
	api, server := newFakeAPI(t)
	core := externalCore(t, server)
	defer core.Close()

	info := shadowsocksNode()
	if err := core.AddNode("ss", info, &conf.Options{}); err != nil {
		t.Fatal(err)
	}
	if len(api.inbounds) != 0 {
		t.Fatalf("a shadowsocks inbound without users was created: %v", api.inbounds)
	}
	if traffic, err := core.UserTraffic("ss", true); err != nil || traffic != nil {
		t.Fatalf("traffic before the inbound exists = %v, %v", traffic, err)
	}
	user := panel.UserInfo{Id: 7, Uuid: "0123456789abcdef0123456789abcdef"}
	added, err := core.AddUsers("ss", info, []panel.UserInfo{user})
	if err != nil || added != 1 {
		t.Fatalf("AddUsers = %d, %v", added, err)
	}
	inbound := api.inbounds["ss"]
	if inbound["type"] != "shadowsocks" || inbound["method"] != "2022-blake3-aes-128-gcm" ||
		inbound["password"] != "AAECAwQFBgcICQoLDA0ODw==" || inbound["listen"] != "0.0.0.0" {
		t.Fatalf("inbound = %v", inbound)
	}
	// The user key is the first 16 bytes of the UUID, as the retired cores
	// derived it.
	if got := api.users["ss"]["7"].Password; got != "MDEyMzQ1Njc4OWFiY2RlZg==" {
		t.Fatalf("user key = %q", got)
	}

	more := panel.UserInfo{Id: 8, Uuid: "fedcba9876543210fedcba9876543210"}
	if _, err := core.AddUsers("ss", info, []panel.UserInfo{more}); err != nil {
		t.Fatal(err)
	}
	if len(api.users["ss"]) != 2 {
		t.Fatalf("users = %v", api.users["ss"])
	}

	traffic, err := core.UserTraffic("ss", true)
	if err != nil {
		t.Fatal(err)
	}
	// "7.k" (the key Control issued) counts as panel user 7.
	if len(traffic) != 1 || traffic[0] != (panel.UserTraffic{UID: 7, Upload: 101, Download: 202}) {
		t.Fatalf("traffic = %v", traffic)
	}
	online, err := core.GetOnlineDevice("ss")
	if err != nil || !reflect.DeepEqual(online, []panel.OnlineUser{{UID: 7, IP: "203.0.113.9"}, {UID: 7, IP: "198.51.100.9"}}) {
		t.Fatalf("online = %v, %v", online, err)
	}

	if err := core.DelUsers("ss", info, []panel.UserInfo{user}); err != nil {
		t.Fatal(err)
	}
	if _, ok := api.users["ss"]["7"]; ok {
		t.Fatal("user 7 was not removed")
	}
	if err := core.DelNode("ss"); err != nil {
		t.Fatal(err)
	}
	if len(api.inbounds) != 0 {
		t.Fatalf("inbound not removed: %v", api.inbounds)
	}
	if !strings.Contains(strings.Join(api.calls, "\n"), "traffic?reset=true") {
		t.Fatalf("traffic was not read with reset: %v", api.calls)
	}
}

func TestSnellNodesAlwaysCheckUserKeys(t *testing.T) {
	api, server := newFakeAPI(t)
	core := externalCore(t, server)
	defer core.Close()

	info := &panel.NodeInfo{Type: "snell", Common: &panel.CommonNode{ServerPort: 6160}, Snell: &panel.SnellNode{PSK: "shared-psk", Version: 4}}
	if err := core.AddNode("snell", info, &conf.Options{}); err != nil {
		t.Fatal(err)
	}
	// Without users the kernel would serve anyone who holds the PSK.
	guard := api.users["snell"][snellGuardUser]
	if len(api.users["snell"]) != 1 || guard.Password == "" {
		t.Fatalf("users of a new snell inbound = %v", api.users["snell"])
	}
	user := panel.UserInfo{Id: 7, Uuid: "c9a1e7b0-5b0e-4a4b-9a54-2f3f1c1b0d11"}
	if _, err := core.AddUsers("snell", info, []panel.UserInfo{user}); err != nil {
		t.Fatal(err)
	}
	if err := core.DelUsers("snell", info, []panel.UserInfo{user}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(api.users["snell"], map[string]apiUser{snellGuardUser: guard}) {
		t.Fatalf("users after the last panel user left = %v", api.users["snell"])
	}
	// The guard is no panel user: reports skip it.
	if _, ok := panelUID(snellGuardUser); ok {
		t.Fatal("the guard user counts as a panel user")
	}
}

func TestShadowsocksIssuedKeyIsASecondUser(t *testing.T) {
	api, server := newFakeAPI(t)
	core := externalCore(t, server)
	defer core.Close()
	info := shadowsocksNode()
	if err := core.AddNode("ss", info, &conf.Options{}); err != nil {
		t.Fatal(err)
	}
	key := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" // bytes 0..31
	user := panel.UserInfo{Id: 7, Uuid: "0123456789abcdef0123456789abcdef", Extra: map[string]string{"ss2022_key": key}}
	plain := panel.UserInfo{Id: 8, Uuid: "fedcba9876543210fedcba9876543210"}
	if _, err := core.AddUsers("ss", info, []panel.UserInfo{user, plain}); err != nil {
		t.Fatal(err)
	}
	users := api.users["ss"]
	if len(users) != 3 {
		t.Fatalf("users = %v", users)
	}
	// The legacy user is unchanged; "7.k" takes the first 16 bytes of the
	// issued key (aes-128).
	if users["7"].Password != "MDEyMzQ1Njc4OWFiY2RlZg==" || users["8"].Name != "8" {
		t.Fatalf("legacy users = %v", users)
	}
	if got := users["7.k"]; got.Password != "AAECAwQFBgcICQoLDA0ODw==" {
		t.Fatalf("issued key user = %+v", got)
	}

	if err := core.DelUsers("ss", info, []panel.UserInfo{user}); err != nil {
		t.Fatal(err)
	}
	if _, ok := api.users["ss"]["7.k"]; ok || len(api.users["ss"]) != 1 {
		t.Fatalf("users after the removal = %v", api.users["ss"])
	}
}

func TestReplayRestoresNodesAndUsers(t *testing.T) {
	api, server := newFakeAPI(t)
	core := externalCore(t, server)
	defer core.Close()

	info := &panel.NodeInfo{
		Type:   "trojan",
		Common: &panel.CommonNode{ServerPort: 443},
		Trojan: &panel.TrojanNode{Network: "tcp"},
	}
	options := &conf.Options{ListenIP: "::", CertConfig: &conf.CertConfig{
		CertMode: "file", CertFile: "/etc/cert.pem", KeyFile: "/etc/key.pem",
	}}
	if err := core.AddNode("trojan", info, options); err != nil {
		t.Fatal(err)
	}
	user := panel.UserInfo{Id: 3, Uuid: "c9a1e7b0-5b0e-4a4b-9a54-2f3f1c1b0d11"}
	if _, err := core.AddUsers("trojan", info, []panel.UserInfo{user}); err != nil {
		t.Fatal(err)
	}

	// A restarted anixcore starts empty.
	api.mu.Lock()
	api.inbounds = map[string]map[string]any{}
	api.users = map[string]map[string]apiUser{}
	api.mu.Unlock()
	if err := core.replay(); err != nil {
		t.Fatal(err)
	}
	if got := api.users["trojan"]["3"].Password; got != user.Uuid {
		t.Fatalf("restored user = %v", api.users["trojan"])
	}
	tls := api.inbounds["trojan"]["tls"].(map[string]any)
	if tls["certificate_path"] != "/etc/cert.pem" || api.inbounds["trojan"]["listen"] != "::" {
		t.Fatalf("restored inbound = %v", api.inbounds["trojan"])
	}
}

func TestStartNeedsBothApiAddressAndToken(t *testing.T) {
	core, _ := New(&conf.CoreConfig{Type: coreType, AnixcoreConfig: &conf.AnixcoreConfig{ApiAddress: "127.0.0.1:1"}})
	if err := core.Start(); err == nil {
		t.Fatal("Start without a token should fail")
	}
}

func TestCoreConfigParsesTheAnixcoreSection(t *testing.T) {
	var config conf.CoreConfig
	if err := json.Unmarshal([]byte(`{"Type":"anixcore","BinaryPath":"/usr/local/bin/anixcore"}`), &config); err != nil {
		t.Fatal(err)
	}
	if config.AnixcoreConfig == nil || config.AnixcoreConfig.BinaryPath != "/usr/local/bin/anixcore" ||
		config.AnixcoreConfig.RuntimeDir == "" || config.AnixcoreConfig.StartTimeoutSeconds != 10 {
		t.Fatalf("config = %+v", config.AnixcoreConfig)
	}
}

func TestEgressIsSentAndReplayed(t *testing.T) {
	api, server := newFakeAPI(t)
	core := externalCore(t, server)
	defer core.Close()

	config := &panel.EgressConfig{
		Routes: []panel.EgressRoute{{ID: 3, Domains: []string{"openai.com", "full:claude.ai"}, Server: panel.EgressServer{
			Host: "203.0.113.5", Port: 9443, Method: "2022-blake3-aes-128-gcm", Password: "AAECAwQFBgcICQoLDA0ODw==",
		}}},
		Relays: []panel.EgressRelay{{ID: 4, Port: 9444, Method: "2022-blake3-aes-128-gcm", Password: "AAECAwQFBgcICQoLDA0ODw=="}},
	}
	if err := core.ApplyEgress(config); err != nil {
		t.Fatal(err)
	}
	if len(api.egress) != 1 {
		t.Fatalf("egress calls = %v", api.egress)
	}
	route := api.egress[0]["routes"].([]any)[0].(map[string]any)
	server0 := route["server"].(map[string]any)
	if route["id"] != float64(3) || server0["host"] != "203.0.113.5" || server0["port"] != float64(9443) {
		t.Fatalf("sent route = %v", route)
	}
	relay := api.egress[0]["relays"].([]any)[0].(map[string]any)
	if relay["id"] != float64(4) || relay["port"] != float64(9444) {
		t.Fatalf("sent relay = %v", relay)
	}

	// A restarted anixcore gets the routes again.
	if err := core.replay(); err != nil {
		t.Fatal(err)
	}
	if len(api.egress) != 2 || len(api.egress[1]["routes"].([]any)) != 1 {
		t.Fatalf("replayed egress = %v", api.egress)
	}

	// No configuration removes everything, with empty lists, and is not
	// replayed.
	if err := core.ApplyEgress(nil); err != nil {
		t.Fatal(err)
	}
	if routes, ok := api.egress[2]["routes"].([]any); !ok || len(routes) != 0 {
		t.Fatalf("cleared egress = %v", api.egress[2])
	}
	if err := core.replay(); err != nil {
		t.Fatal(err)
	}
	if len(api.egress) != 3 {
		t.Fatalf("an empty configuration was replayed: %v", api.egress)
	}

	vless := &panel.EgressConfig{Relays: []panel.EgressRelay{{ID: 5, Protocol: "vless", Port: 1, Method: "m", Password: "k"}}}
	if err := core.ApplyEgress(vless); err == nil || !strings.Contains(err.Error(), "vless") {
		t.Fatalf("an unknown relay protocol = %v", err)
	}
	if len(api.egress) != 3 {
		t.Fatal("a refused configuration reached anixcore")
	}
}

func TestEgressNeedsAnAnixcoreWithTheEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/status" {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"error":"no such endpoint"}`)
	}))
	defer server.Close()
	core := externalCore(t, server)
	defer core.Close()
	config := &panel.EgressConfig{Relays: []panel.EgressRelay{{ID: 1, Port: 9000, Method: "m", Password: "k"}}}
	if err := core.ApplyEgress(config); err == nil || !strings.Contains(err.Error(), "update it") {
		t.Fatalf("ApplyEgress on an old anixcore = %v", err)
	}
}

func TestUserLimitsGoOnlyToKernelsThatTakeThem(t *testing.T) {
	for _, features := range [][]string{nil, {"user_limits"}} {
		api, server := newFakeAPI(t)
		api.features = features
		core := externalCore(t, server)
		info := &panel.NodeInfo{
			Type:       "vmess",
			Common:     &panel.CommonNode{ServerPort: 443},
			VLessVMess: &panel.VLessVMessNode{Network: "tcp"},
		}
		if err := core.AddNode("vmess", info, &conf.Options{}); err != nil {
			t.Fatal(err)
		}
		user := panel.UserInfo{Id: 4, Uuid: "c9a1e7b0-5b0e-4a4b-9a54-2f3f1c1b0d11", SpeedLimit: 50, DeviceLimit: 3}
		if _, err := core.AddUsers("vmess", info, []panel.UserInfo{user}); err != nil {
			t.Fatal(err)
		}
		got := api.users["vmess"]["4"]
		want := [2]int{}
		if len(features) > 0 {
			want = [2]int{50, 3}
		}
		if [2]int{got.SpeedLimit, got.DeviceLimit} != want {
			t.Fatalf("features %v: user = %+v", features, got)
		}
		_ = core.Close()
	}
}

func TestBlockRulesOfAllNodesGoToKernelsThatTakeThem(t *testing.T) {
	vmess := func(port int, rules panel.Rules) *panel.NodeInfo {
		return &panel.NodeInfo{
			Type:       "vmess",
			Common:     &panel.CommonNode{ServerPort: port},
			VLessVMess: &panel.VLessVMessNode{Network: "tcp"},
			Rules:      rules,
		}
	}

	api, server := newFakeAPI(t)
	api.features = []string{"block_rules"}
	core := externalCore(t, server)
	defer core.Close()
	if err := core.AddNode("plain", vmess(443, panel.Rules{}), &conf.Options{}); err != nil {
		t.Fatal(err)
	}
	if len(api.rules) != 0 {
		t.Fatalf("rules sent without any: %v", api.rules)
	}
	a := panel.Rules{Regexp: []string{`(^|\.)example\.test$`, "(bad"}, Protocol: []string{"BitTorrent", "quic"}}
	if err := core.AddNode("a", vmess(444, a), &conf.Options{}); err != nil {
		t.Fatal(err)
	}
	b := panel.Rules{Regexp: []string{`(^|\.)example\.test$`, "ads"}, Protocol: []string{"bt", "tls"}}
	if err := core.AddNode("b", vmess(445, b), &conf.Options{}); err != nil {
		t.Fatal(err)
	}
	want := rulesConfig{
		BlockDomains:   []string{`regexp:(^|\.)example\.test$`, "regexp:ads"},
		BlockProtocols: []string{"bittorrent", "tls"},
	}
	if len(api.rules) != 2 || !reflect.DeepEqual(api.rules[1], want) {
		t.Fatalf("rules = %+v", api.rules)
	}

	// A restarted anixcore gets them again.
	api.mu.Lock()
	api.inbounds = map[string]map[string]any{}
	api.mu.Unlock()
	if err := core.replay(); err != nil {
		t.Fatal(err)
	}
	if len(api.rules) != 3 || !reflect.DeepEqual(api.rules[2], want) {
		t.Fatalf("replayed rules = %+v", api.rules)
	}

	// Removing the nodes with rules clears them.
	if err := core.DelNode("a"); err != nil {
		t.Fatal(err)
	}
	if err := core.DelNode("b"); err != nil {
		t.Fatal(err)
	}
	if last := api.rules[len(api.rules)-1]; !last.empty() || last.BlockDomains == nil {
		t.Fatalf("cleared rules = %+v", last)
	}

	// An anixcore without block rules is not sent any.
	old, oldServer := newFakeAPI(t)
	oldCore := externalCore(t, oldServer)
	defer oldCore.Close()
	if err := oldCore.AddNode("a", vmess(444, a), &conf.Options{}); err != nil {
		t.Fatal(err)
	}
	if len(old.rules) != 0 {
		t.Fatalf("rules sent to an old anixcore: %v", old.rules)
	}
}

func TestQoSGoesToKernelsThatTakeIt(t *testing.T) {
	config := json.RawMessage(`{"egress_mbps":100,"classes":[{"name":"steam","priority":"low","limit_mbps":5,"domains":["steamcontent.com"]}]}`)

	// Without the feature nothing is sent, and nothing fails.
	api, server := newFakeAPI(t)
	core := externalCore(t, server)
	defer core.Close()
	if err := core.ApplyQoS(config); err != nil {
		t.Fatal(err)
	}
	if len(api.qos) != 0 {
		t.Fatalf("qos sent to a kernel without it: %v", api.qos)
	}

	api, server = newFakeAPI(t)
	api.features = []string{"qos"}
	core = externalCore(t, server)
	defer core.Close()
	// Off before anything was set sends nothing.
	if err := core.ApplyQoS(nil); err != nil {
		t.Fatal(err)
	}
	if err := core.ApplyQoS(config); err != nil {
		t.Fatal(err)
	}
	// The same configuration again is not resent.
	if err := core.ApplyQoS(config); err != nil {
		t.Fatal(err)
	}
	if len(api.qos) != 1 || api.qos[0] != string(config) {
		t.Fatalf("qos = %v", api.qos)
	}
	// A restarted anixcore gets it again; nil turns it off.
	if err := core.replay(); err != nil {
		t.Fatal(err)
	}
	if err := core.ApplyQoS(nil); err != nil {
		t.Fatal(err)
	}
	if len(api.qos) != 3 || api.qos[1] != string(config) || api.qos[2] != "{}" {
		t.Fatalf("qos = %v", api.qos)
	}
}
