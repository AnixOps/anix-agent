package anixcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sync/atomic"
	"time"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

const requestTimeout = 15 * time.Second

// apiUser is a user of the anixcore management API.
type apiUser struct {
	Name     string `json:"name"`
	Password string `json:"password,omitempty"`
	UUID     string `json:"uuid,omitempty"`
	Flow     string `json:"flow,omitempty"`
	// iWAN fixed tunnel address.
	Address string `json:"address,omitempty"`
	// SpeedLimit is Mbit/s per direction, DeviceLimit the most client IPs
	// online at once; 0 for none. Sent only to a kernel with the
	// `user_limits` feature.
	SpeedLimit  int `json:"speed_limit,omitempty"`
	DeviceLimit int `json:"device_limit,omitempty"`
}

type apiTraffic struct {
	Name string `json:"name"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

type apiOnline struct {
	Name        string `json:"name"`
	IP          string `json:"ip"`
	Connections int    `json:"connections"`
}

// apiError is an error answer of the management API.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("anixcore api: %d %s", e.Status, e.Message)
}

func isStatus(err error, status int) bool {
	var apiErr *apiError
	return errors.As(err, &apiErr) && apiErr.Status == status
}

// client talks to the anixcore management API: HTTP/1.1 with JSON bodies,
// authorized by a bearer token.
type client struct {
	base  string
	token string
	http  *http.Client
	// userLimits is whether the kernel takes user speed and device limits,
	// from the features of its last status answer.
	userLimits atomic.Bool
	// blockRules is whether the kernel takes block rules (PUT /v1/rules).
	blockRules atomic.Bool
	// reverseProxy is whether the kernel runs reverse_proxy inbounds.
	reverseProxy atomic.Bool
	// qos is whether the kernel takes traffic priorities (PUT /v1/qos).
	qos atomic.Bool
	// destinationStats is whether the kernel counts each user's traffic by
	// destination (GET /v1/inbounds/{tag}/destinations).
	destinationStats atomic.Bool
	// blockCIDRs is whether the kernel refuses address blocks
	// (block_cidrs) and counts them (GET /v1/rules/counters).
	blockCIDRs atomic.Bool
	// temporaryProxies is whether the kernel runs socks inbounds and ends
	// inbounds at their expires_at_ms (inbound_expiry).
	temporaryProxies atomic.Bool
	// mesh is whether the kernel runs intranet mesh networks (/v1/mesh);
	// meshDNS, meshHostGroups and meshRegionRequests whether it takes
	// their dns and host_groups sections and holds region requests.
	// meshNativeKeys whether it takes network.native_keys, meshResolverAddress
	// whether it takes dns.resolver_address, meshExternalBridge whether it
	// takes external_bridge, meshPaths whether it applies routing.paths,
	// meshRegionProbe whether it takes the top-level region.
	mesh, meshDNS, meshResolverAddress, meshHostGroups, meshExternalBridge, meshPaths, meshRegionRequests, meshNativeKeys, meshRegionProbe, meshRegionRequestState, meshRegionInfo atomic.Bool
	meshAddressAllocations, meshNative                                                                                                                                             atomic.Bool
	// meshFeatures are the mesh capabilities of the last status answer,
	// already bounded (meshKernelFeatures).
	meshFeatures atomic.Pointer[[]string]
}

func newClient(address, token string) *client {
	return &client{
		base:  "http://" + address,
		token: token,
		http: &http.Client{
			Timeout: requestTimeout,
			// The API answers one request per connection.
			Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil},
		},
	}
}

func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	return c.request(ctx, c.http, method, path, body, out, 0)
}

// sendMeshForwarding requires the synchronous status from the selected
// kernel's own PUT endpoint and never follows an HTTP redirect.
func (c *client) sendMeshForwarding(ctx context.Context, request meshForwardingRequest) error {
	selected := *c.http
	selected.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c.request(ctx, &selected, request.method, request.path, request.body, nil, http.StatusOK)
}

func (c *client) request(ctx context.Context, transport *http.Client, method, path string, body, out any, expectedStatus int) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := transport.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		return err
	}
	if response.StatusCode/100 != 2 || (expectedStatus != 0 && response.StatusCode != expectedStatus) {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(answer, &failure)
		return &apiError{Status: response.StatusCode, Message: failure.Error}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(answer, out)
}

func (c *client) status(ctx context.Context) error {
	var status struct {
		Features []string `json:"features"`
		Types    []string `json:"types"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/status", nil, &status); err != nil {
		return err
	}
	c.userLimits.Store(slices.Contains(status.Features, "user_limits"))
	c.blockRules.Store(slices.Contains(status.Features, "block_rules"))
	c.reverseProxy.Store(slices.Contains(status.Features, reverseProxyFeature))
	c.qos.Store(slices.Contains(status.Features, qosFeature))
	c.destinationStats.Store(slices.Contains(status.Features, destinationsFeature))
	c.blockCIDRs.Store(slices.Contains(status.Features, blockCIDRsFeature))
	c.temporaryProxies.Store(slices.Contains(status.Features, inboundExpiryFeature) && slices.Contains(status.Types, socksType))
	c.mesh.Store(slices.Contains(status.Features, meshFeature))
	c.meshDNS.Store(c.mesh.Load() && slices.Contains(status.Features, meshDNSFeature))
	c.meshResolverAddress.Store(c.meshDNS.Load() && slices.Contains(status.Features, meshResolverAddressFeature))
	c.meshHostGroups.Store(c.mesh.Load() && slices.Contains(status.Features, meshHostGroupsFeature))
	c.meshExternalBridge.Store(c.mesh.Load() && slices.Contains(status.Features, meshExternalBridgeFeature))
	c.meshPaths.Store(c.mesh.Load() && slices.Contains(status.Features, meshPathsFeature))
	c.meshRegionRequests.Store(c.mesh.Load() && slices.Contains(status.Features, meshRegionRequestsFeature))
	c.meshRegionProbe.Store(c.mesh.Load() && slices.Contains(status.Features, meshRegionProbeFeature))
	c.meshRegionRequestState.Store(c.mesh.Load() && slices.Contains(status.Features, meshRegionRequestStateFeature))
	c.meshNativeKeys.Store(c.mesh.Load() && slices.Contains(status.Features, meshNativeKeysFeature))
	c.meshRegionInfo.Store(c.mesh.Load() && slices.Contains(status.Features, meshRegionInfoFeature))
	c.meshAddressAllocations.Store(c.mesh.Load() && slices.Contains(status.Features, meshAddressAllocationsFeature))
	c.meshNative.Store(c.mesh.Load() && slices.Contains(status.Features, meshNativeProtocolFeature))
	features := meshKernelFeatures(status.Features)
	c.meshFeatures.Store(&features)
	return nil
}

// forKernel drops what the kernel does not take from users.
func (c *client) forKernel(users []apiUser) []apiUser {
	if c.userLimits.Load() {
		return users
	}
	out := make([]apiUser, len(users))
	for i, user := range users {
		user.SpeedLimit, user.DeviceLimit = 0, 0
		out[i] = user
	}
	return out
}

// wireTagPattern is the inbound tags anixcore accepts.
var wireTagPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// wireTag answers the anixcore tag of an Agent tag. A node's tag
// ("[<api host>]-vless:62") has characters anixcore refuses, so a tag
// outside wireTagPattern is sent as node-<sha256 prefix>; a valid tag
// (a port forward's) is sent as it is.
func wireTag(tag string) string {
	if wireTagPattern.MatchString(tag) {
		return tag
	}
	sum := sha256.Sum256([]byte(tag))
	return "node-" + hex.EncodeToString(sum[:12])
}

// inboundPath is the escaped path segment of tag's inbound.
func inboundPath(tag string) string {
	return url.PathEscape(wireTag(tag))
}

func (c *client) addInbound(ctx context.Context, inbound map[string]any) error {
	return c.do(ctx, http.MethodPost, "/v1/inbounds", inbound, nil)
}

func (c *client) removeInbound(ctx context.Context, tag string) error {
	return c.do(ctx, http.MethodDelete, "/v1/inbounds/"+inboundPath(tag), nil, nil)
}

func (c *client) addUsers(ctx context.Context, tag string, users []apiUser) error {
	body := map[string]any{"users": c.forKernel(users)}
	return c.do(ctx, http.MethodPost, "/v1/inbounds/"+inboundPath(tag)+"/users", body, nil)
}

func (c *client) removeUsers(ctx context.Context, tag string, names []string) error {
	body := map[string]any{"names": names}
	return c.do(ctx, http.MethodPost, "/v1/inbounds/"+inboundPath(tag)+"/users/remove", body, nil)
}

func (c *client) traffic(ctx context.Context, tag string, reset bool) ([]apiTraffic, error) {
	path := "/v1/inbounds/" + inboundPath(tag) + "/traffic"
	if reset {
		path += "?reset=true"
	}
	var answer struct {
		Traffic []apiTraffic `json:"traffic"`
	}
	if err := c.do(ctx, http.MethodGet, path, nil, &answer); err != nil {
		return nil, err
	}
	return answer.Traffic, nil
}

func (c *client) putRules(ctx context.Context, rules rulesConfig) error {
	return c.do(ctx, http.MethodPut, "/v1/rules", rules, nil)
}

func (c *client) putEgress(ctx context.Context, config *panel.EgressConfig) error {
	return c.do(ctx, http.MethodPut, "/v1/egress", config, nil)
}

func (c *client) putQoS(ctx context.Context, config json.RawMessage) error {
	return c.do(ctx, http.MethodPut, "/v1/qos", config, nil)
}

func (c *client) putNetwork(ctx context.Context, plan json.RawMessage, out any) error {
	return c.do(ctx, http.MethodPut, "/v1/network", plan, out)
}

func (c *client) getNetwork(ctx context.Context, out any) error {
	return c.do(ctx, http.MethodGet, "/v1/network", nil, out)
}

func (c *client) online(ctx context.Context, tag string) ([]apiOnline, error) {
	var answer struct {
		Online []apiOnline `json:"online"`
	}
	path := "/v1/inbounds/" + inboundPath(tag) + "/online"
	if err := c.do(ctx, http.MethodGet, path, nil, &answer); err != nil {
		return nil, err
	}
	return answer.Online, nil
}
