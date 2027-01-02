package anixcore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	vCore "github.com/AnixOps/anix-agent/v5/core"
)

// The native protocol of the mesh: a kernel that lists
// meshNativeProtocolFeature takes the section native and the endpoints under
// /v1/mesh/native/. Their byte values pass through unread.

const meshNativeProtocolFeature = "mesh_native_protocol_v1"

const meshNativePath = "/v1/mesh/native/"

var _ vCore.MeshNativeApplier = (*Core)(nil)

// MeshNativeSupported implements vCore.MeshNativeApplier.
func (c *Core) MeshNativeSupported() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client != nil && c.client.meshNative.Load()
}

func (c *Core) nativeCall(ctx context.Context, method, path string, body, out any) error {
	c.mu.Lock()
	client := c.client
	c.mu.Unlock()
	if client == nil || !client.meshNative.Load() {
		return vCore.ErrMeshUnsupported
	}
	if err := client.do(ctx, method, meshNativePath+path, body, out); err != nil {
		return fmt.Errorf("anixcore mesh native: %w", err)
	}
	return nil
}

// MeshNativeRequest implements vCore.MeshNativeApplier.
func (c *Core) MeshNativeRequest(ctx context.Context, parameters panel.MeshNativeParameters) ([]byte, error) {
	var answer struct {
		Request []byte `json:"request"`
	}
	body := map[string]any{"network_id": parameters.NetworkID, "parameters": parameters}
	if err := c.nativeCall(ctx, http.MethodPost, "request", body, &answer); err != nil {
		return nil, err
	}
	if len(answer.Request) == 0 {
		return nil, errors.New("anixcore mesh native: the kernel answered no request")
	}
	return answer.Request, nil
}

// MeshNativeCertificate implements vCore.MeshNativeApplier.
func (c *Core) MeshNativeCertificate(ctx context.Context, networkID string, certificate []byte) (panel.MeshNativeDelivery, error) {
	var answer panel.MeshNativeDelivery
	body := map[string]any{"network_id": networkID, "certificate": base64.StdEncoding.EncodeToString(certificate)}
	err := c.nativeCall(ctx, http.MethodPut, "certificate", body, &answer)
	if isStatus(err, http.StatusBadRequest) {
		err = fmt.Errorf("%w: %w", vCore.ErrMeshNativeRefused, err)
	}
	return answer, err
}

// MeshNativeGraph implements vCore.MeshNativeApplier.
func (c *Core) MeshNativeGraph(ctx context.Context, networkID string) (panel.MeshNativeGraph, error) {
	var answer panel.MeshNativeGraph
	err := c.nativeCall(ctx, http.MethodGet, "graph?network_id="+url.QueryEscape(networkID), nil, &answer)
	return answer, err
}

// MeshNativeDeliverGraph implements vCore.MeshNativeApplier.
func (c *Core) MeshNativeDeliverGraph(ctx context.Context, networkID string, manifest []byte, pages [][]byte) (panel.MeshNativeGraph, error) {
	body := map[string]any{"network_id": networkID}
	if manifest != nil {
		body["manifest"] = manifest
	} else {
		body["pages"] = pages
	}
	var answer panel.MeshNativeGraph
	err := c.nativeCall(ctx, http.MethodPut, "graph", body, &answer)
	return answer, err
}
