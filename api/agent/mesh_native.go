package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/AnixOps/anix-agent/v5/api/agent/pki"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	agentcontrol "github.com/AnixOps/anix-control/sdk/agentcontrol"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// AgentMeshNative (mesh-native.v1; PROTOCOL.md, "Native mesh"): the calls are
// made with the agent client certificate. Byte values are not read.

// meshNativeRPCTimeout bounds one call other than the graph watch.
const meshNativeRPCTimeout = 30 * time.Second

// meshNativePageMax is the largest graph page.
const meshNativePageMax = 8192

// MeshNative calls AgentMeshNative with one client certificate.
type MeshNative struct {
	client   *Client
	identity *pki.Identity
}

// MeshNative returns the AgentMeshNative client for the current session's
// certificate; ErrSessionGone when the session did not negotiate
// mesh-native.v1.
func (c *Client) MeshNative() (*MeshNative, error) {
	c.mu.RLock()
	negotiated := c.ready && agentcontrol.Negotiated(c.helloCapabilities, c.serverCapabilities, agentcontrol.CapabilityMeshNative)
	c.mu.RUnlock()
	identity := c.identity.certificate()
	if !negotiated || identity == nil {
		return nil, fmt.Errorf("native mesh: %w (the session did not negotiate mesh-native.v1)", ErrSessionGone)
	}
	return &MeshNative{client: c, identity: identity}, nil
}

// MeshNativeCode is Control's refusal code of an error of these calls, ""
// without one.
func MeshNativeCode(err error) string { return errorCodeOf(err) }

// with runs do on a connection presenting the certificate.
func (m *MeshNative) with(ctx context.Context, do func(agentv1pb.AgentMeshNativeClient, *metadata.MD) error) error {
	conn, err := m.client.dialIdentity(ctx, m.identity.TLSCertificate())
	if err != nil {
		return fmt.Errorf("dial AgentMeshNative: %w", err)
	}
	defer conn.Close()
	var trailer metadata.MD
	err = withControlCode(do(agentv1pb.NewAgentMeshNativeClient(conn), &trailer), trailer)
	if err == nil {
		return nil
	}
	switch reason, action := certificateRefusal(err); action {
	case certificateReenroll:
		m.client.identity.rejected(m.identity, reason, refusalCode(err))
	case certificateWrongNode:
		m.client.identity.wrongNode(err)
	}
	return err
}

func (m *MeshNative) call(ctx context.Context, do func(context.Context, agentv1pb.AgentMeshNativeClient, *metadata.MD) error) error {
	ctx, cancel := context.WithTimeout(ctx, meshNativeRPCTimeout)
	defer cancel()
	return m.with(ctx, func(service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		return do(ctx, service, trailer)
	})
}

// Parameters answers the values of one enrollment or renewal request.
func (m *MeshNative) Parameters(ctx context.Context, networkID string) (panel.MeshNativeParameters, error) {
	var parameters panel.MeshNativeParameters
	err := m.call(ctx, func(ctx context.Context, service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		r, err := service.GetEnrollmentParameters(ctx, &agentv1pb.GetEnrollmentParametersRequest{NetworkId: networkID}, grpc.Trailer(trailer))
		parameters = panel.MeshNativeParameters{
			NetworkID: r.GetNetworkId(), CAKeyHash: r.GetCaKeyHash(), MinGraphVersion: r.GetMinGraphVersion(),
			RefTime: r.GetRefTime(), CredentialID: r.GetCredentialId(), PanelNonce: r.GetPanelNonce(),
		}
		return err
	})
	return parameters, err
}

// RequestCertificate submits the kernel's request.
func (m *MeshNative) RequestCertificate(ctx context.Context, networkID string, request []byte) error {
	return m.call(ctx, func(ctx context.Context, service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		_, err := service.RequestCertificate(ctx, &agentv1pb.RequestCertificateRequest{NetworkId: networkID, Request: request}, grpc.Trailer(trailer))
		return err
	})
}

// Certificate answers the certificate to use now, empty while there is none.
func (m *MeshNative) Certificate(ctx context.Context, networkID string) ([]byte, error) {
	var certificate []byte
	err := m.call(ctx, func(ctx context.Context, service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		r, err := service.GetCertificate(ctx, &agentv1pb.GetCertificateRequest{NetworkId: networkID}, grpc.Trailer(trailer))
		certificate = r.GetCertificate()
		return err
	})
	return certificate, err
}

// GraphHead answers the head of the latest graph.
func (m *MeshNative) GraphHead(ctx context.Context, networkID string) ([]byte, error) {
	var head []byte
	err := m.call(ctx, func(ctx context.Context, service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		r, err := service.GetGraphHead(ctx, &agentv1pb.GetGraphHeadRequest{NetworkId: networkID}, grpc.Trailer(trailer))
		head = r.GetHead()
		return err
	})
	return head, err
}

// GraphManifest answers the latest manifest.
func (m *MeshNative) GraphManifest(ctx context.Context, networkID string) ([]byte, error) {
	var manifest []byte
	err := m.call(ctx, func(ctx context.Context, service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		r, err := service.GetGraphManifest(ctx, &agentv1pb.GetGraphManifestRequest{NetworkId: networkID}, grpc.Trailer(trailer))
		manifest = r.GetManifest()
		return err
	})
	return manifest, err
}

// GraphPages answers the pages of hashes (at most 512), by hash. Any other or
// larger page ends the call, so an answer is never larger than what was asked.
func (m *MeshNative) GraphPages(ctx context.Context, networkID string, hashes []string) (map[string][]byte, error) {
	pages := make(map[string][]byte, len(hashes))
	asked := make(map[string]bool, len(hashes))
	for _, hash := range hashes {
		asked[hash] = true
	}
	err := m.call(ctx, func(ctx context.Context, service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		stream, err := service.GetGraphPages(ctx, &agentv1pb.GetGraphPagesRequest{NetworkId: networkID, Hashes: hashes})
		if err != nil {
			return err
		}
		for {
			page, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				*trailer = stream.Trailer()
				return err
			}
			hash := page.GetHash()
			if !asked[hash] || len(page.GetData()) > meshNativePageMax {
				return errors.New("native mesh: Control sent a page that was not asked for or is too large")
			}
			delete(asked, hash)
			pages[hash] = page.GetData()
		}
	})
	return pages, err
}

// WatchGraphHeads calls head for every head Control sends until ctx ends or
// the stream does.
func (m *MeshNative) WatchGraphHeads(ctx context.Context, networkID string, head func([]byte)) error {
	return m.with(ctx, func(service agentv1pb.AgentMeshNativeClient, trailer *metadata.MD) error {
		stream, err := service.WatchGraphHeads(ctx, &agentv1pb.WatchGraphHeadsRequest{NetworkId: networkID})
		if err != nil {
			return err
		}
		for {
			message, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				*trailer = stream.Trailer()
				return err
			}
			head(message.GetHead())
		}
	})
}
