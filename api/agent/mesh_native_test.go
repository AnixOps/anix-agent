package agent

import (
	"testing"

	agentcontrol "github.com/AnixOps/anix-control/sdk/agentcontrol"
	agentv1pb "github.com/AnixOps/anix-control/sdk/api/agent/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// fakeMeshNative answers the pages asked for by name.
type fakeMeshNative struct {
	agentv1pb.UnimplementedAgentMeshNativeServer
	control *fakeControl
}

func (f fakeMeshNative) GetGraphPages(request *agentv1pb.GetGraphPagesRequest, stream agentv1pb.AgentMeshNative_GetGraphPagesServer) error {
	chain := peerChain(stream.Context())
	if len(chain) == 0 {
		return status.Error(codes.Unauthenticated, "a client certificate is required")
	}
	if _, err := f.control.verifyPeer(chain); err != nil {
		return err
	}
	for _, hash := range request.GetHashes() {
		page := &agentv1pb.GraphPage{Hash: hash, Data: []byte(hash)}
		switch hash {
		case "missing":
			stream.SetTrailer(metadata.Pairs(agentcontrol.MetadataErrorCode, agentcontrol.ErrorCodeMeshNotFound))
			return status.Error(codes.NotFound, "resource not found")
		case "large":
			page.Data = make([]byte, meshNativePageMax+1)
		case "other":
			page.Hash = "unasked"
		}
		if err := stream.Send(page); err != nil {
			return err
		}
	}
	return nil
}

func TestMeshNativeGraphPages(t *testing.T) {
	shortenIdentityRetries(t)
	fake := newFakeControl(t, fakeModeRequired, true)
	client := fake.client(t, fake.withCredential(t, t.TempDir(), "anixagt_test-credential"))
	startClient(t, client)
	waitReady(t, client)
	_, err := client.MeshNative()
	require.ErrorIs(t, err, ErrSessionGone, "not negotiated")

	native := &MeshNative{client: client, identity: client.identity.certificate()}
	pages, err := native.GraphPages(t.Context(), "n", []string{"a", "b"})
	require.NoError(t, err)
	require.Equal(t, map[string][]byte{"a": []byte("a"), "b": []byte("b")}, pages)

	_, err = native.GraphPages(t.Context(), "n", []string{"missing"})
	require.Equal(t, agentcontrol.ErrorCodeMeshNotFound, MeshNativeCode(err))
	for _, hash := range []string{"large", "other"} {
		_, err = native.GraphPages(t.Context(), "n", []string{hash})
		require.ErrorContains(t, err, "not asked for or is too large")
	}
}
