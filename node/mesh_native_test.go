package node

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	agentapi "github.com/AnixOps/anix-agent/v5/api/agent"
	"github.com/AnixOps/anix-agent/v5/api/panel"
	vCore "github.com/AnixOps/anix-agent/v5/core"
	agentcontrol "github.com/AnixOps/anix-control/sdk/agentcontrol"
)

const nativeNetworkID = "0b8335b0359dc29cc2842ac14cd4d418"

// fakeNativeKernel is a kernel with the native protocol: a certificate is one
// byte, its generation; the graph has the pages "p1" and "p2".
type fakeNativeKernel struct {
	*fakeMesh
	native     bool
	generation uint64
	notAfter   time.Time
	requests   int
	manifest   string
	pages      map[string]bool
	adopted    string
	refusal    string // failure code of the status
}

func (f *fakeNativeKernel) MeshNativeSupported() bool { return f.native }

func (f *fakeNativeKernel) MeshNativeRequest(context.Context, panel.MeshNativeParameters) ([]byte, error) {
	f.requests++
	return []byte("request"), nil
}

func (f *fakeNativeKernel) MeshNativeCertificate(_ context.Context, _ string, certificate []byte) (panel.MeshNativeDelivery, error) {
	f.generation = uint64(certificate[0])
	return panel.MeshNativeDelivery{Generation: f.generation, InUse: true}, nil
}

func (f *fakeNativeKernel) graph() panel.MeshNativeGraph {
	var graph panel.MeshNativeGraph
	if f.adopted != "" {
		graph.Adopted.ManifestHash = &f.adopted
		return graph
	}
	if f.manifest == "" {
		return graph
	}
	version := uint64(1)
	graph.Pending = &version
	for _, hash := range []string{"h1", "h2"} {
		if !f.pages[hash] {
			graph.Wanted = append(graph.Wanted, hash)
		}
	}
	return graph
}

func (f *fakeNativeKernel) MeshNativeGraph(context.Context, string) (panel.MeshNativeGraph, error) {
	return f.graph(), nil
}

func (f *fakeNativeKernel) MeshNativeDeliverGraph(_ context.Context, _ string, manifest []byte, pages [][]byte) (panel.MeshNativeGraph, error) {
	if manifest != nil {
		f.manifest = string(manifest)
	}
	for _, page := range pages {
		f.pages[string(page)] = true
	}
	if len(f.pages) == 2 {
		f.adopted = f.manifest
	}
	return f.graph(), nil
}

func (f *fakeNativeKernel) MeshStatus(ctx context.Context) (panel.MeshState, error) {
	state, err := f.fakeMesh.MeshStatus(ctx)
	for i := range state.Networks {
		status := map[string]any{"state": "preparing", "failure": nil, "certificate": nil}
		if f.generation > 0 {
			status["certificate"] = map[string]any{"generation": f.generation, "not_after": f.notAfter.Unix()}
		} else {
			status["failure"] = map[string]string{"code": "certificate_pending", "detail": ""}
		}
		state.Networks[i].Native, _ = json.Marshal(status)
	}
	return state, err
}

type fakeNativeControl struct {
	certificate []byte
	refuse      error
	head        []byte
	headErr     error
	headCalls   int
	pageCalls   int
}

func (f *fakeNativeControl) Parameters(context.Context, string) (panel.MeshNativeParameters, error) {
	return panel.MeshNativeParameters{NetworkID: nativeNetworkID}, nil
}

func (f *fakeNativeControl) RequestCertificate(context.Context, string, []byte) error {
	return f.refuse
}

func (f *fakeNativeControl) Certificate(context.Context, string) ([]byte, error) {
	return f.certificate, nil
}

func (f *fakeNativeControl) GraphHead(context.Context, string) ([]byte, error) {
	f.headCalls++
	return f.head, f.headErr
}

func (f *fakeNativeControl) GraphManifest(context.Context, string) ([]byte, error) {
	return []byte(hex.EncodeToString(f.head[8:])), nil
}

func (f *fakeNativeControl) GraphPages(_ context.Context, _ string, hashes []string) (map[string][]byte, error) {
	f.pageCalls++
	pages := map[string][]byte{}
	for _, hash := range hashes {
		pages[hash] = []byte(hash)
	}
	return pages, nil
}

func (f *fakeNativeControl) WatchGraphHeads(ctx context.Context, _ string, _ func([]byte)) error {
	<-ctx.Done()
	return ctx.Err()
}

const nativeMeshMember = `,"mesh":{"networks":[{"id":"cn","name":"n","secret":"s","secure_mode":true,"kind":"managed","address":"10.150.0.5/16",` +
	`"native":{"state":"STATE","network_id":"` + nativeNetworkID + `","ca_key_hash":"00","listen_port":11020}}]}`

func testNativeRelay(t *testing.T, state string, native bool) (*meshComponent, *fakeNativeKernel, *fakeNativeControl, *time.Time) {
	t.Helper()
	kernel := &fakeNativeKernel{fakeMesh: &fakeMesh{supported: true}, native: native, pages: map[string]bool{}}
	component := newMeshComponent(struct {
		vCore.Core
		*fakeNativeKernel
	}{fakeNativeKernel: kernel})
	component.takeover = testMeshComponent(t, kernel.fakeMesh, nil).takeover
	control := &fakeNativeControl{head: append(make([]byte, 8), make([]byte, 32)...)}
	control.head[0], control.head[8] = 1, 7
	now := time.Unix(1_800_000_000, 0)
	kernel.notAfter = now.Add(100 * time.Hour)
	relay := component.relay
	relay.now = func() time.Time { return now }
	relay.renewPath = filepath.Join(t.TempDir(), "native.json")
	relay.control = func() (meshNativeControl, error) { return control, nil }
	t.Cleanup(relay.close)
	snapshot := meshSnapshot(strings.Replace(nativeMeshMember, "STATE", state, 1))
	if err := component.apply(snapshot); err != nil {
		t.Fatal(err)
	}
	return component, kernel, control, &now
}

func TestMeshNativeEnrollsDeliversAndRenews(t *testing.T) {
	component, kernel, control, now := testNativeRelay(t, "preparing", true)
	relay, ctx := component.relay, context.Background()

	relay.step(ctx)
	if kernel.requests != 1 {
		t.Fatalf("requests: %d", kernel.requests)
	}
	if kernel.adopted != hex.EncodeToString(control.head[8:]) {
		t.Fatalf("graph not adopted: %q", kernel.adopted)
	}
	control.certificate = []byte{1}
	*now = now.Add(meshNativeStep)
	relay.step(ctx)
	if kernel.generation != 1 {
		t.Fatalf("generation: %d", kernel.generation)
	}
	// A kernel that lost the graph gets it again from what was fetched.
	kernel.adopted, kernel.manifest, kernel.pages = "", "", map[string]bool{}
	*now = now.Add(2 * time.Minute)
	relay.step(ctx)
	if kernel.adopted == "" || control.pageCalls != 1 || kernel.requests != 1 {
		t.Fatalf("adopted %q, page calls %d, requests %d", kernel.adopted, control.pageCalls, kernel.requests)
	}
	// Renewal, past half of the time the certificate had left.
	*now = now.Add(60 * time.Hour)
	relay.step(ctx)
	if kernel.requests != 2 {
		t.Fatalf("no renewal request: %d", kernel.requests)
	}
	control.certificate = []byte{2}
	*now = now.Add(meshNativeStep)
	relay.step(ctx)
	if kernel.generation != 2 {
		t.Fatalf("generation: %d", kernel.generation)
	}
}

func TestMeshNativeReportsARefusedCertificate(t *testing.T) {
	component, _, control, _ := testNativeRelay(t, "preparing", true)
	control.refuse = &agentapi.ControlError{Code: agentcontrol.ErrorCodeMeshKeyConflict, Err: errors.New("refused")}
	component.relay.step(context.Background())
	status, _, _ := component.status(context.Background())
	if !slices.Contains(status.Features, panel.MeshFeatureNative) || len(status.Networks) != 1 {
		t.Fatalf("status: %+v", status)
	}
	var native struct {
		Failure panel.MeshFailure `json:"failure"`
	}
	if err := json.Unmarshal(status.Networks[0].Native, &native); err != nil {
		t.Fatal(err)
	}
	if native.Failure.Code != "certificate_refused" || native.Failure.Detail != agentcontrol.ErrorCodeMeshKeyConflict {
		t.Fatalf("failure: %+v", native.Failure)
	}
}

func TestMeshNativeHoldsAnActiveNetworkFromAKernelWithoutIt(t *testing.T) {
	component, kernel, _, _ := testNativeRelay(t, "active", false)
	if last := kernel.applied[len(kernel.applied)-1]; len(last) != 0 {
		t.Fatalf("applied: %+v", last)
	}
	status, _, _ := component.status(context.Background())
	if len(status.Networks) != 1 || !hasAlert(status.Networks[0].Alerts, panel.MeshAlertNativeUnsupported) {
		t.Fatalf("status: %+v", status.Networks)
	}
	component.relay.step(context.Background())
	if kernel.requests != 0 {
		t.Fatal("relayed for a held network")
	}
}

// The renewal time stands when it cannot be recorded, and one that a wrong
// clock put past the end is not used.
func TestMeshNativeRenewalTime(t *testing.T) {
	component, _, _, now := testNativeRelay(t, "active", true)
	relay, network := component.relay, &meshNativeNetwork{}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	relay.renewPath = filepath.Join(file, "native.json")
	end := now.Add(100 * time.Hour)
	want := now.Add(50 * time.Hour)
	for range 3 {
		if at := relay.renewAt(network, nativeNetworkID, 1, end); !at.Equal(want) {
			t.Fatalf("renewal moved: %v, want %v", at, want)
		}
		*now = now.Add(20 * time.Hour)
	}

	relay.renewPath = filepath.Join(t.TempDir(), "native.json")
	record := `{"` + nativeNetworkID + `":{"generation":1,"renew_at":` + strconv.FormatInt(end.Unix()+1, 10) + `}}`
	if err := os.WriteFile(relay.renewPath, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	if at := relay.renewAt(&meshNativeNetwork{}, nativeNetworkID, 1, end); !at.Before(end) {
		t.Fatalf("renewal after the end: %v", at)
	}
}

// A head Control does not give is asked for less and less often.
func TestMeshNativeHeadBacksOff(t *testing.T) {
	component, _, control, now := testNativeRelay(t, "preparing", true)
	control.headErr = errors.New("not found")
	for range 360 { // an hour
		component.relay.step(context.Background())
		*now = now.Add(meshNativeStep)
	}
	if control.headCalls < 5 || control.headCalls > 20 {
		t.Fatalf("head calls in an hour: %d", control.headCalls)
	}
}

// A refusal that waits for the next configuration ends with an unchanged one
// too (a new session delivers it), after the wait.
func TestMeshNativeGoesOnAfterAnUnchangedConfiguration(t *testing.T) {
	component, kernel, control, now := testNativeRelay(t, "preparing", true)
	relay, ctx := component.relay, context.Background()
	control.refuse = &agentapi.ControlError{Code: agentcontrol.ErrorCodeMeshNotFound, Err: errors.New("refused")}
	relay.step(ctx)
	*now = now.Add(time.Hour)
	relay.step(ctx)
	if kernel.requests != 1 {
		t.Fatalf("requests while stopped: %d", kernel.requests)
	}
	control.refuse = nil
	if err := component.apply(meshSnapshot(strings.Replace(nativeMeshMember, "STATE", "preparing", 1))); err != nil {
		t.Fatal(err)
	}
	relay.step(ctx)
	if kernel.requests != 2 {
		t.Fatalf("requests after the configuration: %d", kernel.requests)
	}
}

// A configuration the kernel refused leaves its networks running: they still
// get their certificates.
func TestMeshNativeGoesOnAfterARefusedConfiguration(t *testing.T) {
	component, kernel, _, _ := testNativeRelay(t, "active", true)
	component.mu.Lock()
	component.err = errors.New("the kernel refused the configuration")
	component.mu.Unlock()
	component.relay.step(context.Background())
	if kernel.requests != 1 {
		t.Fatalf("requests: %d", kernel.requests)
	}
}
