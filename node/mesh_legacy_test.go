package node

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

const legacySourceJSON = `{"tag":"mesh-old","type":"mesh","config_version":1,` +
	`"network":{"name":"old","secret":"legacy-secret-value","secure_mode":true,"cipher":"aes-gcm","kind":"legacy"},` +
	`"node":{"address":"10.9.0.2/24","listen":{"port":4000}},` +
	`"peers":[{"address":"1.2.3.4:4000"}],"subnets":["192.168.1.0/24"],"routing":{"paths":[]}}`

func requireLegacyKeeping(t *testing.T) {
	t.Helper()
	if !legacyKeeping {
		t.Skip("the local legacy network is kept on Linux only")
	}
}

func legacyMember(id, name string) string {
	return `,"mesh":{"networks":[{"id":"` + id + `","name":"` + name + `","secret":"s","secure_mode":true,"address":"10.150.0.5/16"}]}`
}

func writeLegacySource(t *testing.T, c *meshComponent, content string) {
	t.Helper()
	if err := os.WriteFile(c.legacySource, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func legacyRecordNetworks(t *testing.T, c *meshComponent) []panel.MeshNetwork {
	t.Helper()
	data, err := os.ReadFile(c.legacyPath)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	var record legacyRecord
	if err := json.Unmarshal(data, &record); err != nil || record.Version != 1 {
		t.Fatalf("record = %s, %v", data, err)
	}
	return record.Networks
}

func lastApplied(kernel *fakeMesh) []panel.MeshNetwork {
	return kernel.applied[len(kernel.applied)-1]
}

func networkIDs(networks []panel.MeshNetwork) []string {
	ids := []string{}
	for _, network := range networks {
		ids = append(ids, network.ID)
	}
	return ids
}

func TestMeshLegacyNoSourceWritesEmptyRecord(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	if got := legacyRecordNetworks(t, c); len(got) != 0 {
		t.Fatalf("record = %+v", got)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 1 || hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
}

func TestMeshLegacyKeptThenReplacedByThePanel(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	kept := lastApplied(kernel)[1]
	if kept.Name != "old" || kept.Secret != "legacy-secret-value" || kept.Kind != panel.MeshKindLegacy || kept.NativeKeys != nil {
		t.Fatalf("kept = %+v", kept)
	}
	if got := legacyRecordNetworks(t, c); len(got) != 1 || got[0].Name != "old" {
		t.Fatalf("record = %+v", got)
	}
	if info, err := os.Stat(c.legacyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v, %v", info, err)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 2 || !hasAlert(status.Networks[1].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) ||
		hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
	payload, err := json.Marshal(status)
	if err != nil || strings.Contains(string(payload), "legacy-secret-value") {
		t.Fatalf("status leaks the secret: %s, %v", payload, err)
	}

	// The panel delivers the same name: its item replaces the local one.
	if err := c.apply(meshSnapshot(legacyMember("eu", "old"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"eu"}) {
		t.Fatalf("applied = %v", ids)
	}
	if got := legacyRecordNetworks(t, c); len(got) != 0 {
		t.Fatalf("record = %+v", got)
	}
	status, _, _ = c.status(context.Background())
	if len(status.Networks) != 1 || hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
	// Gone for good: the panel dropping it again does not bring it back.
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacyOtherKindsAreNotKept(t *testing.T) {
	requireLegacyKeeping(t)
	for name, kind := range map[string]string{"managed": `,"kind":"managed"`, "none": ``} {
		t.Run(name, func(t *testing.T) {
			kernel := &fakeMesh{supported: true}
			c := testMeshComponent(t, kernel, nil)
			writeLegacySource(t, c, `{"type":"mesh","config_version":1,"network":{"name":"old","secret":"x","secure_mode":true`+kind+`},"node":{"address":"10.9.0.2/24"}}`)
			if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
				t.Fatal(err)
			}
			if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
				t.Fatalf("applied = %v", ids)
			}
			if got := legacyRecordNetworks(t, c); len(got) != 0 {
				t.Fatalf("record = %+v", got)
			}
		})
	}
}

func TestMeshLegacyUnreadableHoldsTheMesh(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, `{not json`)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if len(kernel.applied) != 0 {
		t.Fatalf("applied = %+v", kernel.applied)
	}
	if _, err := os.Stat(c.legacyPath); !os.IsNotExist(err) {
		t.Fatalf("record written: %v", err)
	}
	status, _, ok := c.status(context.Background())
	if !ok || len(status.Networks) != 1 || !hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) ||
		status.Networks[0].Alerts[0].Detail != legacyDetailUnreadable {
		t.Fatalf("status = %+v", status)
	}
	// Fixed: the retry applies it.
	writeLegacySource(t, c, legacySourceJSON)
	c.retry()
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	if got := legacyRecordNetworks(t, c); len(got) != 1 {
		t.Fatalf("record = %+v", got)
	}
}

func TestMeshLegacyInvalidItemIsUnreadable(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, strings.Replace(legacySourceJSON, `"secret":"legacy-secret-value",`, ``, 1))
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil || len(kernel.applied) != 0 {
		t.Fatalf("apply: %v, applied %+v", err, kernel.applied)
	}
}

func TestMeshLegacyIDCollision(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := c.apply(meshSnapshot(legacyMember("legacy-local", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"legacy-local", "legacy-local-2"}) {
		t.Fatalf("applied = %v", ids)
	}
	if got := legacyRecordNetworks(t, c); got[0].ID != "legacy-local" {
		t.Fatalf("record = %+v", got)
	}
}

func TestMeshLegacyScannedOnce(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	writeLegacySource(t, c, legacySourceJSON)
	if err := c.apply(meshSnapshot(legacyMember("eu", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"eu"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestLegacyFromLayered(t *testing.T) {
	requireLegacyKeeping(t)
	item, err := legacyFromLayered([]byte(legacySourceJSON))
	if err != nil || item == nil {
		t.Fatalf("item %+v, %v", item, err)
	}
	want := panel.MeshNetwork{
		ID: "legacy-local", Name: "old", Secret: "legacy-secret-value", SecureMode: true, Cipher: "aes-gcm",
		Kind: panel.MeshKindLegacy, Address: "10.9.0.2/24", Listen: json.RawMessage(`{"port":4000}`),
		Peers: json.RawMessage(`[{"address":"1.2.3.4:4000"}]`), Subnets: json.RawMessage(`["192.168.1.0/24"]`),
		Routing: json.RawMessage(`{"paths":[]}`),
	}
	if !reflect.DeepEqual(*item, want) {
		t.Fatalf("item = %+v", *item)
	}
	if _, err := legacyFromLayered([]byte(`{"type":"other"}`)); err == nil {
		t.Fatal("a configuration of another type was accepted")
	}
}
