package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/mesh"
)

// legacySourceJSON is the shape the standalone installer's importer writes
// (the kernel's mesh configuration: no type, no tag; listen is a list,
// peers are objects, subnets an object).
const legacySourceJSON = `{"config_version":1,` +
	`"network":{"name":"office","secret":"legacy-secret-value","kind":"legacy","secure_mode":false,"cipher":"aes-256-gcm"},` +
	`"node":{"address":"10.126.0.5/24","address_v6":"fd00::5/64","role":"full","hostname":"edge-1","mtu":1380,"relay":false,` +
	`"listen":[{"transport":"tcp","port":20010},{"transport":"udp","port":20010}]},` +
	`"peers":[{"server":"peer.example","port":20010,"transport":"tcp"}],` +
	`"subnets":{"advertise":["192.168.10.0/24"]},"routing":{"policy":"latency"}}`

func requireLegacyKeeping(t *testing.T) {
	t.Helper()
	if !legacyKeeping {
		t.Skip("the local legacy network is kept on Linux only")
	}
}

func legacyMember(id, name string) string {
	return legacyMemberKind(id, name, "")
}

func legacyMemberKind(id, name, kind string) string {
	if kind != "" {
		kind = `,"kind":"` + kind + `"`
	}
	return `,"mesh":{"networks":[{"id":"` + id + `","name":"` + name + `","secret":"s","secure_mode":true,"address":"10.150.0.5/16"` + kind + `}]}`
}

func writeLegacySource(t *testing.T, c *meshComponent, content string) {
	t.Helper()
	if err := os.WriteFile(c.legacySource, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func legacyRecordItems(t *testing.T, c *meshComponent) []mesh.KeptLegacy {
	t.Helper()
	items, err := mesh.LoadLegacyRecord(c.legacyPath)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return items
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

func alertReason(entry panel.MeshNetworkStatus, code string) string {
	for _, alert := range entry.Alerts {
		if alert.Code == code {
			return alert.Reason
		}
	}
	return ""
}

func alertDetail(entry panel.MeshNetworkStatus, code string) (string, bool) {
	for _, alert := range entry.Alerts {
		if alert.Code == code {
			return alert.Detail, true
		}
	}
	return "", false
}

func TestMeshLegacyNoSourceKeepsNothingAndWritesNoRecord(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	if _, err := os.Stat(c.legacyPath); !os.IsNotExist(err) {
		t.Fatalf("record written: %v", err)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 1 || hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
}

func TestMeshLegacyKeptFromTheRealFormat(t *testing.T) {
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
	if kept.Name != "office" || kept.Kind != panel.MeshKindLegacy || kept.NativeKeys != nil {
		t.Fatalf("kept = %+v", kept)
	}
	// The layered object goes as it is: hostname, mtu and relay survive.
	for _, field := range []string{`"hostname":"edge-1"`, `"mtu":1380`, `"relay":false`, `"policy":"latency"`, `"advertise"`} {
		if !strings.Contains(string(kept.Layered), field) {
			t.Fatalf("layered lost %s: %s", field, kept.Layered)
		}
	}
	items := legacyRecordItems(t, c)
	if len(items) != 1 || items[0].ID != "legacy-local" || items[0].Name != "office" {
		t.Fatalf("record = %+v", items)
	}
	if info, err := os.Stat(c.legacyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v, %v", info, err)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 2 || hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
	detail, ok := alertDetail(status.Networks[1], panel.MeshAlertLegacyNetworkUnmanaged)
	if !ok || detail != "office" {
		t.Fatalf("alerts = %+v", status.Networks[1].Alerts)
	}
	if reason := alertReason(status.Networks[1], panel.MeshAlertLegacyNetworkUnmanaged); reason != panel.MeshLegacyReasonKept {
		t.Fatalf("reason = %q", reason)
	}
	if status.Networks[1].Name != "office" || status.Networks[0].Name != "" {
		t.Fatalf("names = %q, %q", status.Networks[0].Name, status.Networks[1].Name)
	}
	payload, err := json.Marshal(status)
	if err != nil || strings.Contains(string(payload), "legacy-secret-value") {
		t.Fatalf("status leaks the secret: %s, %v", payload, err)
	}
	// The kept entry marshals its name and the alert its reason; a panel
	// entry has no name.
	var decoded struct {
		Networks []struct {
			Name   string `json:"name"`
			Alerts []struct {
				Reason string `json:"reason"`
			} `json:"alerts"`
		} `json:"networks"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil || len(decoded.Networks) != 2 ||
		decoded.Networks[1].Name != "office" || len(decoded.Networks[1].Alerts) != 1 || decoded.Networks[1].Alerts[0].Reason != "kept" ||
		decoded.Networks[0].Name != "" || strings.Count(string(payload), `"name"`) != 1 {
		t.Fatalf("json = %s, %v", payload, err)
	}
}

func TestMeshLegacyRecordWrittenByKeepLegacyIsRead(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	// The record a root `mesh takeover` left; the source is gone.
	writeLegacySource(t, c, legacySourceJSON)
	if err := mesh.KeepLegacy(c.legacySource, c.legacyPath, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(c.legacySource); err != nil {
		t.Fatal(err)
	}
	c.legacyKeep = func(string, string, map[string]bool) error { return errors.New("the record exists: no keeping") }
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacyPanelLegacyReplacesOnlyOnceRunning(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true, failures: map[string]*panel.MeshFailure{"eu": {Code: "starting"}}}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	// The panel delivers the same name as a legacy network.
	if err := c.apply(meshSnapshot(legacyMemberKind("eu", "office", "legacy"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"eu"}) {
		t.Fatalf("applied = %v", ids)
	}
	// The kernel does not run it yet: the record keeps the local one.
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 1 || status.Networks[0].Running {
		t.Fatalf("status = %+v", status)
	}
	if items := legacyRecordItems(t, c); len(items) != 1 {
		t.Fatalf("record = %+v", items)
	}
	// Still not: the record stays, and the local one is not submitted.
	c.status(context.Background())
	if items := legacyRecordItems(t, c); len(items) != 1 {
		t.Fatalf("record = %+v", items)
	}
	// It runs now: the local one leaves the record.
	delete(kernel.failures, "eu")
	status, _, _ = c.status(context.Background())
	if len(status.Networks) != 1 || !status.Networks[0].Running || hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
	if items := legacyRecordItems(t, c); len(items) != 0 {
		t.Fatalf("record = %+v", items)
	}
	// Gone for good: the panel dropping it does not bring it back.
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacyPanelManagedOfTheSameNameIsNotApplied(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	for _, kind := range []string{"managed", "", "bogus"} {
		if err := c.apply(meshSnapshot(legacyMemberKind("eu", "office", kind))); err != nil {
			t.Fatal(err)
		}
		if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"legacy-local"}) {
			t.Fatalf("kind %q: applied = %v", kind, ids)
		}
		status, _, _ := c.status(context.Background())
		if len(status.Networks) != 2 {
			t.Fatalf("kind %q: status = %+v", kind, status)
		}
		panelEntry := status.Networks[0]
		detail, ok := alertDetail(panelEntry, panel.MeshAlertLegacyNetworkUnmanaged)
		if panelEntry.ID != "eu" || panelEntry.Running || panelEntry.Error != "" || !ok ||
			detail != "a local legacy network has this name; the panel's network is not applied" {
			t.Fatalf("kind %q: panel entry = %+v", kind, panelEntry)
		}
		if reason := alertReason(panelEntry, panel.MeshAlertLegacyNetworkUnmanaged); reason != panel.MeshLegacyReasonNameTaken || panelEntry.Name != "" {
			t.Fatalf("kind %q: reason = %q, name = %q", kind, reason, panelEntry.Name)
		}
		if items := legacyRecordItems(t, c); len(items) != 1 {
			t.Fatalf("kind %q: record = %+v", kind, items)
		}
	}
}

func TestMeshLegacyKeptIDGivesWayToAPanelNetwork(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	// First keep with a panel network on the preferred id.
	if err := c.apply(meshSnapshot(legacyMember("legacy-local", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"legacy-local", "legacy-local-2"}) {
		t.Fatalf("applied = %v", ids)
	}
	if items := legacyRecordItems(t, c); items[0].ID != "legacy-local-2" {
		t.Fatalf("record = %+v", items)
	}
	// A panel network takes the stored id: the kept one is renamed, once,
	// in the record, and both networks are applied.
	if err := c.apply(meshSnapshot(legacyMember("legacy-local-2", "other"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"legacy-local-2", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	if applied := lastApplied(kernel); applied[0].Name != "other" || applied[1].Name != "office" {
		t.Fatalf("applied = %+v", applied)
	}
	if items := legacyRecordItems(t, c); len(items) != 1 || items[0].ID != "legacy-local" {
		t.Fatalf("record = %+v", items)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 2 || !status.Networks[0].Running || hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) ||
		!hasAlert(status.Networks[1].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
	// Stable afterwards.
	if err := c.apply(meshSnapshot(legacyMember("cn", "other"))); err != nil {
		t.Fatal(err)
	}
	if items := legacyRecordItems(t, c); items[0].ID != "legacy-local" {
		t.Fatalf("record = %+v", items)
	}
}

func TestMeshLegacyKernelRefusingTheKeptNetworkStillRunsThePanels(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true, refuseKept: errors.New("anixcore mesh: bad field near legacy-secret-value")}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	status, _, _ := c.status(context.Background())
	payload, _ := json.Marshal(status)
	if len(status.Networks) != 2 || !status.Networks[0].Running || status.Networks[0].Error != "" || strings.Contains(string(payload), "legacy-secret-value") {
		t.Fatalf("status = %s", payload)
	}
	detail, ok := alertDetail(status.Networks[1], panel.MeshAlertLegacyNetworkUnmanaged)
	if !ok || detail != "the kernel refused the kept local legacy network; it is not applied" || status.Networks[1].Error != "" {
		t.Fatalf("kept entry = %+v", status.Networks[1])
	}
	if reason := alertReason(status.Networks[1], panel.MeshAlertLegacyNetworkUnmanaged); reason != panel.MeshLegacyReasonKernelRefused || status.Networks[1].Name != "office" || status.Networks[0].Name != "" {
		t.Fatalf("kept entry reason/name = %q, %q", reason, status.Networks[1].Name)
	}
	if items := legacyRecordItems(t, c); len(items) != 1 {
		t.Fatalf("record = %+v", items)
	}
	// Still refused: the retry keeps the panel's networks running.
	c.retry()
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	// Fixed: the retry applies it with the kept one.
	kernel.refuseKept = nil
	c.retry()
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	status, _, _ = c.status(context.Background())
	if detail, _ := alertDetail(status.Networks[1], panel.MeshAlertLegacyNetworkUnmanaged); detail == legacyDetailRefused {
		t.Fatalf("status = %+v", status)
	}
	if c.keptRefused {
		t.Fatal("the refusal state stays after the fix")
	}
}

func TestMeshLegacyOtherKindsAreNotKept(t *testing.T) {
	requireLegacyKeeping(t)
	for name, kind := range map[string]string{"managed": `,"kind":"managed"`, "none": ``} {
		t.Run(name, func(t *testing.T) {
			kernel := &fakeMesh{supported: true}
			c := testMeshComponent(t, kernel, nil)
			writeLegacySource(t, c, `{"config_version":1,"network":{"name":"old","secret":"x","secure_mode":true`+kind+`},"node":{"address":"10.9.0.2/24"}}`)
			if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
				t.Fatal(err)
			}
			if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
				t.Fatalf("applied = %v", ids)
			}
			if items := legacyRecordItems(t, c); len(items) != 0 {
				t.Fatalf("record = %+v", items)
			}
		})
	}
}

// A local configuration that cannot be used never holds the panel's
// networks back: they are applied, each with the alert, and nothing is
// recorded, so a later fix is still kept.
func TestMeshLegacyUnusableSourceDoesNotHoldTheMesh(t *testing.T) {
	requireLegacyKeeping(t)
	cases := []struct {
		name   string
		source string
		keep   func(source, record string, used map[string]bool) error
		detail string
		reason string
	}{
		{"permission", "", func(string, string, map[string]bool) error {
			return fmt.Errorf("open: %w", mesh.ErrLegacyPermission)
		}, "the local legacy configuration cannot be read by the Agent; run anix-agent mesh takeover as root", panel.MeshLegacyReasonConfigPermission},
		{"invalid", `{not json`, nil, "the local legacy configuration is invalid; the legacy network is not kept", panel.MeshLegacyReasonConfigInvalid},
		{"missing secret", strings.Replace(legacySourceJSON, `"secret":"legacy-secret-value",`, ``, 1), nil,
			"the local legacy configuration is invalid; the legacy network is not kept", panel.MeshLegacyReasonConfigInvalid},
		{"io", "", func(string, string, map[string]bool) error { return errors.New("input/output error") },
			"the local legacy configuration could not be read; retrying", panel.MeshLegacyReasonConfigIO},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kernel := &fakeMesh{supported: true}
			c := testMeshComponent(t, kernel, nil)
			if tc.source != "" {
				writeLegacySource(t, c, tc.source)
			}
			c.legacyKeep = tc.keep
			if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
				t.Fatal(err)
			}
			if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
				t.Fatalf("applied = %v", ids)
			}
			if _, err := os.Stat(c.legacyPath); !os.IsNotExist(err) {
				t.Fatalf("record written: %v", err)
			}
			status, _, ok := c.status(context.Background())
			if !ok || len(status.Networks) != 1 || !status.Networks[0].Running {
				t.Fatalf("status = %+v", status)
			}
			if detail, found := alertDetail(status.Networks[0], panel.MeshAlertLegacyNetworkUnmanaged); !found || detail != tc.detail {
				t.Fatalf("alerts = %+v", status.Networks[0].Alerts)
			}
			if reason := alertReason(status.Networks[0], panel.MeshAlertLegacyNetworkUnmanaged); reason != tc.reason || status.Networks[0].Name != "" {
				t.Fatalf("reason = %q, name = %q", reason, status.Networks[0].Name)
			}
			if c.legacyWarned == "" {
				t.Fatal("the error was not logged")
			}
			// Fixed: the retry keeps it and the alert changes to the kept one.
			c.legacyKeep = nil
			writeLegacySource(t, c, legacySourceJSON)
			c.retry()
			if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
				t.Fatalf("applied = %v", ids)
			}
			if items := legacyRecordItems(t, c); len(items) != 1 {
				t.Fatalf("record = %+v", items)
			}
			if c.legacyWarned != "" {
				t.Fatal("the logged error stays after the fix")
			}
		})
	}
}

func TestMeshLegacyUnreadableSourceFile(t *testing.T) {
	requireLegacyKeeping(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := os.Chmod(c.legacySource, 0); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	status, _, _ := c.status(context.Background())
	if detail, _ := alertDetail(status.Networks[0], panel.MeshAlertLegacyNetworkUnmanaged); detail != legacyDetailPermission {
		t.Fatalf("status = %+v", status)
	}
}

func TestMeshLegacyDamagedRecordIsInvalid(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := os.WriteFile(c.legacyPath, []byte(`{"version":2,"networks":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	status, _, _ := c.status(context.Background())
	if detail, _ := alertDetail(status.Networks[0], panel.MeshAlertLegacyNetworkUnmanaged); detail != legacyDetailInvalid {
		t.Fatalf("status = %+v", status)
	}
}

func TestMeshLegacyScannedOnceWhileTheRecordExists(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	// The operator leaves the legacy network on purpose: an empty record,
	// whatever the source says.
	if err := mesh.WriteLegacyRecord(c.legacyPath, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("eu", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"eu"}) {
		t.Fatalf("applied = %v", ids)
	}
	// Deleting the record reads the source again.
	if err := os.Remove(c.legacyPath); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("na", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"na", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacyNotKeptOffLinux(t *testing.T) {
	old := legacyKeeping
	legacyKeeping = false
	t.Cleanup(func() { legacyKeeping = old })
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	c.legacyKeep = func(string, string, map[string]bool) error {
		t.Error("the local configuration was read")
		return nil
	}
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	if _, err := os.Stat(c.legacyPath); !os.IsNotExist(err) {
		t.Fatalf("record written: %v", err)
	}
}

func TestMeshLegacyInstallerHoldsTheMeshWhileItRuns(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, map[string]bool{mesh.InstallerService: true})
	// Without a takeover in the member, the installed installer is checked.
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if len(kernel.applied) != 1 {
		t.Fatalf("applied without the installer installed: %+v", kernel.applied)
	}
	c = testMeshComponent(t, kernel, map[string]bool{mesh.InstallerService: true})
	installed := filepath.Join(t.TempDir(), "anixops-mesh.service")
	if err := os.WriteFile(installed, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c.installerFiles = []string{filepath.Join(t.TempDir(), "absent"), installed}
	before := len(kernel.applied)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if len(kernel.applied) != before {
		t.Fatalf("applied while the installer runs: %+v", kernel.applied)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 1 || !hasAlert(status.Networks[0].Alerts, panel.MeshAlertTakeoverPending) ||
		status.Takeover == nil || !status.Takeover.Found {
		t.Fatalf("status = %+v", status)
	}
	if c.member.Takeover != nil {
		t.Fatalf("the panel's member was changed: %+v", c.member.Takeover)
	}
}

func TestMeshLegacyInstallerNamesGoToDetect(t *testing.T) {
	requireLegacyKeeping(t)
	var checked []string
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	c.takeover.Run = func(args ...string) error {
		checked = append(checked, args[len(args)-1])
		return context.Canceled
	}
	installed := filepath.Join(t.TempDir(), "anixops-mesh")
	if err := os.WriteFile(installed, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	c.installerFiles = []string{installed}
	if err := c.apply(meshSnapshot(meshMember)); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, name := range checked {
		found[name] = true
	}
	if !found[mesh.InstallerService] || !found["old.service"] {
		t.Fatalf("checked = %v", checked)
	}
}

func TestMeshLegacyKernelRefusalIsReportedWithoutItsText(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true, applyErr: errors.New("anixcore mesh: bad field near legacy-secret-value")}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	err := c.apply(meshSnapshot(legacyMember("cn", "n")))
	if !errors.Is(err, errKernelRefusedKept) {
		t.Fatalf("apply = %v", err)
	}
	status, _, _ := c.status(context.Background())
	payload, _ := json.Marshal(status)
	if len(status.Networks) != 2 || status.Networks[0].Error != errKernelRefusedKept.Error() ||
		strings.Contains(string(payload), "legacy-secret-value") {
		t.Fatalf("status = %s", payload)
	}
	// Without a kept network the kernel's text goes on as it was.
	kernel = &fakeMesh{supported: true, applyErr: errors.New("kernel text")}
	c = testMeshComponent(t, kernel, nil)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err == nil || err.Error() != "kernel text" {
		t.Fatalf("apply = %v", err)
	}
}

func TestMeshLegacyTwoRenamedKeptItemsNeverShareAnID(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	// Two kept items, each on an id that a panel network takes. (A record
	// that repeats an id is invalid, so the stored ids differ.)
	second := strings.Replace(legacySourceJSON, `"name":"office"`, `"name":"branch"`, 1)
	err := mesh.WriteLegacyRecord(c.legacyPath, []mesh.KeptLegacy{
		{ID: "aa", Name: "office", Config: json.RawMessage(legacySourceJSON)},
		{ID: "bb", Name: "branch", Config: json.RawMessage(second)},
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := meshSnapshot(`,"mesh":{"networks":[` +
		`{"id":"aa","name":"n1","secret":"s","secure_mode":true,"address":"10.150.0.5/16"},` +
		`{"id":"bb","name":"n2","secret":"s","secure_mode":true,"address":"10.151.0.5/16"}]}`)
	if err := c.apply(snapshot); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"aa", "bb", "legacy-local", "legacy-local-2"}) {
		t.Fatalf("applied = %v", ids)
	}
	items := legacyRecordItems(t, c) // a repeated id would make the record invalid
	if len(items) != 2 || items[0].ID == items[1].ID {
		t.Fatalf("record = %+v", items)
	}
}

func TestMeshLegacyDegradedApplyKeepsTheSameNamePanelNetwork(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true, refuseKept: errors.New("anixcore mesh: refused")}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	// A managed panel network of the kept name is held back while the kept
	// one runs; once the kernel refuses the kept one, the panel's runs.
	if err := c.apply(meshSnapshot(legacyMemberKind("eu", "office", "managed"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"eu"}) {
		t.Fatalf("applied = %v", ids)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 2 || !status.Networks[0].Running || hasAlert(status.Networks[0].Alerts, panel.MeshAlertLegacyNetworkUnmanaged) {
		t.Fatalf("status = %+v", status)
	}
	warned := c.keptRefusalWarned
	if warned == "" {
		t.Fatal("the refusal was not noted")
	}
	c.retry()
	if c.keptRefusalWarned != warned {
		t.Fatalf("warned state changed: %q", c.keptRefusalWarned)
	}
	kernel.refuseKept = nil
	c.retry()
	if c.keptRefusalWarned != "" {
		t.Fatal("the refusal state stays after the fix")
	}
}

func legacyState(t *testing.T, c *meshComponent) mesh.LegacyState {
	t.Helper()
	state, err := mesh.LoadLegacyState(c.legacyPath)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return state
}

func TestMeshLegacyKeptDetailIsTheBareName(t *testing.T) {
	if got := legacyKeptDetail("office"); got != "office" {
		t.Fatalf("detail = %q", got)
	}
}

func TestMeshLegacyDeliveredThenRemovedIsRetired(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := c.apply(meshSnapshot(legacyMemberKind("pl", "office", "legacy"))); err != nil {
		t.Fatal(err)
	}
	state := legacyState(t, c)
	if !reflect.DeepEqual(state.Delivered, []string{"office"}) || len(state.Retired) != 0 {
		t.Fatalf("state = %+v", state)
	}
	// The installer's file appears later; the panel stops delivering.
	writeLegacySource(t, c, legacySourceJSON)
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	state = legacyState(t, c)
	if !reflect.DeepEqual(state.Retired, []string{"office"}) || len(state.Delivered) != 0 {
		t.Fatalf("state = %+v", state)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	// The installer's file remains.
	if _, err := os.Stat(c.legacySource); err != nil {
		t.Fatalf("source: %v", err)
	}
}

func TestMeshLegacyRetirementSurvivesARestart(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := c.apply(meshSnapshot(legacyMemberKind("pl", "office", "legacy"))); err != nil {
		t.Fatal(err)
	}
	restarted := testMeshComponent(t, kernel, nil)
	restarted.legacyPath, restarted.legacySource = c.legacyPath, c.legacySource
	if err := restarted.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if state := legacyState(t, c); !reflect.DeepEqual(state.Retired, []string{"office"}) {
		t.Fatalf("state = %+v", state)
	}
}

func TestMeshLegacyRetiredItemIsNotKeptEvenWithTheSourcePresent(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := mesh.WriteLegacyState(c.legacyPath, mesh.LegacyState{Retired: []string{"office"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	// A retired item that sits in the record is left out too.
	items := []mesh.KeptLegacy{{ID: "legacy-local", Name: "office", Config: json.RawMessage(legacySourceJSON)}}
	if err := mesh.WriteLegacyState(c.legacyPath, mesh.LegacyState{Networks: items, Retired: []string{"office"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacyRedeliveryClearsTheRetirement(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := mesh.WriteLegacyState(c.legacyPath, mesh.LegacyState{Retired: []string{"office", "other"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMemberKind("pl", "office", "legacy"))); err != nil {
		t.Fatal(err)
	}
	state := legacyState(t, c)
	if !reflect.DeepEqual(state.Retired, []string{"other"}) || !reflect.DeepEqual(state.Delivered, []string{"office"}) {
		t.Fatalf("state = %+v", state)
	}
}

// requireSourceIntact fails unless the installer's file still holds exactly
// want: retirement never removes or changes it.
func requireSourceIntact(t *testing.T, c *meshComponent, want string) {
	t.Helper()
	got, err := os.ReadFile(c.legacySource)
	if err != nil || string(got) != want {
		t.Fatalf("source = %q, %v", got, err)
	}
}

func TestMeshLegacyRetirementNeverRemovesTheSource(t *testing.T) {
	requireLegacyKeeping(t)
	cases := []struct {
		name  string
		first string
		next  string
	}{
		{"disappears from one delivery", legacyMemberKind("pl", "office", "legacy"), legacyMember("cn", "n")},
		{"renamed by the panel", legacyMemberKind("pl", "office", "legacy"), legacyMemberKind("pl", "office2", "legacy")},
		{"kind changes", legacyMemberKind("pl", "office", "legacy"), legacyMemberKind("pl", "office", "managed")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kernel := &fakeMesh{supported: true}
			c := testMeshComponent(t, kernel, nil)
			if err := c.apply(meshSnapshot(tc.first)); err != nil {
				t.Fatal(err)
			}
			writeLegacySource(t, c, legacySourceJSON)
			if err := c.apply(meshSnapshot(tc.next)); err != nil {
				t.Fatal(err)
			}
			if state := legacyState(t, c); !reflect.DeepEqual(state.Retired, []string{"office"}) {
				t.Fatalf("state = %+v", state)
			}
			requireSourceIntact(t, c, legacySourceJSON)
			// Delivered anew, then gone again: still nothing removed.
			if err := c.apply(meshSnapshot(tc.first)); err != nil {
				t.Fatal(err)
			}
			if err := c.apply(meshSnapshot(tc.next)); err != nil {
				t.Fatal(err)
			}
			requireSourceIntact(t, c, legacySourceJSON)
		})
	}
}

func TestMeshLegacyRetiredInTheRecordAfterARestartKeepsTheSource(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	if err := mesh.WriteLegacyState(c.legacyPath, mesh.LegacyState{Retired: []string{"office"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	requireSourceIntact(t, c, legacySourceJSON)
	restarted := testMeshComponent(t, kernel, nil)
	restarted.legacyPath, restarted.legacySource = c.legacyPath, c.legacySource
	if err := restarted.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	requireSourceIntact(t, restarted, legacySourceJSON)
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacyOperatorUndoOfRetirementKeepsTheNetworkAgain(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, legacySourceJSON)
	items := []mesh.KeptLegacy{{ID: "legacy-local", Name: "office", Config: json.RawMessage(legacySourceJSON)}}
	if err := mesh.WriteLegacyState(c.legacyPath, mesh.LegacyState{Networks: items, Delivered: []string{"office"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if state := legacyState(t, c); !reflect.DeepEqual(state.Retired, []string{"office"}) {
		t.Fatalf("state = %+v", state)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn"}) {
		t.Fatalf("applied = %v", ids)
	}
	requireSourceIntact(t, c, legacySourceJSON)
	// The operator drops the retired entry and restarts the Agent.
	state := legacyState(t, c)
	state.Retired = nil
	if err := mesh.WriteLegacyState(c.legacyPath, state); err != nil {
		t.Fatal(err)
	}
	restarted := testMeshComponent(t, kernel, nil)
	restarted.legacyPath, restarted.legacySource = c.legacyPath, c.legacySource
	if err := restarted.apply(meshSnapshot(legacyMember("cn", "n"))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	requireSourceIntact(t, restarted, legacySourceJSON)
}

func TestMeshLegacyMoreThan64NamesAreNotTracked(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	if err := mesh.WriteLegacyState(c.legacyPath, mesh.LegacyState{Delivered: []string{"zzz"}}); err != nil {
		t.Fatal(err)
	}
	var networks []string
	for i := 0; i < 65; i++ {
		networks = append(networks, fmt.Sprintf(`{"id":"n%02d","name":"a%02d","secret":"s","secure_mode":true,"address":"10.150.%d.5/24","kind":"legacy"}`, i, i, i))
	}
	snapshot := meshSnapshot(`,"mesh":{"networks":[` + strings.Join(networks, ",") + `]}`)
	if err := c.apply(snapshot); err != nil {
		t.Fatal(err)
	}
	state := legacyState(t, c)
	if len(state.Retired) != 0 || !reflect.DeepEqual(state.Delivered, []string{"zzz"}) {
		t.Fatalf("state = %+v", state)
	}
}

// keptSourceListen is the installer's configuration with the given
// node.listen list (raw JSON).
func keptSourceListen(listen string) string {
	return `{"config_version":1,` +
		`"network":{"name":"office","secret":"legacy-secret-value","kind":"legacy","secure_mode":false},` +
		`"node":{"address":"10.126.0.5/24","role":"full","listen":` + listen + `},` +
		`"peers":[],"routing":{"policy":"latency"}}`
}

// listenMember is a member with one panel network listening on listen (raw
// JSON); an empty listen leaves the field out.
func listenMember(id, name, kind, listen string) string {
	if kind != "" {
		kind = `,"kind":"` + kind + `"`
	}
	if listen != "" {
		listen = `,"listen":` + listen
	}
	return `,"mesh":{"networks":[{"id":"` + id + `","name":"` + name + `","secret":"panel-secret-value","secure_mode":true,"address":"10.150.0.5/16"` + kind + listen + `}]}`
}

const bothOn11010 = `[{"transport":"tcp","port":11010},{"transport":"udp","port":11010}]`

func TestMeshLegacyPortConflictHoldsThePanelNetwork(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, keptSourceListen(bothOn11010))
	if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", bothOn11010))); err != nil {
		t.Fatal(err)
	}
	// The kept network is submitted, the panel's is not.
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	status, _, _ := c.status(context.Background())
	if len(status.Networks) != 2 {
		t.Fatalf("status = %+v", status)
	}
	held := status.Networks[0]
	detail, ok := alertDetail(held, panel.MeshAlertLegacyNetworkUnmanaged)
	if held.ID != "cn" || held.Running || held.Error != "" || !ok ||
		alertReason(held, panel.MeshAlertLegacyNetworkUnmanaged) != panel.MeshLegacyReasonPortConflict ||
		!strings.Contains(detail, "11010") || strings.Contains(detail, "secret") {
		t.Fatalf("panel entry = %+v", held)
	}
	keptEntry := status.Networks[1]
	if !keptEntry.Running || alertReason(keptEntry, panel.MeshAlertLegacyNetworkUnmanaged) != panel.MeshLegacyReasonKept {
		t.Fatalf("kept entry = %+v", keptEntry)
	}
	payload, _ := json.Marshal(status)
	if strings.Contains(string(payload), "panel-secret-value") || strings.Contains(string(payload), "legacy-secret-value") {
		t.Fatalf("status leaks a secret: %s", payload)
	}
}

func TestMeshLegacyDifferentPortIsNoConflict(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, keptSourceListen(bothOn11010))
	if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", `[{"transport":"tcp","port":11012},{"transport":"udp","port":11012}]`))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	status, _, _ := c.status(context.Background())
	if reason := alertReason(status.Networks[0], panel.MeshAlertLegacyNetworkUnmanaged); reason != "" {
		t.Fatalf("panel entry = %+v", status.Networks[0])
	}
}

func TestMeshLegacyPortConflictEndsWhenTheDeliveryChangesThePort(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, keptSourceListen(bothOn11010))
	if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", bothOn11010))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	if c.portWarned == "" {
		t.Fatal("the conflict was not noted")
	}
	// The same delivery again does not change the note.
	before := c.portWarned
	if err := c.run(c.member, nil); err != nil || c.portWarned != before {
		t.Fatalf("run: %v, note %q", err, c.portWarned)
	}
	// A later delivery with another port starts the network by itself.
	if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", `[{"transport":"tcp","port":11012},{"transport":"udp","port":11012}]`))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
	if c.portWarned != "" {
		t.Fatalf("note = %q", c.portWarned)
	}
	status, _, _ := c.status(context.Background())
	if !status.Networks[0].Running || alertReason(status.Networks[0], panel.MeshAlertLegacyNetworkUnmanaged) != "" {
		t.Fatalf("panel entry = %+v", status.Networks[0])
	}
}

func TestMeshLegacyTCPAndUDPOnTheSamePortDoNotConflict(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, keptSourceListen(`[{"transport":"tcp","port":11010}]`))
	if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", `[{"transport":"udp","port":11010}]`))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacySpecificAddressesDoNotConflictUnlessTheyOverlap(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, keptSourceListen(`[{"transport":"tcp","port":11010,"address":"192.0.2.1"}]`))
	apply := func(listen string) []string {
		t.Helper()
		if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", listen))); err != nil {
			t.Fatal(err)
		}
		return networkIDs(lastApplied(kernel))
	}
	both := []string{"cn", "legacy-local"}
	for _, listen := range []string{
		`[{"transport":"tcp","port":11010,"address":"192.0.2.2"}]`,
		`[{"transport":"tcp","port":11010,"address":"2001:db8::1"}]`,
	} {
		if ids := apply(listen); !reflect.DeepEqual(ids, both) {
			t.Fatalf("%s: applied = %v", listen, ids)
		}
	}
	// The same address, a wildcard and the defaults do overlap.
	for _, listen := range []string{
		`[{"transport":"tcp","port":11010,"address":"192.0.2.1"}]`,
		`[{"transport":"tcp","port":11010}]`,
		`[{"transport":"tcp","port":11010,"address":"0.0.0.0"}]`,
		`[{"transport":"tcp","port":11010,"address":"::"}]`,
		`[{"transport":"tcp"}]`, // no port: the default one
		`[{"port":11010}]`,      // no transport: tcp
	} {
		if ids := apply(listen); !reflect.DeepEqual(ids, []string{"legacy-local"}) {
			t.Fatalf("%s: applied = %v", listen, ids)
		}
	}
}

func TestMeshLegacyNetworksWithoutListenAreNotInConflict(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, keptSourceListen(bothOn11010))
	if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", ""))); err != nil {
		t.Fatal(err)
	}
	if ids := networkIDs(lastApplied(kernel)); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("applied = %v", ids)
	}
}

func TestMeshLegacyMissingTransportIsTCPAndPortZeroIsUnreadable(t *testing.T) {
	requireLegacyKeeping(t)
	kernel := &fakeMesh{supported: true}
	c := testMeshComponent(t, kernel, nil)
	writeLegacySource(t, c, keptSourceListen(`[{"port":11010}]`))
	apply := func(listen string) []string {
		t.Helper()
		if err := c.apply(meshSnapshot(listenMember("cn", "region", "managed", listen))); err != nil {
			t.Fatal(err)
		}
		return networkIDs(lastApplied(kernel))
	}
	// A missing transport is tcp: it conflicts with tcp, not with udp.
	if ids := apply(`[{"transport":"tcp","port":11010}]`); !reflect.DeepEqual(ids, []string{"legacy-local"}) {
		t.Fatalf("tcp: applied = %v", ids)
	}
	if ids := apply(`[{"transport":"udp","port":11010}]`); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
		t.Fatalf("udp: applied = %v", ids)
	}
	// Port 0 is refused by the kernel: unreadable, so no conflict; nor is a
	// URL string or an empty list.
	for _, listen := range []string{`[{"transport":"tcp","port":0}]`, `["tcp://0.0.0.0:11010"]`, `[]`} {
		if ids := apply(listen); !reflect.DeepEqual(ids, []string{"cn", "legacy-local"}) {
			t.Fatalf("%s: applied = %v", listen, ids)
		}
	}
}
