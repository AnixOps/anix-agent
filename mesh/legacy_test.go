package mesh

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

// legacySourceJSON is the shape the standalone installer's importer writes:
// the kernel's mesh configuration, with no type and no tag.
const legacySourceJSON = `{"config_version":1,` +
	`"network":{"name":"office","secret":"legacy-secret-value","kind":"legacy","secure_mode":false,"cipher":"aes-256-gcm"},` +
	`"node":{"address":"10.126.0.5/24","address_v6":"fd00::5/64","role":"full","hostname":"edge-1","mtu":1380,"relay":false,` +
	`"listen":[{"transport":"tcp","port":20010},{"transport":"udp","port":20010}]},` +
	`"peers":[{"server":"peer.example","port":20010,"transport":"tcp"}],` +
	`"subnets":{"advertise":["192.168.10.0/24"]},"routing":{"policy":"latency"}}`

func writeSource(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mesh.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadLegacySourceKeepsTheLayeredObject(t *testing.T) {
	item, err := ReadLegacySource(writeSource(t, legacySourceJSON))
	if err != nil || item == nil {
		t.Fatalf("item %+v, %v", item, err)
	}
	if item.ID != LegacyPreferredID || item.Name != "office" {
		t.Fatalf("item = %+v", item)
	}
	var kept, source map[string]json.RawMessage
	if err := json.Unmarshal(item.Config, &kept); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(legacySourceJSON), &source); err != nil {
		t.Fatal(err)
	}
	// Every section is the source's, byte for byte once compacted.
	for _, key := range []string{"config_version", "node", "peers", "subnets", "routing"} {
		if string(kept[key]) != string(source[key]) {
			t.Fatalf("%s = %s, want %s", key, kept[key], source[key])
		}
	}
	var network map[string]any
	if err := json.Unmarshal(kept["network"], &network); err != nil || network["secret"] != "legacy-secret-value" ||
		network["cipher"] != "aes-256-gcm" || network["kind"] != "legacy" || network["secure_mode"] != false {
		t.Fatalf("network = %s, %v", kept["network"], err)
	}
	if len(kept) != len(source) {
		t.Fatalf("kept keys = %v", kept)
	}
}

func TestReadLegacySourceDropsWhatIsNotKept(t *testing.T) {
	source := `{"type":"mesh","tag":"mesh-old","config_version":1,"region_request":{"id":"r"},` +
		`"network":{"name":"office","secret":"s","kind":"legacy","native_keys":["k"],"region_request":null},"node":{"address":"10.9.0.2/24"}}`
	item, err := ReadLegacySource(writeSource(t, source))
	if err != nil || item == nil {
		t.Fatalf("item %+v, %v", item, err)
	}
	for _, word := range []string{`"type"`, `"tag"`, "native_keys", "region_request"} {
		if strings.Contains(string(item.Config), word) {
			t.Fatalf("kept %s: %s", word, item.Config)
		}
	}
	if !strings.Contains(string(item.Config), `"secret":"s"`) {
		t.Fatalf("config = %s", item.Config)
	}
}

func TestReadLegacySourceOtherKindsAreNothing(t *testing.T) {
	for name, network := range map[string]string{
		"managed": `{"name":"o","secret":"s","kind":"managed"}`,
		"none":    `{"name":"o","secret":"s"}`,
	} {
		item, err := ReadLegacySource(writeSource(t, `{"config_version":1,"network":`+network+`,"node":{"address":"10.9.0.2/24"}}`))
		if item != nil || err != nil {
			t.Fatalf("%s: item %+v, %v", name, item, err)
		}
	}
}

func TestReadLegacySourceInvalid(t *testing.T) {
	good := `"network":{"name":"o","secret":"s","kind":"legacy"},"node":{"address":"10.9.0.2/24"}`
	for name, source := range map[string]string{
		"not json":       `{not json`,
		"null":           `null`,
		"no version":     `{` + good + `}`,
		"version 2":      `{"config_version":2,` + good + `}`,
		"other type":     `{"type":"other","config_version":1,` + good + `}`,
		"tag not string": `{"tag":1,"config_version":1,` + good + `}`,
		"no network":     `{"config_version":1,"node":{"address":"a"}}`,
		"no name":        `{"config_version":1,"network":{"secret":"s","kind":"legacy"},"node":{"address":"a"}}`,
		"no secret":      `{"config_version":1,"network":{"name":"o","kind":"legacy"},"node":{"address":"a"}}`,
		"no node":        `{"config_version":1,"network":{"name":"o","secret":"s","kind":"legacy"}}`,
		"empty address":  `{"config_version":1,"network":{"name":"o","secret":"s","kind":"legacy"},"node":{"address":""}}`,
		"too large":      `{"config_version":1,"pad":"` + strings.Repeat("x", legacySourceLimit) + `"}`,
	} {
		item, err := ReadLegacySource(writeSource(t, source))
		if item != nil || !errors.Is(err, ErrLegacyInvalid) {
			t.Errorf("%s: item %+v, err %v", name, item, err)
		}
	}
}

func TestReadLegacySourceErrorKinds(t *testing.T) {
	if _, err := ReadLegacySource(filepath.Join(t.TempDir(), "absent.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	old := openSource
	t.Cleanup(func() { openSource = old })
	openSource = func(string) (io.ReadCloser, error) {
		return nil, &fs.PathError{Op: "open", Path: "x", Err: fs.ErrPermission}
	}
	_, err := ReadLegacySource("x")
	if !errors.Is(err, ErrLegacyPermission) || !errors.Is(err, fs.ErrPermission) || errors.Is(err, ErrLegacyInvalid) {
		t.Fatalf("permission: %v", err)
	}
	failure := errors.New("input/output error")
	openSource = func(string) (io.ReadCloser, error) { return nil, failure }
	_, err = ReadLegacySource("x")
	if !errors.Is(err, failure) || errors.Is(err, ErrLegacyPermission) || errors.Is(err, ErrLegacyInvalid) {
		t.Fatalf("other: %v", err)
	}
}

func TestKeepLegacyWritesTheRecord(t *testing.T) {
	source := writeSource(t, legacySourceJSON)
	record := filepath.Join(t.TempDir(), "state", "mesh", "legacy-kept.json")
	if err := KeepLegacy(source, record, nil); err != nil {
		t.Fatal(err)
	}
	items, err := LoadLegacyRecord(record)
	if err != nil || len(items) != 1 || items[0].ID != "legacy-local" || items[0].Name != "office" {
		t.Fatalf("record = %+v, %v", items, err)
	}
	if info, err := os.Stat(record); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v, %v", info, err)
	}
	if info, err := os.Stat(filepath.Dir(record)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode: %v, %v", info, err)
	}
	// Once: a changed source does not change the record.
	if err := os.WriteFile(source, []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := KeepLegacy(source, record, nil); err != nil {
		t.Fatal(err)
	}
	if again, err := LoadLegacyRecord(record); err != nil || len(again) != 1 {
		t.Fatalf("record = %+v, %v", again, err)
	}
}

func TestKeepLegacyWithoutASourceWritesNoRecord(t *testing.T) {
	record := filepath.Join(t.TempDir(), "mesh", "legacy-kept.json")
	if err := KeepLegacy(filepath.Join(t.TempDir(), "absent.json"), record, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("record written: %v", err)
	}
}

func TestKeepLegacyFailureLeavesNoRecord(t *testing.T) {
	record := filepath.Join(t.TempDir(), "mesh", "legacy-kept.json")
	err := KeepLegacy(writeSource(t, `{not json`), record, nil)
	if !errors.Is(err, ErrLegacyInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("record written: %v", err)
	}
}

func TestKeepLegacyOtherKindWritesAnEmptyRecord(t *testing.T) {
	record := filepath.Join(t.TempDir(), "mesh", "legacy-kept.json")
	source := writeSource(t, `{"config_version":1,"network":{"name":"o","secret":"s","kind":"managed"},"node":{"address":"a"}}`)
	if err := KeepLegacy(source, record, nil); err != nil {
		t.Fatal(err)
	}
	if items, err := LoadLegacyRecord(record); err != nil || len(items) != 0 {
		t.Fatalf("record = %+v, %v", items, err)
	}
}

func TestKeepLegacyAvoidsUsedIDs(t *testing.T) {
	record := filepath.Join(t.TempDir(), "mesh", "legacy-kept.json")
	used := map[string]bool{"legacy-local": true, "legacy-local-2": true}
	if err := KeepLegacy(writeSource(t, legacySourceJSON), record, used); err != nil {
		t.Fatal(err)
	}
	if items, err := LoadLegacyRecord(record); err != nil || items[0].ID != "legacy-local-3" {
		t.Fatalf("record = %+v, %v", items, err)
	}
}

func TestKeepLegacyGivesTheRecordToTheStateDirectoryOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	state := t.TempDir()
	if err := os.Chown(state, 4242, 4343); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(state, "mesh", "legacy-kept.json")
	if err := KeepLegacy(writeSource(t, legacySourceJSON), record, nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{record, filepath.Dir(record)} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		owner := info.Sys().(*syscall.Stat_t)
		if owner.Uid != 4242 || owner.Gid != 4343 {
			t.Fatalf("%s is owned by %d:%d", path, owner.Uid, owner.Gid)
		}
	}
}

func TestLoadLegacyRecordRejectsWhatIsNotValid(t *testing.T) {
	config := `{"config_version":1,"network":{"name":"o","secret":"s","kind":"legacy"},"node":{"address":"a"}}`
	item := func(id string) string { return `{"id":"` + id + `","name":"o","config":` + config + `}` }
	for name, record := range map[string]string{
		"not json":      `{`,
		"no version":    `{"networks":[]}`,
		"version 2":     `{"version":2,"networks":[]}`,
		"bad id":        `{"version":1,"networks":[` + item("Bad") + `]}`,
		"repeated":      `{"version":1,"networks":[` + item("aa") + `,` + item("aa") + `]}`,
		"no config":     `{"version":1,"networks":[{"id":"aa","name":"o"}]}`,
		"other name":    `{"version":1,"networks":[{"id":"aa","name":"x","config":` + config + `}]}`,
		"not legacy":    `{"version":1,"networks":[{"id":"aa","name":"o","config":{"config_version":1,"network":{"name":"o","secret":"s"},"node":{"address":"a"}}}]}`,
		"invalid inner": `{"version":1,"networks":[{"id":"aa","name":"o","config":{"config_version":1}}]}`,
	} {
		path := filepath.Join(t.TempDir(), "legacy-kept.json")
		if err := os.WriteFile(path, []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLegacyRecord(path); !errors.Is(err, ErrLegacyInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadLegacyRecord(filepath.Join(t.TempDir(), "absent.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

func TestValidLegacyID(t *testing.T) {
	for id, want := range map[string]bool{
		"legacy-local": true, "legacy-local-2": true, "ab": true, "a1": true,
		"a": false, "": false, "1a": false, "-a": false, "ab-": false, "Ab": false, "a_b": false,
		"abcdefghijklmnop": true, "abcdefghijklmnopq": false,
	} {
		if got := ValidLegacyID(id); got != want {
			t.Errorf("ValidLegacyID(%q) = %v", id, got)
		}
	}
}

func TestInstallerNames(t *testing.T) {
	present := filepath.Join(t.TempDir(), "unit")
	if err := os.WriteFile(present, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if InstallerInstalled([]string{filepath.Join(t.TempDir(), "absent")}) || !InstallerInstalled([]string{"/nonexistent/x", present}) {
		t.Fatal("InstallerInstalled")
	}
	spec := &panel.MeshTakeover{ServiceNames: []string{"a.service"}}
	got, added := WithInstaller(spec)
	if !added || len(spec.ServiceNames) != 1 || len(spec.ProcessNames) != 0 ||
		strings.Join(got.ServiceNames, ",") != "a.service,"+InstallerService || strings.Join(got.ProcessNames, ",") != InstallerProcess {
		t.Fatalf("spec = %+v, got = %+v", spec, got)
	}
	if again, added := WithInstaller(got); added || len(again.ServiceNames) != 2 {
		t.Fatalf("again = %+v, %v", again, added)
	}
	if got, added := WithInstaller(nil); !added || got.Empty() {
		t.Fatalf("nil: %+v", got)
	}
}

func TestKeepLegacyRefusesALinkedDirectory(t *testing.T) {
	state := t.TempDir()
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(state, "mesh")); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(state, "mesh", "legacy-kept.json")
	if err := KeepLegacy(writeSource(t, legacySourceJSON), record, nil); err == nil {
		t.Fatal("a record was written through a link")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("the link target holds %d files", len(entries))
	}
}

func TestKeepLegacyRepairsTheOwnerOfAnExistingRecord(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	state := t.TempDir()
	if err := os.Chown(state, 4242, 4343); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(state, "mesh", "legacy-kept.json")
	if err := WriteLegacyRecord(record, nil); err != nil { // root-owned
		t.Fatal(err)
	}
	if err := KeepLegacy(writeSource(t, legacySourceJSON), record, nil); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{record, filepath.Dir(record)} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if owner := info.Sys().(*syscall.Stat_t); owner.Uid != 4242 || owner.Gid != 4343 {
			t.Fatalf("%s is owned by %d:%d", path, owner.Uid, owner.Gid)
		}
	}
	// A linked record is not followed.
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(state, "mesh", "linked.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := KeepLegacy(writeSource(t, legacySourceJSON), link, nil); err == nil {
		t.Fatal("a linked record was followed")
	}
	if info, _ := os.Stat(target); info.Sys().(*syscall.Stat_t).Uid == 4242 {
		t.Fatal("the link target was given away")
	}
}

// fakeRoot makes the package act as root for a normal user: the descriptors'
// ownership changes are recorded, not made.
func fakeRoot(t *testing.T) *[][2]int {
	t.Helper()
	var calls [][2]int
	oldEuid, oldChown := geteuid, fchown
	geteuid = func() int { return 0 }
	fchown = func(fd, uid, gid int) error {
		calls = append(calls, [2]int{uid, gid})
		return nil
	}
	t.Cleanup(func() { geteuid, fchown = oldEuid, oldChown })
	return &calls
}

func TestKeepLegacyRepairPathOwnsTheRecordAsRoot(t *testing.T) {
	calls := fakeRoot(t)
	state := t.TempDir()
	info, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	want := [2]int{int(info.Sys().(*syscall.Stat_t).Uid), int(info.Sys().(*syscall.Stat_t).Gid)}
	record := filepath.Join(state, "mesh", "legacy-kept.json")
	if err := WriteLegacyRecord(record, nil); err != nil {
		t.Fatal(err)
	}
	if err := KeepLegacy(writeSource(t, legacySourceJSON), record, nil); err != nil {
		t.Fatal(err)
	}
	// The record and its directory.
	if len(*calls) != 2 || (*calls)[0] != want || (*calls)[1] != want {
		t.Fatalf("chown calls = %v, want two of %v", *calls, want)
	}
	// A hard-linked record is refused and nothing is given away.
	*calls = nil
	linked := filepath.Join(state, "mesh", "linked.json")
	if err := os.Link(record, linked); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	for _, path := range []string{record, linked} {
		if err := KeepLegacy(writeSource(t, legacySourceJSON), path, nil); !errors.Is(err, ErrLegacyInvalid) {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("chown calls = %v", *calls)
	}
	// A linked record is not followed either.
	link := filepath.Join(state, "mesh", "symlink.json")
	if err := os.Symlink(linked, link); err != nil {
		t.Fatal(err)
	}
	if err := KeepLegacy(writeSource(t, legacySourceJSON), link, nil); !errors.Is(err, ErrLegacyInvalid) || len(*calls) != 0 {
		t.Fatalf("symlink: %v, calls %v", err, *calls)
	}
}

func TestKeepLegacyNewRecordIsOwnedThroughItsDescriptor(t *testing.T) {
	calls := fakeRoot(t)
	record := filepath.Join(t.TempDir(), "state", "mesh", "legacy-kept.json")
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(record)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := KeepLegacy(writeSource(t, legacySourceJSON), record, nil); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 { // the temporary file, the directory
		t.Fatalf("chown calls = %v", *calls)
	}
}

func TestLoadLegacyRecordRefusesALinkedFile(t *testing.T) {
	dir := t.TempDir()
	record := filepath.Join(dir, "legacy-kept.json")
	if err := WriteLegacyRecord(record, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLegacyRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(record, filepath.Join(dir, "other.json")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if _, err := LoadLegacyRecord(record); !errors.Is(err, ErrLegacyInvalid) {
		t.Fatalf("hard link: %v", err)
	}
	link := filepath.Join(dir, "sym.json")
	if err := os.Symlink(record, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLegacyRecord(link); !errors.Is(err, ErrLegacyInvalid) {
		t.Fatalf("symlink: %v", err)
	}
}

func TestWriteAtomicLeavesOnlyTheFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mesh")
	path := filepath.Join(dir, "x.json")
	for _, content := range []string{"one", "two"} {
		if err := WriteAtomic(path, ".x-*.json", []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	entries, _ := os.ReadDir(dir)
	if err != nil || string(data) != "two" || len(entries) != 1 {
		t.Fatalf("data %q, %v, entries %d", data, err, len(entries))
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode())
	}
}

func TestRemoveRetiredSource(t *testing.T) {
	source := writeSource(t, legacySourceJSON)
	if name, err := RemoveRetiredSource(source, []string{"other"}); err != nil || name != "" {
		t.Fatalf("other: %q, %v", name, err)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("source: %v", err)
	}
	if name, err := RemoveRetiredSource(source, []string{"office"}); err != nil || name != "office" {
		t.Fatalf("office: %q, %v", name, err)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatalf("source remains: %v", err)
	}
	if name, err := RemoveRetiredSource(source, []string{"office"}); err != nil || name != "" {
		t.Fatalf("absent: %q, %v", name, err)
	}
}

func TestLegacyStateKeepsRetiredAndDeliveredNames(t *testing.T) {
	record := filepath.Join(t.TempDir(), "mesh", "legacy-kept.json")
	state := LegacyState{Retired: []string{"b", "a", "b", ""}, Delivered: []string{"z"}}
	if err := WriteLegacyState(record, state); err != nil {
		t.Fatal(err)
	}
	got, err := LoadLegacyState(record)
	if err != nil || !reflect.DeepEqual(got.Retired, []string{"a", "b"}) || !reflect.DeepEqual(got.Delivered, []string{"z"}) || len(got.Networks) != 0 {
		t.Fatalf("state = %+v, %v", got, err)
	}
	// A record without the names loads too.
	if err := WriteLegacyRecord(record, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadLegacyState(record); err != nil || got.Retired != nil || got.Delivered != nil {
		t.Fatalf("state = %+v, %v", got, err)
	}
}

func TestNormalizeLegacyNamesIsBounded(t *testing.T) {
	var names []string
	for i := 0; i < 100; i++ {
		names = append(names, fmt.Sprintf("n%03d", i))
	}
	if got := NormalizeLegacyNames(names); len(got) != 64 {
		t.Fatalf("len = %d", len(got))
	}
}
