package mesh

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

// The local legacy network (docs/mesh.md): a node the standalone installer
// took over holds its legacy network in a local configuration file. It is
// read once, by `anix-agent mesh takeover` as root or by an Agent that runs
// as root, and kept in a record of the Agent's own that the unprivileged
// Agent can read.

// LegacySource is the standalone installer's configuration.
const LegacySource = "/etc/anixops-mesh/mesh.json"

// The standalone installer's service and process names.
const (
	InstallerService = "anixops-mesh.service"
	InstallerProcess = "anixops-mesh"
)

// InstallerFiles are the files whose presence means the standalone
// installer is installed. They are world-readable, so an Agent that does
// not run as root can look for them.
var InstallerFiles = []string{
	"/etc/systemd/system/anixops-mesh.service",
	"/etc/init.d/anixops-mesh",
}

// LegacyPreferredID is the id a kept network gets, unless a panel network
// has it.
const LegacyPreferredID = "legacy-local"

// legacySourceLimit bounds the local configuration that is read.
const legacySourceLimit = 1 << 20

// legacyRecordVersion is the version of the record.
const legacyRecordVersion = 1

var (
	// ErrLegacyPermission: the local configuration or the record cannot be
	// read for lack of permission. The error also matches fs.ErrPermission.
	ErrLegacyPermission = errors.New("permission denied")
	// ErrLegacyInvalid: the local configuration or the record is not valid.
	ErrLegacyInvalid = errors.New("invalid")
)

// openSource opens the local configuration; tests replace it.
var openSource = func(path string) (io.ReadCloser, error) {
	return os.Open(path) // #nosec G304 -- the standalone installer's configuration.
}

// geteuid and fchown are the root check and the ownership change; tests
// replace them to take the root-only paths as a normal user.
var (
	geteuid = os.Geteuid
	fchown  = func(fd, uid, gid int) error { return syscall.Fchown(fd, uid, gid) }
)

// KeptLegacy is one legacy network the Agent keeps: ID names it to the
// kernel and the panel, Config is the source's layered configuration (the
// kernel's config_version 1 object), passed on as it is.
type KeptLegacy struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
}

// legacyRecord is the file of the kept networks. Its existence means the
// local configuration was read; the list may be empty.
type legacyRecord struct {
	Version  int          `json:"version"`
	Networks []KeptLegacy `json:"networks"`
	// Retired are the names of the legacy networks the panel delivered and
	// stopped delivering: a network of such a name is never kept again.
	Retired []string `json:"retired,omitempty"`
	// Delivered are the names of the legacy networks the panel delivers.
	Delivered []string `json:"delivered,omitempty"`
}

// LegacyState is the content of the record.
type LegacyState struct {
	Networks  []KeptLegacy
	Retired   []string
	Delivered []string
}

// legacyNamesLimit bounds the retired and the delivered names each.
const legacyNamesLimit = 64

// NormalizeLegacyNames answers names without empty or repeated entries,
// sorted and cut to the first 64.
func NormalizeLegacyNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name != "" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > legacyNamesLimit {
		out = out[:legacyNamesLimit]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// RunningAsRoot tells whether the process runs as root.
func RunningAsRoot() bool { return geteuid() == 0 }

// RemoveRetiredSource removes the installer's configuration at source when
// it holds a legacy network whose name is in names, and answers that name.
// It answers "" and no error when the file is absent, holds another
// network, or is not a legacy one.
func RemoveRetiredSource(source string, names []string) (string, error) {
	item, err := ReadLegacySource(source)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && item == nil) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !slices.Contains(names, item.Name) {
		return "", nil
	}
	if err := os.Remove(source); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", ioError(err)
	}
	return item.Name, nil
}

// InstallerInstalled tells whether one of files exists; nil files are
// InstallerFiles.
func InstallerInstalled(files []string) bool {
	if files == nil {
		files = InstallerFiles
	}
	for _, path := range files {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

// WithInstaller answers a copy of spec that also names the standalone
// installer's service and process; added tells whether it had to add one.
// spec is not changed.
func WithInstaller(spec *panel.MeshTakeover) (out *panel.MeshTakeover, added bool) {
	var copied panel.MeshTakeover
	if spec != nil {
		copied = *spec
	}
	if !slices.Contains(copied.ServiceNames, InstallerService) {
		copied.ServiceNames = append(slices.Clone(copied.ServiceNames), InstallerService)
		added = true
	}
	if !slices.Contains(copied.ProcessNames, InstallerProcess) {
		copied.ProcessNames = append(slices.Clone(copied.ProcessNames), InstallerProcess)
		added = true
	}
	return &copied, added
}

// ValidLegacyID tells whether id is 2-16 lowercase letters, digits or
// dashes, starting with a letter and not ending with a dash.
func ValidLegacyID(id string) bool {
	if len(id) < 2 || len(id) > 16 || id[0] < 'a' || id[0] > 'z' || id[len(id)-1] == '-' {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// FreeLegacyID is id, or id-2, id-3, ... the first one not in used.
func FreeLegacyID(id string, used map[string]bool) string {
	if !used[id] {
		return id
	}
	for n := 2; ; n++ {
		if candidate := id + "-" + strconv.Itoa(n); !used[candidate] {
			return candidate
		}
	}
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrLegacyInvalid, fmt.Sprintf(format, args...))
}

// ioError marks a permission error, which stays a fs.ErrPermission too.
func ioError(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w: %w", ErrLegacyPermission, err)
	}
	return err
}

// ReadLegacySource reads the standalone installer's configuration at path:
// the kernel's mesh configuration (config_version 1; an optional type, which
// must be "mesh", and tag are dropped). It answers nil, nil when the
// network is not a legacy one (network.kind), else the kept network, whose
// Config is the whole layered object as it is, without native_keys and
// region_request. A missing file is an error that matches fs.ErrNotExist.
// Permission errors match ErrLegacyPermission, a file that is not a valid
// configuration ErrLegacyInvalid.
func ReadLegacySource(path string) (*KeptLegacy, error) {
	file, err := openSource(path)
	if err != nil {
		return nil, ioError(err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, legacySourceLimit+1))
	if err != nil {
		return nil, ioError(err)
	}
	if len(data) > legacySourceLimit {
		return nil, invalid("%s is larger than %d bytes", path, legacySourceLimit)
	}
	config, name, err := normalizeLegacy(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if config == nil {
		return nil, nil
	}
	return &KeptLegacy{ID: LegacyPreferredID, Name: name, Config: config}, nil
}

// normalizeLegacy checks a layered configuration and answers it without
// type, tag, native_keys and region_request, and the network's name; nil
// when the network is not a legacy one.
func normalizeLegacy(data []byte) (json.RawMessage, string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return nil, "", invalid("the mesh configuration is not a JSON object")
	}
	var version int
	if json.Unmarshal(top["config_version"], &version) != nil || version != 1 {
		return nil, "", invalid("config_version must be 1")
	}
	if raw, ok := top["type"]; ok {
		var kind string
		if json.Unmarshal(raw, &kind) != nil || kind != "mesh" {
			return nil, "", invalid("type must be mesh")
		}
		delete(top, "type")
	}
	if raw, ok := top["tag"]; ok {
		var tag string
		if json.Unmarshal(raw, &tag) != nil {
			return nil, "", invalid("tag must be a string")
		}
		delete(top, "tag")
	}
	var network, node map[string]json.RawMessage
	if json.Unmarshal(top["network"], &network) != nil || network == nil {
		return nil, "", invalid("network must be an object")
	}
	var kind string
	if json.Unmarshal(network["kind"], &kind) != nil || kind != panel.MeshKindLegacy {
		return nil, "", nil
	}
	var name, secret, address string
	if json.Unmarshal(network["name"], &name) != nil || name == "" ||
		json.Unmarshal(network["secret"], &secret) != nil || secret == "" {
		return nil, "", invalid("network.name and network.secret must be non-empty strings")
	}
	if json.Unmarshal(top["node"], &node) != nil || node == nil ||
		json.Unmarshal(node["address"], &address) != nil || address == "" {
		return nil, "", invalid("node.address must be a non-empty string")
	}
	delete(network, "native_keys")
	delete(network, "region_request")
	delete(top, "region_request")
	rawNetwork, err := json.Marshal(network)
	if err != nil {
		return nil, "", invalid("the network section cannot be encoded")
	}
	top["network"] = rawNetwork
	out, err := json.Marshal(top)
	if err != nil {
		return nil, "", invalid("the mesh configuration cannot be encoded")
	}
	return out, name, nil
}

// LoadLegacyRecord reads the record at path. A missing record is an error
// that matches fs.ErrNotExist; a permission error matches
// ErrLegacyPermission, a record that is not valid ErrLegacyInvalid.
func LoadLegacyRecord(path string) ([]KeptLegacy, error) {
	state, err := LoadLegacyState(path)
	if err != nil {
		return nil, err
	}
	return state.Networks, nil
}

// LoadLegacyState reads the whole record at path, with the errors of
// LoadLegacyRecord. A record without retired and delivered names is valid.
func LoadLegacyState(path string) (LegacyState, error) {
	file, err := openRecord(path)
	if err != nil {
		return LegacyState{}, ioError(err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, legacySourceLimit+1))
	if err != nil {
		return LegacyState{}, ioError(err)
	}
	if len(data) > legacySourceLimit {
		return LegacyState{}, invalid("%s is larger than %d bytes", path, legacySourceLimit)
	}
	var record legacyRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return LegacyState{}, invalid("%s: the record of kept legacy networks cannot be decoded", path)
	}
	if record.Version != legacyRecordVersion {
		return LegacyState{}, invalid("%s: unsupported record version %d", path, record.Version)
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for i := range record.Networks {
		item := &record.Networks[i]
		if !ValidLegacyID(item.ID) {
			return LegacyState{}, invalid("%s: kept network id %q is invalid", path, item.ID)
		}
		config, name, err := normalizeLegacy(item.Config)
		if err != nil {
			return LegacyState{}, fmt.Errorf("%s: kept network %s: %w", path, item.ID, err)
		}
		if config == nil || name != item.Name {
			return LegacyState{}, invalid("%s: kept network %s is not a legacy network of its name", path, item.ID)
		}
		if ids[item.ID] || names[item.Name] {
			return LegacyState{}, invalid("%s: kept network %s is repeated", path, item.ID)
		}
		ids[item.ID], names[item.Name] = true, true
		item.Config = config
	}
	return LegacyState{
		Networks:  record.Networks,
		Retired:   NormalizeLegacyNames(record.Retired),
		Delivered: NormalizeLegacyNames(record.Delivered),
	}, nil
}

// openRecord opens the record without following a link and requires a
// regular file with a single link: a hard link could be a file of another
// owner. The error for any other kind matches ErrLegacyInvalid.
func openRecord(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- the Agent's own state file.
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, invalid("%s is a link", path)
		}
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !info.Mode().IsRegular() || (ok && uint64(stat.Nlink) != 1) {
		file.Close()
		return nil, invalid("%s is not a regular file with a single link", path)
	}
	return file, nil
}

// WriteLegacyRecord writes the record, an empty list included: the file
// marks the local configuration as read.
func WriteLegacyRecord(path string, items []KeptLegacy) error {
	return writeLegacyRecord(path, items, nil)
}

// WriteLegacyState writes the whole record.
func WriteLegacyState(path string, state LegacyState) error {
	return writeLegacyState(path, state, nil)
}

func writeLegacyRecord(path string, items []KeptLegacy, own *owner) error {
	return writeLegacyState(path, LegacyState{Networks: items}, own)
}

func writeLegacyState(path string, state LegacyState, own *owner) error {
	if state.Networks == nil {
		state.Networks = []KeptLegacy{}
	}
	data, err := json.Marshal(legacyRecord{
		Version:   legacyRecordVersion,
		Networks:  state.Networks,
		Retired:   NormalizeLegacyNames(state.Retired),
		Delivered: NormalizeLegacyNames(state.Delivered),
	})
	if err != nil {
		return err
	}
	return writeAtomicOwned(path, ".legacy-kept-*.json", data, own)
}

// KeepLegacy reads the standalone installer's configuration at source once
// and writes the record at record: nothing when the record exists, and no
// record when the source does not exist. A legacy network found gets the id
// LegacyPreferredID, or the first of its -2, -3, ... not in used. A source
// that cannot be used is an error and leaves no record. As root it gives
// the record and its directory to the owner of the state directory (the
// directory above the record's), so the Agent's user can read them; it does
// so also when the record exists already, so running it again repairs the
// ownership. Neither is followed through a symbolic link.
func KeepLegacy(source, record string, used map[string]bool) error {
	own := stateOwner(record)
	if _, err := os.Lstat(record); err == nil {
		return applyOwnership(record, own)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return ioError(err)
	}
	item, err := ReadLegacySource(source)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	items := []KeptLegacy{}
	if item != nil {
		item.ID = FreeLegacyID(item.ID, used)
		items = append(items, *item)
	}
	if err := writeLegacyRecord(record, items, own); err != nil {
		return err
	}
	return chownDir(filepath.Dir(record), own)
}

// owner is the user and group the record is given to.
type owner struct{ uid, gid int }

// stateOwner is the owner of the directory above the record's, when
// running as root; nil for no change.
func stateOwner(record string) *owner {
	if geteuid() != 0 {
		return nil
	}
	info, err := os.Stat(filepath.Dir(filepath.Dir(record)))
	if err != nil {
		return nil // no state directory of the Agent yet: nothing to give it to.
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return &owner{uid: int(stat.Uid), gid: int(stat.Gid)}
}

// applyOwnership checks the existing record (a regular file with a single
// link, not a link) and gives it and its directory to own, by descriptors
// opened without following links. The check is made without own too.
func applyOwnership(record string, own *owner) error {
	file, err := openRecord(record)
	if err != nil {
		return ioError(err)
	}
	defer file.Close()
	if own == nil {
		return nil
	}
	if err := fchown(int(file.Fd()), own.uid, own.gid); err != nil { // #nosec G115 -- a descriptor.
		return &fs.PathError{Op: "chown", Path: record, Err: err}
	}
	return chownDir(filepath.Dir(record), own)
}

// chownDir gives dir to own through a descriptor opened without following
// a link, once that descriptor is a directory.
func chownDir(dir string, own *owner) error {
	if own == nil {
		return nil
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: dir, Err: err}
	}
	defer syscall.Close(fd)
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil {
		return &fs.PathError{Op: "stat", Path: dir, Err: err}
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := fchown(fd, own.uid, own.gid); err != nil {
		return &fs.PathError{Op: "chown", Path: dir, Err: err}
	}
	return nil
}

// WriteAtomic writes data to path whole or not at all: a 0600 temporary
// file in a 0700 directory, synced, renamed over path, then the directory
// synced. pattern names the temporary file (its "*" is replaced by random
// text). The directory must be a real directory, not a link.
func WriteAtomic(path, pattern string, data []byte) error {
	return writeAtomicOwned(path, pattern, data, nil)
}

// writeAtomicOwned is WriteAtomic that also gives the file to own (not nil)
// before it takes its place, through the open temporary file. Once the
// directory is checked, every step goes through a root opened on it, so
// replacing the directory by a link afterwards changes nothing.
func writeAtomicOwned(path, pattern string, data []byte, own *owner) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%s is not a plain directory", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	// The root is the directory that was checked, not one swapped in since.
	opened, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return fmt.Errorf("%s changed while it was opened", dir)
	}
	tmp, name, err := createTemp(root, pattern)
	if err != nil {
		return err
	}
	defer root.Remove(name) // #nosec G104 -- gone after the rename.
	if own != nil {
		if err := fchown(int(tmp.Fd()), own.uid, own.gid); err != nil { // #nosec G115 -- a descriptor.
			tmp.Close()
			return &fs.PathError{Op: "chown", Path: name, Err: err}
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := root.Rename(name, filepath.Base(path)); err != nil {
		return err
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// createTemp creates a 0600 file in root with a random name made from
// pattern, with O_EXCL: a planted file or link of that name is refused.
func createTemp(root *os.Root, pattern string) (*os.File, string, error) {
	prefix, suffix, _ := strings.Cut(pattern, "*")
	for range 16 {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(random[:]) + suffix
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return file, name, nil
	}
	return nil, "", fmt.Errorf("cannot create a temporary file in %s", root.Name())
}
