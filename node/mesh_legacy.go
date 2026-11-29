package node

import (
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/common/layout"
	"github.com/AnixOps/anix-agent/v5/mesh"
)

// The local legacy network (docs/mesh.md): a node the standalone installer
// took over holds its legacy network in a local configuration file. It is
// read once, as root (`anix-agent mesh takeover`, or an Agent running as
// root), into a record in the Agent's state directory that the Agent reads;
// a legacy network the panel does not deliver is kept in that record and
// submitted together with the panel's networks, so the switch to the Agent
// never drops it silently. A panel legacy network of the same name replaces
// it; the record drops the kept one once the kernel reports that network
// running, which does not prove the panel's secret is right. Nothing here
// holds the panel's networks back: a local configuration that cannot be
// used is reported as an alert, and a kept network the kernel refuses is
// left out.

// legacyKeeping: the standalone installer's configuration exists on Linux only.
var legacyKeeping = runtime.GOOS == "linux"

// The alert details of the legacy network (fixed texts, no paths or values).
const (
	legacyDetailPermission = "the local legacy configuration cannot be read by the Agent; run anix-agent mesh takeover as root"
	legacyDetailInvalid    = "the local legacy configuration is invalid; the legacy network is not kept"
	legacyDetailIO         = "the local legacy configuration could not be read; retrying"
	legacyDetailNameTaken  = "a local legacy network has this name; the panel's network is not applied"
	legacyDetailRefused    = "the kernel refused the kept local legacy network; it is not applied"
)

// errKernelRefusedKept is what the report says when the kernel refuses a
// list that holds a kept network: the kernel's text stays in the log.
var errKernelRefusedKept = errors.New("the kernel refused the mesh configuration; see the Agent log")

// legacyKeptDetail is the alert detail of the kept network: its name only.
func legacyKeptDetail(name string) string {
	return name
}

// legacyErrorDetail is the alert detail and reason for why the local
// configuration cannot be used.
func legacyErrorDetail(err error) (detail, reason string) {
	switch {
	case errors.Is(err, mesh.ErrLegacyPermission), errors.Is(err, fs.ErrPermission):
		return legacyDetailPermission, panel.MeshLegacyReasonConfigPermission
	case errors.Is(err, mesh.ErrLegacyInvalid):
		return legacyDetailInvalid, panel.MeshLegacyReasonConfigInvalid
	}
	return legacyDetailIO, panel.MeshLegacyReasonConfigIO
}

// legacyPlan is what mergeLegacy decided.
type legacyPlan struct {
	// submit are the networks for the kernel (before MeshHold); report the
	// networks the status covers.
	submit, report []panel.MeshNetwork
	// kept counts the kept networks in submit; keptIDs are those, by id.
	kept    int
	keptIDs map[string]bool
	// dropped are the panel networks not given to the kernel for a kept one
	// (by id, with the alert detail).
	dropped map[string]string
	// replaced are the kept networks a panel network replaces (kept name to
	// the panel network's id), which stay in the record until the kernel
	// runs the panel's.
	replaced map[string]string
	// alert is the detail raised on every panel network while the local
	// configuration cannot be used; empty for none.
	alert string
	// alertReason is the reason code of that alert.
	alertReason string
}

func (c *meshComponent) legacySourceFile() string {
	if c.legacySource != "" {
		return c.legacySource
	}
	return mesh.LegacySource
}

func (c *meshComponent) legacyFile() string {
	if c.legacyPath != "" {
		return c.legacyPath
	}
	return filepath.Join(layout.StateDir, "mesh", "legacy-kept.json")
}

// mergeLegacy answers the networks to submit and report: the panel's, and
// each kept local network. A kept network is replaced by a panel network of
// its name that is a legacy one the kernel may run (it then stays in the
// record until the kernel runs the panel's); a panel network of its name
// otherwise is not submitted. A kept id that a panel network uses is
// renamed, in the record too. A local configuration that
// cannot be used holds nothing back: the plan is the panel's networks and
// an alert for each. The panel's slice is never changed.
func (c *meshComponent) mergeLegacy(panelNetworks []panel.MeshNetwork) legacyPlan {
	plan := legacyPlan{submit: panelNetworks, report: panelNetworks}
	if !legacyKeeping {
		return plan
	}
	items, err := c.loadKept(panelNetworks)
	if err != nil {
		plan.alert, plan.alertReason = legacyErrorDetail(err)
		if text := err.Error(); text != c.legacyWarned {
			c.legacyWarned = text
			c.logger().WithError(err).Warn("The local legacy network is not kept: the local configuration cannot be used")
		}
		return plan
	}
	c.legacyWarned = ""
	if len(items) == 0 {
		return plan
	}
	nativeKeys := c.core.MeshNativeKeysSupported()
	byName := make(map[string]panel.MeshNetwork, len(panelNetworks))
	byID := make(map[string]bool, len(panelNetworks))
	for _, network := range panelNetworks {
		byName[network.Name] = network
		byID[network.ID] = true
	}
	plan.keptIDs, plan.dropped, plan.replaced = map[string]bool{}, map[string]string{}, map[string]string{}
	var keptNetworks []panel.MeshNetwork
	// A kept id is local: when a panel network uses it, the kept network
	// gives way and is renamed, once, in the record.
	renamed := map[string]string{}
	// used holds the panel's ids and every stored kept id, and grows by
	// each id given out in this round: two renamed items never share one.
	used := make(map[string]bool, len(byID)+len(items))
	for id := range byID {
		used[id] = true
	}
	for _, other := range items {
		used[other.ID] = true
	}
	for _, item := range items {
		same, named := byName[item.Name]
		if named && same.Kind == panel.MeshKindLegacy && !holdNow(same, nativeKeys) {
			plan.replaced[item.Name] = same.ID
			continue
		}
		if byID[item.ID] {
			item.ID = mesh.FreeLegacyID(mesh.LegacyPreferredID, used)
			used[item.ID] = true
			renamed[item.Name] = item.ID
		}
		keptNetworks = append(keptNetworks, panel.MeshNetwork{ID: item.ID, Name: item.Name, Kind: panel.MeshKindLegacy, Layered: item.Config})
		plan.keptIDs[item.ID] = true
		if named {
			plan.dropped[same.ID] = legacyDetailNameTaken
		}
	}
	if len(renamed) > 0 {
		if err := c.renameKept(renamed); err != nil {
			c.logger().WithError(err).Warn("Cannot update the record of the kept local legacy networks")
		} else {
			c.logger().Info("A panel network uses the id of a kept local legacy network; the kept one has a new id")
		}
	}
	if len(keptNetworks) == 0 && len(plan.dropped) == 0 {
		return plan
	}
	plan.submit = make([]panel.MeshNetwork, 0, len(panelNetworks)+len(keptNetworks))
	for _, network := range panelNetworks {
		if _, drop := plan.dropped[network.ID]; !drop {
			plan.submit = append(plan.submit, network)
		}
	}
	plan.submit = append(plan.submit, keptNetworks...)
	plan.kept = len(keptNetworks)
	plan.report = append(make([]panel.MeshNetwork, 0, len(panelNetworks)+len(keptNetworks)), panelNetworks...)
	plan.report = append(plan.report, keptNetworks...)
	return plan
}

// loadKept reads the record, keeping the local configuration into one
// first when there is none. Any failure leaves the record as it was: none
// is written for a configuration that cannot be used, so a later fix or
// `anix-agent mesh takeover` as root can still keep it. The panel's legacy
// networks are tracked on the way (trackLegacy), and a network whose name
// is retired is not answered.
func (c *meshComponent) loadKept(panelNetworks []panel.MeshNetwork) ([]mesh.KeptLegacy, error) {
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()
	path := c.legacyFile()
	state, err := mesh.LoadLegacyState(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		used := make(map[string]bool, len(panelNetworks))
		for _, network := range panelNetworks {
			used[network.ID] = true
		}
		keep := c.legacyKeep
		if keep == nil {
			keep = mesh.KeepLegacy
		}
		if err := keep(c.legacySourceFile(), path, used); err != nil {
			return nil, err
		}
		state, err = mesh.LoadLegacyState(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	c.trackLegacy(path, &state, panelNetworks)
	items := make([]mesh.KeptLegacy, 0, len(state.Networks))
	for _, item := range state.Networks {
		if !slices.Contains(state.Retired, item.Name) {
			items = append(items, item)
		}
	}
	return items, nil
}

// trackLegacy compares the panel's legacy networks with those delivered
// before (in memory; from the record after a restart). A name that is gone
// is retired: it is added to the record's retired names, so the installer's
// local copy is never merged back at a later takeover, and the installer's
// file is removed when it holds that network and the Agent runs as root. A
// name delivered again leaves the retired names. The record is written
// (created when there is none) when its names change; the caller holds
// legacyMu and state is the record as read, updated here.
func (c *meshComponent) trackLegacy(path string, state *mesh.LegacyState, panelNetworks []panel.MeshNetwork) {
	var current []string
	for _, network := range panelNetworks {
		if network.Kind == panel.MeshKindLegacy {
			current = append(current, network.Name)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(current)))) > 64 {
		// More names than the record holds: the cut would push a delivered
		// name out and retire it falsely, so nothing is tracked.
		if !c.trackLimitWarned {
			c.trackLimitWarned = true
			c.logger().Warn("The panel delivers more than 64 legacy networks; retirement of legacy networks is not tracked")
		}
		return
	}
	current = mesh.NormalizeLegacyNames(current)
	prior := state.Delivered
	if c.delivered != nil {
		prior = c.delivered
	}
	retired := slices.Clone(state.Retired)
	for _, name := range prior {
		if !slices.Contains(current, name) && !slices.Contains(retired, name) {
			retired = append(retired, name)
		}
	}
	retired = slices.DeleteFunc(retired, func(name string) bool { return slices.Contains(current, name) })
	retired = mesh.NormalizeLegacyNames(retired)
	if !slices.Equal(current, state.Delivered) || !slices.Equal(retired, state.Retired) {
		next := *state
		next.Retired, next.Delivered = retired, current
		if err := mesh.WriteLegacyState(path, next); err != nil {
			c.logger().WithError(err).Warn("Cannot update the record of the kept local legacy networks")
			return // tracked again next round: c.delivered still holds the earlier names.
		}
		*state = next
		if state.Delivered == nil {
			state.Delivered = []string{}
		}
	}
	c.delivered = current
	if c.delivered == nil {
		c.delivered = []string{}
	}
	c.retireSource(state.Retired)
}

// retireSource handles the installer's file for each retired name, once
// for each (again after the name was delivered anew and retired again): as
// root the file is removed when it holds that network; otherwise the Agent
// cannot read it, and the log says it remains and is ignored.
func (c *meshComponent) retireSource(retired []string) {
	for name := range c.retiredHandled {
		if !slices.Contains(retired, name) {
			delete(c.retiredHandled, name)
		}
	}
	var fresh []string
	for _, name := range retired {
		if !c.retiredHandled[name] {
			fresh = append(fresh, name)
		}
	}
	if len(fresh) == 0 {
		return
	}
	if c.retiredHandled == nil {
		c.retiredHandled = map[string]bool{}
	}
	for _, name := range fresh {
		c.retiredHandled[name] = true
	}
	root := c.legacyRoot
	if root == nil {
		root = mesh.RunningAsRoot
	}
	if !root() {
		c.logger().Info("A legacy network is no longer delivered by the panel; the installer's local copy remains and is ignored")
		return
	}
	removed, err := mesh.RemoveRetiredSource(c.legacySourceFile(), fresh)
	switch {
	case err != nil:
		c.logger().WithError(err).Warn("Cannot remove the installer's local copy of a legacy network the panel no longer delivers")
		for _, name := range fresh {
			delete(c.retiredHandled, name) // tried again next round.
		}
	case removed != "":
		c.logger().Info("A legacy network is no longer delivered by the panel; the installer's local copy is removed")
	}
}

// renameKept gives the kept networks of the record (by name) their new ids.
func (c *meshComponent) renameKept(ids map[string]string) error {
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()
	path := c.legacyFile()
	state, err := mesh.LoadLegacyState(path)
	if err != nil {
		return err
	}
	for i := range state.Networks {
		if id, ok := ids[state.Networks[i].Name]; ok {
			state.Networks[i].ID = id
		}
	}
	return mesh.WriteLegacyState(path, state)
}

// finishReplaced removes from the record the kept networks whose
// replacement the kernel reports running now (by id), once. Running does
// not prove the panel's secret is right: the kept network is gone from the
// record then, and can be restored by adding the item again.
func (c *meshComponent) finishReplaced(running map[string]panel.MeshNetworkStatus) {
	c.mu.Lock()
	claimed := map[string]string{}
	for name, id := range c.replaced {
		if running[id].Running {
			claimed[name] = id
			delete(c.replaced, name)
		}
	}
	c.mu.Unlock()
	if len(claimed) == 0 {
		return
	}
	err := c.dropKept(claimed)
	if err == nil {
		c.logger().Info("The panel's legacy network is running; the kept local one is dropped from the record")
		return
	}
	c.logger().WithError(err).Warn("Cannot update the record of the kept local legacy networks")
	c.mu.Lock()
	for name, id := range claimed {
		if _, taken := c.replaced[name]; !taken {
			c.replaced[name] = id
		}
	}
	c.mu.Unlock()
}

// dropKept removes the kept networks named in names from the record; the
// panel delivers those names, so they also count as delivered.
func (c *meshComponent) dropKept(names map[string]string) error {
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()
	path := c.legacyFile()
	state, err := mesh.LoadLegacyState(path)
	if err != nil {
		return err
	}
	rest := make([]mesh.KeptLegacy, 0, len(state.Networks))
	for _, item := range state.Networks {
		if _, gone := names[item.Name]; !gone {
			rest = append(rest, item)
		}
	}
	if len(rest) == len(state.Networks) {
		return nil
	}
	state.Networks = rest
	for name := range names {
		state.Delivered = append(state.Delivered, name)
	}
	state.Delivered = mesh.NormalizeLegacyNames(state.Delivered)
	return mesh.WriteLegacyState(path, state)
}
