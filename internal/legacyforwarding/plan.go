package legacyforwarding

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

const (
	legacyForwardingVersion  = 1
	maxLegacyForwardingBytes = 64 * 1024
	maxLegacyForwardingPairs = 32
	maxLegacyForwardingRows  = 256
)

const (
	legacyForwardingVirtual   = "legacy_virtual"
	legacyForwardingSubnet    = "legacy_subnet"
	legacyForwardingRegion    = "region"
	legacyForwardingHostGroup = "host_group_supernet"
)

// Feature permits a v1 plan only when negotiated with Control and supported
// by the currently selected kernel.
const Feature = "mesh_legacy_forwarding_v1"

// Plan is a strictly decoded, unbound candidate from a Control configuration.
type Plan struct {
	pairs []legacyForwardingPair
}

type legacyForwardingSection struct {
	Version int                    `json:"version"`
	Pairs   []legacyForwardingPair `json:"pairs"`
}

type legacyForwardingPair struct {
	BridgeID        string                   `json:"bridge_id"`
	Managed         legacyForwardingEndpoint `json:"managed"`
	Legacy          legacyForwardingEndpoint `json:"legacy"`
	ToManaged       []legacyForwardingPrefix `json:"to_managed"`
	ToLegacy        []legacyForwardingPrefix `json:"to_legacy"`
	ManagedGateways managedGateways          `json:"managed_gateways,omitempty"`
	Digest          string                   `json:"digest"`
}

type legacyForwardingEndpoint struct {
	ID  string `json:"id"`
	Tag string `json:"tag"`
}

type legacyForwardingPrefix struct {
	Class string `json:"class"`
	CIDR  string `json:"cidr"`
}

var legacyForwardingTag = regexp.MustCompile(`^mesh-[a-z][a-z0-9-]{0,14}[a-z0-9]$`)

var legacyForwardingIntranet = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// Parse is for the authenticated Control snapshot path. It
// reads only the optional member, independently of ordinary mesh membership.
// A decoded candidate never grants forwarding.
func Parse(document []byte, original []panel.MeshNetwork) (*Plan, error) {
	var config struct {
		Mesh struct {
			LegacyForwarding jsontext.Value `json:"legacy_forwarding"`
		} `json:"mesh"`
	}
	if err := jsonv2.Unmarshal(document, &config); err != nil {
		return nil, errors.New("ambiguous or invalid mesh configuration")
	}
	raw := bytes.TrimSpace(config.Mesh.LegacyForwarding)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	if len(raw) > maxLegacyForwardingBytes {
		return nil, errors.New("legacy forwarding section exceeds 64 KiB")
	}
	// Also check the containing network items before matching them against
	// the ordinary decoder's result. Ambiguous keys must not confer origin.
	if !jsontext.Value(document).IsValid() {
		return nil, errors.New("ambiguous or invalid mesh configuration")
	}
	var section legacyForwardingSection
	if err := jsonv2.Unmarshal(raw, &section, jsonv2.RejectUnknownMembers(true)); err != nil || section.Version != legacyForwardingVersion || section.Pairs == nil {
		return nil, errors.New("invalid legacy forwarding v1 section")
	}
	if len(section.Pairs) == 0 {
		return nil, nil
	}
	// The ordinary decoder permits legacy case-insensitive field matching.
	// Require the exact field names to identify the same Control roster.
	var source struct {
		Mesh struct {
			Networks []panel.MeshNetwork `json:"networks"`
		} `json:"mesh"`
	}
	if err := jsonv2.Unmarshal(document, &source); err != nil || !reflect.DeepEqual(source.Mesh.Networks, original) {
		return nil, errors.New("ambiguous legacy forwarding network source")
	}
	plan := Plan{pairs: section.Pairs}
	if err := plan.validate(); err != nil {
		return nil, err
	}
	return &plan, nil
}

func (plan *Plan) validate() error {
	rows, gateways := 0, 0
	for _, pair := range plan.pairs {
		rows += len(pair.ToManaged) + len(pair.ToLegacy)
		gateways += len(pair.ManagedGateways)
	}
	if gateways > maxManagedGateways {
		return errors.New("legacy forwarding exceeds managed gateway limit")
	}
	if len(plan.pairs) > maxLegacyForwardingPairs || rows > maxLegacyForwardingRows {
		return errors.New("legacy forwarding exceeds pair or prefix limits")
	}
	bridges, legacyIDs, legacyTags := map[string]bool{}, map[string]bool{}, map[string]bool{}
	managedIDs, managedTags := map[string]string{}, map[string]string{}
	var oldPrefixes, managedPrefixes []netip.Prefix
	for _, pair := range plan.pairs {
		if !validLegacyForwardingID(pair.BridgeID, "bridge-") || !validLegacyForwardingID(pair.Managed.ID, "region-") ||
			!validLegacyForwardingID(pair.Legacy.ID, "legacy-") || !legacyForwardingTag.MatchString(pair.Managed.Tag) ||
			!legacyForwardingTag.MatchString(pair.Legacy.Tag) || pair.Managed.Tag == pair.Legacy.Tag ||
			bridges[pair.BridgeID] || legacyIDs[pair.Legacy.ID] || legacyTags[pair.Legacy.Tag] || legacyTags[pair.Managed.Tag] ||
			managedTags[pair.Legacy.Tag] != "" || (managedIDs[pair.Managed.ID] != "" && managedIDs[pair.Managed.ID] != pair.Managed.Tag) ||
			(managedTags[pair.Managed.Tag] != "" && managedTags[pair.Managed.Tag] != pair.Managed.ID) {
			return errors.New("invalid or ambiguous legacy forwarding pair identity")
		}
		bridges[pair.BridgeID], legacyIDs[pair.Legacy.ID], legacyTags[pair.Legacy.Tag] = true, true, true
		managedIDs[pair.Managed.ID], managedTags[pair.Managed.Tag] = pair.Managed.Tag, pair.Managed.ID
		old, err := parseLegacyForwardingPrefixes(pair.ToManaged, true)
		if err != nil {
			return err
		}
		managed, err := parseLegacyForwardingPrefixes(pair.ToLegacy, false)
		if err != nil {
			return err
		}
		for _, prefix := range old {
			if legacyForwardingOverlap(oldPrefixes, prefix) || legacyForwardingOverlap(managedPrefixes, prefix) {
				return errors.New("overlapping legacy forwarding pairs")
			}
		}
		oldPrefixes = append(oldPrefixes, old...)
		for _, prefix := range managed {
			if legacyForwardingOverlap(oldPrefixes, prefix) {
				return errors.New("overlapping legacy forwarding directions")
			}
		}
		managedPrefixes = append(managedPrefixes, managed...)
		if err := pair.validateManagedGateways(); err != nil {
			return err
		}
		if pair.Digest != legacyForwardingDigest(pair) {
			return errors.New("legacy forwarding pair digest mismatch")
		}
	}
	return nil
}

func validLegacyForwardingID(value, prefix string) bool {
	digits, ok := strings.CutPrefix(value, prefix)
	id, err := strconv.ParseUint(digits, 10, 64)
	return ok && err == nil && id > 0 && strconv.FormatUint(id, 10) == digits
}

func parseLegacyForwardingPrefixes(rows []legacyForwardingPrefix, toManaged bool) ([]netip.Prefix, error) {
	if len(rows) == 0 {
		return nil, errors.New("legacy forwarding direction is empty")
	}
	prefixes := make([]netip.Prefix, 0, len(rows))
	hostGroups := map[bool]bool{}
	for _, row := range rows {
		prefix, valid := canonicalIntranetPrefix(row.CIDR)
		if !valid || legacyForwardingOverlap(prefixes, prefix) {
			return nil, errors.New("legacy forwarding requires disjoint canonical intranet CIDRs")
		}
		switch {
		case toManaged && (row.Class == legacyForwardingVirtual || row.Class == legacyForwardingSubnet):
		case !toManaged && row.Class == legacyForwardingRegion:
		case !toManaged && row.Class == legacyForwardingHostGroup && !hostGroups[prefix.Addr().Is4()]:
			hostGroups[prefix.Addr().Is4()] = true
		default:
			return nil, errors.New("invalid legacy forwarding prefix class")
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func canonicalIntranetPrefix(value string) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(value)
	return prefix, err == nil && prefix.String() == value && prefix == prefix.Masked() &&
		slices.ContainsFunc(legacyForwardingIntranet, func(scope netip.Prefix) bool {
			return scope.Bits() <= prefix.Bits() && scope.Contains(prefix.Addr())
		})
}

func legacyForwardingOverlap(prefixes []netip.Prefix, prefix netip.Prefix) bool {
	return slices.ContainsFunc(prefixes, func(other netip.Prefix) bool { return other.Overlaps(prefix) })
}

func legacyForwardingDigest(pair legacyForwardingPair) string {
	var record strings.Builder
	_, _ = record.WriteString(Feature + "\npair\t" + strings.Join([]string{
		pair.BridgeID, pair.Managed.ID, pair.Managed.Tag, pair.Legacy.ID, pair.Legacy.Tag,
	}, "\t") + "\n")
	for _, direction := range []struct {
		name string
		rows []legacyForwardingPrefix
	}{{"to_managed", pair.ToManaged}, {"to_legacy", pair.ToLegacy}} {
		for _, row := range sortedPrefixes(direction.rows) {
			_, _ = record.WriteString(direction.name + "\t" + row.Class + "\t" + row.CIDR + "\n")
		}
	}
	for _, row := range sortedManagedGateways(pair.ManagedGateways) {
		_, _ = record.WriteString("managed_gateway\t" + row.Kind + "\t" + row.ID + "\t" + row.CIDR + "\t" + row.Key + "\n")
	}
	digest := sha256.Sum256([]byte(record.String()))
	return hex.EncodeToString(digest[:])
}

func sortedPrefixes(rows []legacyForwardingPrefix) []legacyForwardingPrefix {
	ordered := slices.Clone(rows)
	slices.SortFunc(ordered, func(a, b legacyForwardingPrefix) int {
		return cmp.Or(cmp.Compare(a.Class, b.Class), cmp.Compare(a.CIDR, b.CIDR))
	})
	return ordered
}

// CanonicalSection returns the v1 replacement section. A nil plan returns an
// explicit revocation. A caller must bind a nonempty plan to final networks
// before including it in a request.
func (plan *Plan) CanonicalSection() (json.RawMessage, error) {
	pairs := []legacyForwardingPair{}
	if plan != nil {
		pairs = slices.Clone(plan.pairs)
		for i := range pairs {
			pairs[i].ToManaged = sortedPrefixes(pairs[i].ToManaged)
			pairs[i].ToLegacy = sortedPrefixes(pairs[i].ToLegacy)
			pairs[i].ManagedGateways = sortedManagedGateways(pairs[i].ManagedGateways)
		}
		slices.SortFunc(pairs, func(a, b legacyForwardingPair) int {
			return cmp.Or(
				compareCanonicalIDs(a.Managed.ID, b.Managed.ID),
				compareCanonicalIDs(a.Legacy.ID, b.Legacy.ID),
				compareCanonicalIDs(a.BridgeID, b.BridgeID),
			)
		})
	}
	return json.Marshal(legacyForwardingSection{Version: legacyForwardingVersion, Pairs: pairs})
}

// Both IDs have the same type prefix and validated canonical positive
// decimals, so length then text gives unsigned numeric order.
func compareCanonicalIDs(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
}

// Bind checks that the authorized network items were both supplied by
// Control and survived local merging, holds, and any fallback unchanged.
// It does not establish that the kernel can forward either prefix.
func (plan *Plan) Bind(original, submitted []panel.MeshNetwork) error {
	for _, pair := range plan.pairs {
		managed, ok := legacyForwardingNetwork(pair.Managed.Tag, original, submitted)
		if !ok || managed.Kind != panel.MeshKindManaged || !managed.SecureMode {
			return errors.New("legacy forwarding requires an explicit secure managed Control network")
		}
		keys := forwardingNativeKeys(managed.NativeKeys)
		if len(keys) == 0 {
			return errors.New("legacy forwarding requires an explicit secure managed Control network")
		}
		legacy, ok := legacyForwardingNetwork(pair.Legacy.Tag, original, submitted)
		if !ok || legacy.Kind != panel.MeshKindLegacy {
			return errors.New("legacy forwarding requires an explicit legacy Control network")
		}
		if !pair.matchesVirtualNetworks(managed, legacy) {
			return errors.New("legacy forwarding virtual prefixes do not match the Control networks")
		}
		if err := pair.bindManagedGateways(managed, keys); err != nil {
			return err
		}
	}
	return nil
}

func legacyForwardingNetwork(tag string, original, submitted []panel.MeshNetwork) (panel.MeshNetwork, bool) {
	find := func(networks []panel.MeshNetwork) (panel.MeshNetwork, bool) {
		var found panel.MeshNetwork
		for _, network := range networks {
			if "mesh-"+network.ID != tag {
				continue
			}
			if found.ID != "" || network.Layered != nil || network.Role != "full" {
				return panel.MeshNetwork{}, false
			}
			found = network
		}
		return found, found.ID != ""
	}
	expected, ok := find(original)
	actual, present := find(submitted)
	return expected, ok && present && reflect.DeepEqual(expected, actual)
}

func forwardingNativeKeys(raw []byte) []string {
	var keys []string
	if err := jsonv2.Unmarshal(raw, &keys); err != nil || slices.ContainsFunc(keys, func(key string) bool {
		return !panel.MeshStaticKeyValid(key)
	}) {
		return nil
	}
	return keys
}

func (pair legacyForwardingPair) matchesVirtualNetworks(managed, legacy panel.MeshNetwork) bool {
	var hasIPv6 bool
	for _, rows := range [][]legacyForwardingPrefix{pair.ToManaged, pair.ToLegacy} {
		hasIPv6 = hasIPv6 || slices.ContainsFunc(rows, func(row legacyForwardingPrefix) bool { return strings.Contains(row.CIDR, ":") })
	}
	containsVirtual := func(address string, ipv4 bool, class string, rows []legacyForwardingPrefix) bool {
		prefix, err := netip.ParsePrefix(address)
		return err == nil && prefix.Addr().Is4() == ipv4 && slices.ContainsFunc(rows, func(row legacyForwardingPrefix) bool {
			return row.Class == class && row.CIDR == prefix.Masked().String()
		})
	}
	valid := containsVirtual(managed.Address, true, legacyForwardingRegion, pair.ToLegacy) &&
		containsVirtual(legacy.Address, true, legacyForwardingVirtual, pair.ToManaged)
	if hasIPv6 {
		valid = valid && containsVirtual(managed.AddressV6, false, legacyForwardingRegion, pair.ToLegacy) &&
			containsVirtual(legacy.AddressV6, false, legacyForwardingVirtual, pair.ToManaged)
	}
	// Every row classified as an old virtual network must be the corresponding
	// configured network. Extra regional rows are remote-region grants.
	for _, row := range pair.ToManaged {
		if row.Class != legacyForwardingVirtual {
			continue
		}
		address, ipv4 := legacy.Address, true
		if strings.Contains(row.CIDR, ":") {
			address, ipv4 = legacy.AddressV6, false
		}
		valid = valid && containsVirtual(address, ipv4, row.Class, []legacyForwardingPrefix{row})
	}
	return valid
}
