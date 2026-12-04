package legacyforwarding

import (
	"bytes"
	"cmp"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/netip"
	"slices"

	"github.com/AnixOps/anix-agent/v5/api/panel"
)

const (
	maxManagedGateways  = 256
	gatewayRemoteRegion = "remote_region"
	gatewayHostGroup    = "host_group"
)

type managedGateway struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	CIDR string `json:"cidr"`
	Key  string `json:"key"`
}

type managedGateways []managedGateway

// UnmarshalJSON distinguishes an omitted list from an explicit null and
// preserves strict field checking inside the optional array.
func (gateways *managedGateways) UnmarshalJSON(raw []byte) error {
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		return errors.New("managed gateways must be an array")
	}
	var rows []managedGateway
	if err := jsonv2.Unmarshal(raw, &rows, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	*gateways = rows
	return nil
}

func (pair legacyForwardingPair) validateManagedGateways() error {
	seen := make(map[managedGateway]bool, len(pair.ManagedGateways))
	allocated := make(map[string]netip.Prefix, len(pair.ManagedGateways))
	for _, row := range pair.ManagedGateways {
		prefix, validPrefix := canonicalIntranetPrefix(row.CIDR)
		if !validPrefix || !validGatewayKey(row.Key) || seen[row] {
			return errors.New("invalid or repeated managed gateway")
		}
		if previous, exists := allocated[row.ID]; exists && previous != prefix {
			return errors.New("managed gateway identity has multiple prefixes")
		}
		switch row.Kind {
		case gatewayRemoteRegion:
			if !validLegacyForwardingID(row.ID, "region-") || row.ID == pair.Managed.ID ||
				!slices.Contains(pair.ToLegacy, legacyForwardingPrefix{Class: legacyForwardingRegion, CIDR: row.CIDR}) {
				return errors.New("managed gateway requires an exact remote region grant")
			}
		case gatewayHostGroup:
			if !validLegacyForwardingID(row.ID, "group-") || !slices.ContainsFunc(pair.ToLegacy, func(grant legacyForwardingPrefix) bool {
				if grant.Class != legacyForwardingHostGroup {
					return false
				}
				aggregate, _ := netip.ParsePrefix(grant.CIDR) // validated by the pair's route decoder
				return aggregate.Bits() <= prefix.Bits() && aggregate.Contains(prefix.Addr())
			}) {
				return errors.New("managed gateway requires an authorized host group range")
			}
		default:
			return errors.New("invalid managed gateway kind")
		}
		seen[row], allocated[row.ID] = true, prefix
	}
	return nil
}

func (pair legacyForwardingPair) bindManagedGateways(managed panel.MeshNetwork, nativeKeys []string) error {
	if len(pair.ManagedGateways) == 0 {
		return nil
	}
	keys := make(map[string]bool, len(nativeKeys))
	for _, nativeKey := range nativeKeys {
		key, _ := base64.StdEncoding.DecodeString(nativeKey) // validated with the ordinary roster
		keys[base64.StdEncoding.EncodeToString(key)] = true
	}
	ipv4, _ := netip.ParsePrefix(managed.Address)
	ipv6, _ := netip.ParsePrefix(managed.AddressV6)
	for _, row := range pair.ManagedGateways {
		if !keys[row.Key] {
			return errors.New("managed gateway key is absent from the home network")
		}
		if row.Kind == gatewayRemoteRegion && (row.CIDR == ipv4.Masked().String() || row.CIDR == ipv6.Masked().String()) {
			return errors.New("managed gateway remote prefix matches the home network")
		}
	}
	return nil
}

func validGatewayKey(value string) bool {
	decoded, err := base64.StdEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32 && [32]byte(decoded) != [32]byte{} &&
		base64.StdEncoding.EncodeToString(decoded) == value
}

func sortedManagedGateways(rows managedGateways) managedGateways {
	ordered := slices.Clone(rows)
	slices.SortFunc(ordered, func(a, b managedGateway) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID), cmp.Compare(a.CIDR, b.CIDR), cmp.Compare(a.Key, b.Key))
	})
	return ordered
}
