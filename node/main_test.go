package node

import (
	"os"
	"testing"
)

// The tests do not depend on whether the machine they run on has nftables:
// a core without the network model gets no component unless a test says
// the host has nftables (withNftables).
func TestMain(m *testing.M) {
	nftablesAvailable = func() bool { return false }
	os.Exit(m.Run())
}
