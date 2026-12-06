package core

import (
	"errors"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/conf"
)

// ErrNoCore answers what a node asks of the Agent when it runs no core.
var ErrNoCore = errors.New("this Agent runs no core")

// none is the core of an Agent that runs no proxy kernel: the host only
// runs what the Agent does itself (kernel forwards). It serves no protocol.
type none struct{}

// NewNone answers the core of a host that runs no proxy kernel.
func NewNone() Core { return none{} }

func (none) Start() error        { return nil }
func (none) Close() error        { return nil }
func (none) Type() string        { return "none" }
func (none) Protocols() []string { return nil }

func (none) AddNode(string, *panel.NodeInfo, *conf.Options) error { return ErrNoCore }
func (none) DelNode(string) error                                 { return ErrNodeNotFound }
func (none) AddUsers(string, *panel.NodeInfo, []panel.UserInfo) (int, error) {
	return 0, ErrNodeNotFound
}
func (none) DelUsers(string, *panel.NodeInfo, []panel.UserInfo) error { return ErrNodeNotFound }
func (none) UserTraffic(string, bool) ([]panel.UserTraffic, error)    { return nil, ErrNodeNotFound }
