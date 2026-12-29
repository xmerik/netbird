package internal

import "sync"

// networkListenerGate queues OnNetworkChanged while a sync holds syncMsgMux
// and delivers the callbacks after that lock is released. SetInterfaceIP is
// forwarded immediately: the tunnel addresses are announced while the
// interface is created, before any sync, and must not wait for a flush.
type networkListenerGate struct {
	mu      sync.Mutex
	hold    bool
	pending []string
	next    interface {
		OnNetworkChanged(string)
		SetInterfaceIP(string, string)
	}
}

func newNetworkListenerGate(next interface {
	OnNetworkChanged(string)
	SetInterfaceIP(string, string)
}) *networkListenerGate {
	return &networkListenerGate{next: next}
}

func (g *networkListenerGate) OnNetworkChanged(info string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.hold {
		g.pending = append(g.pending, info)
		g.mu.Unlock()
		return
	}
	next := g.next
	g.mu.Unlock()
	if next != nil {
		next.OnNetworkChanged(info)
	}
}

func (g *networkListenerGate) SetInterfaceIP(ip, ipv6 string) {
	if g == nil || g.next == nil {
		return
	}
	g.next.SetInterfaceIP(ip, ipv6)
}

func (g *networkListenerGate) holdListeners() {
	g.mu.Lock()
	g.hold = true
	g.mu.Unlock()
}

func (g *networkListenerGate) flush() {
	g.mu.Lock()
	g.hold = false
	pending := g.pending
	g.pending = nil
	next := g.next
	g.mu.Unlock()
	if next == nil {
		return
	}
	for _, info := range pending {
		next.OnNetworkChanged(info)
	}
}
