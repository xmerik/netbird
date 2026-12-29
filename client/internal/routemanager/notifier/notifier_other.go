//go:build !android && !ios

package notifier

import (
	"net/netip"
	"sync"

	"github.com/netbirdio/netbird/client/internal/listener"
	"github.com/netbirdio/netbird/route"
)

type Notifier struct {
	mu       sync.Mutex
	listener listener.NetworkChangeListener
}

func NewNotifier() *Notifier {
	return &Notifier{}
}

func (n *Notifier) SetListener(l listener.NetworkChangeListener) {
	n.mu.Lock()
	n.listener = l
	n.mu.Unlock()
}

func (n *Notifier) NotifyRouteChange() {
	n.OnNewRoutes(nil)
}

func (n *Notifier) OnNewRoutes(_ route.HAMap) {
	n.mu.Lock()
	l := n.listener
	n.mu.Unlock()
	// Desktop leaves the listener unset, so this stays a no-op there. A set
	// listener is called without n.mu so it can take the route manager lock.
	if l != nil {
		l.OnNetworkChanged("")
	}
}

func (n *Notifier) OnNewPrefixes(prefixes []netip.Prefix) {
	// Not used on non-mobile platforms
}

func (n *Notifier) BeginBatch() {
	// Not used on non-mobile platforms
}

func (n *Notifier) EndBatch() {
	// Not used on non-mobile platforms
}

func (n *Notifier) Deliver() {}

func (n *Notifier) Close() {
	// unused
}
