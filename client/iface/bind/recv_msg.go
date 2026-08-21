package bind

// BufferReleaser releases a pooled payload after WireGuard has copied it.
type BufferReleaser interface {
	Release()
}

// ReleaseFunc adapts a function to BufferReleaser.
type ReleaseFunc func()

// Release runs the wrapped function.
func (f ReleaseFunc) Release() {
	if f != nil {
		f()
	}
}

type recvMessage struct {
	Endpoint *Endpoint
	Buffer   []byte
	Rel      BufferReleaser
}

func (m recvMessage) release() {
	if m.Rel != nil {
		m.Rel.Release()
	}
}

func drainRecvChan(ch <-chan recvMessage) {
	for {
		select {
		case msg, ok := <-ch:
			if !ok {
				return
			}
			msg.release()
		default:
			return
		}
	}
}
