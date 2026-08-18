package bind

type recvMessage struct {
	Endpoint *Endpoint
	Buffer   []byte
	Free     func()
}

func (m recvMessage) release() {
	if m.Free != nil {
		m.Free()
	}
}
