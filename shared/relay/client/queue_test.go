package client

import (
	"context"
	"testing"
	"time"
)

// TestWriteMsgFullChannelKeepsPayload fills the receive queue and one past it.
// The extra message used to be freed in writeMsg's default arm. It must stay
// owned until a reader takes it.
func TestWriteMsgFullChannelKeepsPayload(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cc := &connContainer{
		messages:  make(chan Msg, connChannelSize),
		ctx:       ctx,
		cancel:    cancel,
		drainDone: make(chan struct{}),
	}
	cc.room.L = &cc.overflowMu
	go cc.drainOverflow()
	defer cc.close(context.Canceled)

	const extra = 1
	total := connChannelSize + extra
	for i := 0; i < total; i++ {
		buf := []byte{byte(i), byte(i >> 8)}
		held := new([]byte)
		*held = buf
		cc.writeMsg(Msg{Payload: buf, bufPtr: held})
	}

	got := 0
	deadline := time.After(5 * time.Second)
	for got < total {
		select {
		case msg := <-cc.messages:
			if msg.bufPtr == nil || msg.Payload == nil {
				t.Fatalf("message %d was freed before delivery", got)
			}
			got++
		case <-deadline:
			t.Fatalf("received %d of %d messages", got, total)
		}
	}
}
