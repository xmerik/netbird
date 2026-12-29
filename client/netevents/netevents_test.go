package netevents

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

type recorderStub struct{}

func (recorderStub) SetNetworkAvailable(bool) {}

func TestNotifyNetworkChangeInvokesHook(t *testing.T) {
	m := NewManager(recorderStub{})
	called := 0
	m.SetNetworkChangeHook(func() { called++ })

	m.NotifyNetworkChange()
	assert.Equal(t, 1, called, "a network change must run the registered hook")

	m.SetNetworkChangeHook(nil)
	m.NotifyNetworkChange()
	assert.Equal(t, 1, called, "clearing the hook must stop further calls")
}

func TestWaitSettledAfterOutage(t *testing.T) {
	const budget = 1500 * time.Millisecond
	const settleWindow = 200 * time.Millisecond
	const outage = 2 * settleWindow

	m := NewManager(recorderStub{})
	m.SetNetworkAvailable(false)

	start := time.Now()
	go func() {
		time.Sleep(outage)
		m.SetNetworkAvailable(true)
	}()

	ok := m.WaitSettled(context.Background(), budget, settleWindow)
	elapsed := time.Since(start)

	assert.True(t, ok, "recovered network must let the caller proceed")
	assert.GreaterOrEqual(t, elapsed, outage+settleWindow, "an online verdict must hold a full settle window before it is trusted")
}
