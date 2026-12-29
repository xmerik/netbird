package net

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeRawConn struct {
	control func(func(fd uintptr)) error
}

func (f fakeRawConn) Control(fn func(fd uintptr)) error { return f.control(fn) }
func (f fakeRawConn) Read(func(fd uintptr) (done bool)) error {
	return nil
}
func (f fakeRawConn) Write(func(fd uintptr) (done bool)) error {
	return nil
}

func TestControlProtectSocketDoesNotHoldTheLock(t *testing.T) {
	unlocked := false
	SetAndroidProtectSocketFn(func(int32) bool {
		unlocked = androidProtectSocketLock.TryLock()
		if unlocked {
			androidProtectSocketLock.Unlock()
		}
		return true
	})
	t.Cleanup(func() { SetAndroidProtectSocketFn(nil) })

	err := ControlProtectSocket("", "", fakeRawConn{control: func(fn func(fd uintptr)) error {
		fn(3)
		return nil
	}})
	require.NoError(t, err)
	require.True(t, unlocked, "the protect callback must run without androidProtectSocketLock")
}

func TestControlProtectSocketNilFailsClosed(t *testing.T) {
	SetAndroidProtectSocketFn(nil)
	t.Cleanup(func() { SetAndroidProtectSocketFn(nil) })

	err := ControlProtectSocket("", "", fakeRawConn{control: func(fn func(fd uintptr)) error {
		fn(3)
		return nil
	}})
	require.EqualError(t, err, "socket protection function not set")
}
