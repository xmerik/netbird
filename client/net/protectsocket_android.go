package net

import (
	"fmt"
	"sync"
	"syscall"

	"github.com/netbirdio/netbird/client/iface/netstack"
)

var (
	androidProtectSocketLock sync.Mutex
	androidProtectSocket     func(fd int32) bool
)

func SetAndroidProtectSocketFn(fn func(fd int32) bool) {
	androidProtectSocketLock.Lock()
	androidProtectSocket = fn
	androidProtectSocketLock.Unlock()
}

// ControlProtectSocket is a Control function that sets the fwmark on the socket
func ControlProtectSocket(_, _ string, c syscall.RawConn) error {
	if netstack.IsEnabled() {
		return nil
	}
	var aErr error
	err := c.Control(func(fd uintptr) {
		androidProtectSocketLock.Lock()
		protect := androidProtectSocket
		androidProtectSocketLock.Unlock()

		if protect == nil {
			aErr = fmt.Errorf("socket protection function not set")
			return
		}

		if !protect(int32(fd)) {
			aErr = fmt.Errorf("failed to protect socket via Android")
		}
	})

	if err != nil {
		return err
	}

	return aErr
}
