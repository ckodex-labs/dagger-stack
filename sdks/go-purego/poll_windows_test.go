//go:build windows

package gopurego

import (
	"fmt"
	"syscall"
	"testing"
)

// waitFdReadable validates the handle returned by dagger_client_poll_fd on Windows.
// On Windows, libdagger-ffi backs the poll fd with an MSVC CRT _pipe descriptor that is
// opaque outside the DLL's CRT; prefer waitClientReady / Client.WaitHandle() for real waiting.
func waitFdReadable(fd int) error {
	if fd < 0 {
		return fmt.Errorf("invalid poll fd: %d", fd)
	}
	return nil
}

// waitClientReady waits on the native Win32 manual-reset Event HANDLE returned by
// Client.WaitHandle() using syscall.WaitForSingleObject.
func waitClientReady(c *Client, timeoutMs uint32) error {
	h := c.WaitHandle()
	if h == 0 {
		return fmt.Errorf("WaitHandle() returned 0 on Windows")
	}
	rc, err := syscall.WaitForSingleObject(syscall.Handle(h), timeoutMs)
	if err != nil {
		return fmt.Errorf("WaitForSingleObject(0x%x, %d): %w", h, timeoutMs, err)
	}
	if rc != syscall.WAIT_OBJECT_0 {
		return fmt.Errorf("WaitForSingleObject(0x%x, %d) = %d, want WAIT_OBJECT_0 (%d)", h, timeoutMs, rc, syscall.WAIT_OBJECT_0)
	}
	return nil
}

func verifyWaitHandleContract(t *testing.T, c *Client) {
	t.Helper()
	var nilCli *Client
	if got := nilCli.WaitHandle(); got != 0 {
		t.Fatalf("nil Client.WaitHandle() = 0x%x, want 0", got)
	}
	h := c.WaitHandle()
	if h == 0 {
		t.Fatalf("Client.WaitHandle() = 0 on Windows, want non-zero HANDLE")
	}
	rc, err := syscall.WaitForSingleObject(syscall.Handle(h), 0)
	if err != nil {
		t.Fatalf("WaitForSingleObject(0x%x, 0): %v", h, err)
	}
	if rc != syscall.WAIT_TIMEOUT {
		t.Fatalf("empty queue WaitForSingleObject(0x%x, 0) = %d, want WAIT_TIMEOUT (%d)", h, rc, syscall.WAIT_TIMEOUT)
	}
}
