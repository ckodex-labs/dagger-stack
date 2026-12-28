//go:build linux

package gopurego

import (
	"fmt"
	"syscall"
	"testing"
	"time"
)

func waitFdReadable(fd int) error {
	return waitFdReadableTimeout(fd, 500)
}

func waitFdReadableTimeout(fd int, timeoutMs uint32) error {
	if fd < 0 || fd >= 1024 {
		return fmt.Errorf("select(fd=%d): fd out of FD_SETSIZE range [0, 1024)", fd)
	}
	var rfds syscall.FdSet
	rfds.Bits[fd/64] |= 1 << (uint(fd) % 64)
	tv := syscall.NsecToTimeval(int64(timeoutMs) * int64(time.Millisecond))
	n, err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
	if err != nil {
		return fmt.Errorf("select(fd=%d): %w", fd, err)
	}
	if n != 1 {
		return fmt.Errorf("select(fd=%d) returned %d ready", fd, n)
	}
	return nil
}

func waitClientReady(c *Client, timeoutMs uint32) error {
	return waitFdReadableTimeout(c.PollFD(), timeoutMs)
}

func verifyWaitHandleContract(t *testing.T, c *Client) {
	t.Helper()
	var nilCli *Client
	if got := nilCli.WaitHandle(); got != 0 {
		t.Fatalf("nil Client.WaitHandle() = 0x%x, want 0", got)
	}
	if got := c.WaitHandle(); got != 0 {
		t.Fatalf("POSIX Client.WaitHandle() = 0x%x, want 0", got)
	}
}
