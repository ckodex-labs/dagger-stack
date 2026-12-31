//go:build darwin

package gopurego

import (
	"fmt"
	"syscall"
	"testing"
)

func waitFdReadable(fd int) error {
	return waitFdReadableTimeout(fd, 500)
}

func waitFdReadableTimeout(fd int, timeoutMs uint32) error {
	if fd < 0 || fd >= 1024 {
		return fmt.Errorf("select(fd=%d): fd out of FD_SETSIZE range [0, 1024)", fd)
	}
	var rfds syscall.FdSet
	rfds.Bits[fd/32] |= 1 << (uint(fd) % 32)
	tv := syscall.Timeval{
		Sec:  int64(timeoutMs / 1000),
		Usec: int32((timeoutMs % 1000) * 1000),
	}
	if err := syscall.Select(fd+1, &rfds, nil, nil, &tv); err != nil {
		return fmt.Errorf("select(fd=%d): %w", fd, err)
	}
	if (rfds.Bits[fd/32] & (1 << (uint(fd) % 32))) == 0 {
		return fmt.Errorf("fd %d not readable", fd)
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
