//go:build linux

package gopurego

import (
	"fmt"
	"syscall"
)

func waitFdReadable(fd int) error {
	if fd < 0 || fd >= 1024 {
		return fmt.Errorf("select(fd=%d): fd out of FD_SETSIZE range [0, 1024)", fd)
	}
	var rfds syscall.FdSet
	rfds.Bits[fd/64] |= 1 << (uint(fd) % 64)
	tv := syscall.Timeval{Sec: 0, Usec: 500_000}
	n, err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
	if err != nil {
		return fmt.Errorf("select(fd=%d): %w", fd, err)
	}
	if n != 1 {
		return fmt.Errorf("select(fd=%d) returned %d ready", fd, n)
	}
	return nil
}
