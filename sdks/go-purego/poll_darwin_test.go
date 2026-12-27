//go:build darwin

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
	rfds.Bits[fd/32] |= 1 << (uint(fd) % 32)
	tv := syscall.Timeval{Sec: 0, Usec: 500_000}
	if err := syscall.Select(fd+1, &rfds, nil, nil, &tv); err != nil {
		return fmt.Errorf("select(fd=%d): %w", fd, err)
	}
	if (rfds.Bits[fd/32] & (1 << (uint(fd) % 32))) == 0 {
		return fmt.Errorf("fd %d not readable", fd)
	}
	return nil
}
