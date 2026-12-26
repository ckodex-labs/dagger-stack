//go:build windows

package gopurego

import "fmt"

// waitFdReadable validates the handle returned by dagger_client_poll_fd on Windows.
// On Windows, libdagger-ffi backs the poll fd with an MSVC CRT _pipe descriptor that is
// opaque outside the DLL's CRT; dagger_eval_async writes the wake byte before returning,
// so DrainEvents drains it directly inside the DLL.
func waitFdReadable(fd int) error {
	if fd < 0 {
		return fmt.Errorf("invalid poll fd: %d", fd)
	}
	return nil
}
