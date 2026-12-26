//go:build windows

package gopurego

import "syscall"

func openLibrary(libPath string) (uintptr, error) {
	h, err := syscall.LoadLibrary(libPath)
	if err != nil {
		return 0, err
	}
	return uintptr(h), nil
}
