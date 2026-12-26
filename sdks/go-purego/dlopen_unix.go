//go:build unix

package gopurego

import "github.com/ebitengine/purego"

func openLibrary(libPath string) (uintptr, error) {
	return purego.Dlopen(libPath, purego.RTLD_NOW|purego.RTLD_LOCAL)
}
