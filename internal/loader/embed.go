// Package loader embeds the prebuilt Windows stub and validates that a target
// is a Windows executable. The stub is produced by `make stubs` (or by
// building ./cmd/stub) before this package is compiled, because go:embed needs
// the file to exist at build time.
package loader

import (
	_ "embed"
	"errors"
)

//go:embed stub_windows.exe
var windowsStub []byte

// ForTarget validates that target is a Windows PE and returns the embedded
// stub that will be placed at the front of the generated file.
func ForTarget(target []byte) ([]byte, error) {
	if !IsWindowsPE(target) {
		return nil, errors.New("target is not a Windows PE executable (.exe)")
	}
	return windowsStub, nil
}

// IsWindowsPE reports whether b starts with the DOS "MZ" signature used by
// Windows PE executables.
func IsWindowsPE(b []byte) bool {
	return len(b) >= 2 && b[0] == 'M' && b[1] == 'Z'
}
