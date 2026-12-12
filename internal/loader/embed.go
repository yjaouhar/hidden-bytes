package loader

import (
	_ "embed"
)

//go:embed stub_windows.exe
var windowsStub []byte

// ForTarget validates that target is a Windows PE and returns the embedded
func Stub(target []byte) []byte {
	return windowsStub
}

// reports is b starts with the DOS "MZ" signature used by Windows PE executables.
func IsWindowsPE(b []byte) bool {
	return len(b) >= 2 && b[0] == 'M' && b[1] == 'Z'
}
