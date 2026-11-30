BIN := bin
STUBDIR := internal/loader

.PHONY: all stubs windows build clean

all: windows

# Build the dedicated Windows stub that gets embedded into the evasion tool.
stubs:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o $(STUBDIR)/stub_windows.exe ./cmd/stub

# Build the Windows tools (copy them to the Windows VM and run them there).
windows: stubs
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN)/evasion.exe ./cmd/evasion
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN)/polymorph.exe ./cmd/polymorph

# Alias kept for convenience.
build: windows

clean:
	rm -rf $(BIN)
	rm -f $(STUBDIR)/stub_windows.exe
