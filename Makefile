BIN := bin
STUBDIR := internal/loader
TARGET := testdata/target.exe

.PHONY: all stubs target windows build clean

all: windows target

# Build the dedicated Windows stub that gets embedded into the evasion tool.
stubs:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o $(STUBDIR)/stub_windows.exe ./cmd/stub

# Build the harmless Windows target used to test the evasion tool.
target:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o $(TARGET) ./testdata/target

# Build the Windows tools (copy them to the Windows VM and run them there).
windows: stubs
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -o $(BIN)/evasion.exe ./cmd/evasion
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -buildvcs=false -o $(BIN)/polymorph.exe ./cmd/polymorph

# Alias kept for convenience.
build: windows

clean:
	rm -rf $(BIN)
	rm -f $(STUBDIR)/stub_windows.exe
	rm -f $(TARGET)
