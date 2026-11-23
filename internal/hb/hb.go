// Package hb implements the on-disk container used by the evasion program.
//
// A stub executable is copied first, then the encrypted target, optional
// padding and a fixed-size trailer at the very end of the file. The trailer
// records where the ciphertext lives and how to decrypt it.
//
// This is a teaching format, not a cryptographic standard. The key is stored
// in the trailer (lightly masked) because the stub must be able to run
// unattended. Do not treat this as a secure secret-storage scheme.
package hb

import (
	"encoding/binary"
	"errors"
	"os"
)

const (
	// Magic marks a valid trailer at the end of the container.
	Magic = "HBSTUB01"
	// TrailerSize is the fixed size of the trailer in bytes.
	// magic(8) + offset(8) + length(8) + nonce(12) + delay(4) + key(32).
	TrailerSize = 72
	// keyMask is applied to the stored AES key so it does not appear verbatim.
	keyMask = 0x5A
)

// Meta describes where the encrypted payload is and how to open it.
type Meta struct {
	Offset uint64
	Length uint64
	Nonce  [12]byte
	Delay  uint32
	Key    [32]byte
}

// ReadMeta reads the trailer from exePath. It returns an error if the file
// does not contain a valid trailer, which callers use to tell "stub" mode
// apart from "command line" mode.
func ReadMeta(exePath string) (*Meta, error) {
	f, err := os.Open(exePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < TrailerSize {
		return nil, errors.New("file is too small to contain a trailer")
	}

	buf := make([]byte, TrailerSize)
	if _, err := f.ReadAt(buf, st.Size()-TrailerSize); err != nil {
		return nil, err
	}
	if string(buf[0:8]) != Magic {
		return nil, errors.New("no hidden payload")
	}

	m := &Meta{}
	m.Offset = binary.LittleEndian.Uint64(buf[8:16])
	m.Length = binary.LittleEndian.Uint64(buf[16:24])
	copy(m.Nonce[:], buf[24:36])
	m.Delay = binary.LittleEndian.Uint32(buf[36:40])
	for i := 0; i < 32; i++ {
		m.Key[i] = buf[40+i] ^ keyMask
	}

	// Sanity check so a corrupt trailer cannot make us read out of bounds.
	dataEnd := uint64(st.Size() - TrailerSize)
	if m.Offset > dataEnd || m.Length > dataEnd-m.Offset {
		return nil, errors.New("trailer points outside of the file")
	}
	return m, nil
}
