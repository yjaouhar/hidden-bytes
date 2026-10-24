package main

import (
	"fmt"
	"os"
	"time"

	"hiddenbytes/internal/hb"
)

func main() {
	selfPath, err := os.Executable()
	if err != nil {
		failed(err)
	}
	meta, err := hb.ReadMeta(selfPath)
	if err != nil {
		failed(err)
	}

	fmt.Printf("[INFO] Execution delayed by %d seconds...\n", meta.Delay)
	time.Sleep(time.Duration(meta.Delay) * time.Second)

	plain, err := hb.Decrypt(selfPath, meta)
	if err != nil {
		failed(err)
	}
	fmt.Println("[INFO] Binary decrypted successfully.")

	cmd, cleanup, err := hb.PrepareExec(plain)
	if err != nil {
		failed(err)
	}
	defer cleanup()

	if err := cmd.Start(); err != nil {
		failed(err)
	}
	fmt.Println("[INFO] Target program executed.")
	if err := cmd.Wait(); err != nil {
		failed(err)
	}
}

func failed(err error) {
	fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
	os.Exit(1)
}
