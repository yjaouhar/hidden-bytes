package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"hiddenbytes/internal/hb"
	"hiddenbytes/internal/loader"
)

const USAGE = `Evasion Program Usage:
  --encrypt <target-binary>        Encrypt the target binary.
  --output <output-binary>         Specify the name of the encrypted binary file.
  --add-size <size-in-mb>          Increase the binary size (e.g., 101 MB).
  --delay <seconds>                Specify execution delay in seconds (default: 101).`

func main() {
	parseCLI()
}

func parseCLI() {
	fs := flag.NewFlagSet("evasion", flag.ExitOnError)
	target := fs.String("encrypt", "", "Encrypt the target binary.")
	output := fs.String("output", "", "Specify the name of the encrypted binary file.")
	addSize := fs.Uint("add-size", 0, "Increase the binary size (e.g., 101 MB).")
	delay := fs.Uint("delay", 101, "Specify execution delay in seconds.")

	fs.Usage = func() {
		fmt.Println(USAGE)
	}
	_ = fs.Parse(os.Args[1:])

	if *target == "" {
		fs.Usage()
		return
	}

	targetPath := *target

	plainText, err := os.ReadFile(targetPath)
	if err != nil {
		failed(err)
	}
	if !loader.IsWindowsPE(plainText) {
		failed(errors.New("target is not a Windows PE executable (.exe)"))
	}
	stub := loader.Stub(plainText)

	outputPath := hb.ResolveOutput(*output)
	_, err = hb.BuildEncrypted(stub, plainText, outputPath, uint32(*delay), uint32(*addSize))
	if err != nil {
		failed(err)
	}

	fmt.Printf("Encryption is successful! Encrypted binary saved as %q.\n", outputPath)
}

func failed(err error) {
	fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
	os.Exit(1)
}
