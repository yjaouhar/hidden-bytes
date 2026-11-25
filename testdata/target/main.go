// Command target is a harmless Windows console program used only as input for
// the evasion tool during local tests. It is NOT compiled by the evasion tool;
// build it once, then pass the resulting target.exe to `evasion --encrypt`.
package main

import "fmt"

func main() {
	fmt.Println("Hello from target.exe")
	fmt.Println("This program was launched by the evasion stub.")
}
