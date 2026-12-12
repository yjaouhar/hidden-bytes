/
package main

import (
	"fmt"
	"os"
)

// the standard EICAR signature.
var eicarMarker = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

func main() {
	fmt.Println("Hidden-Bytes safe AV test target")
	fmt.Println("This binary is harmless. It only triggers antivirus signatures.")
	if os.Getenv("HB_ECHO_EICAR") != "" {
		fmt.Println(eicarMarker)
	}
}
