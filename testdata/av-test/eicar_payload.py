#!/usr/bin/env python3
"""Harmless antivirus test payload.

It contains the industry-standard EICAR test string, which antivirus engines
flag as "EICAR-Test-File". The script does nothing else: no network, no file
changes, no shell.

Use it only to check that the polymorph/evasion tools hide a detectable
payload. It is NOT malware.
"""
import sys

# Raw string keeps a single backslash in the file, matching the EICAR signature.
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def main() -> int:
    print("Hidden-Bytes safe AV test payload")
    print("This script is harmless. It only triggers antivirus signatures.")
    print("EICAR marker length:", len(EICAR))
    return 0


if __name__ == "__main__":
    sys.exit(main())
