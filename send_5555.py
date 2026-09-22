import socket
import time
import sys

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("0.0.0.0", 5555))
s.connect(("10.0.0.2", 5001))
s.sendall(b"Hello from 5555")
time.sleep(10)
s.close()
