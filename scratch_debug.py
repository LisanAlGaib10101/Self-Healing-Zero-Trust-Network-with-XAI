import subprocess
import time
import requests
import os
import signal

def main():
    print("Starting backend...")
    backend = subprocess.Popen(["python", "-m", "uvicorn", "backend.main:app", "--port", "8002"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    
    print("Starting Ryu controller...")
    # Pipe output to a file so we can read it
    ryu = subprocess.Popen(["ryu-manager", "sdn/controller/controller.py", "sdn/controller/stats_monitor.py"], stdout=open("ryu.log", "w"), stderr=subprocess.STDOUT)
    
    time.sleep(3)
    
    mn_script = """
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.log import setLogLevel
setLogLevel('info')
net = Mininet(controller=RemoteController, switch=OVSKernelSwitch)
net.addController('c0', port=6653)
s1 = net.addSwitch('s1', protocols='OpenFlow13')
h1 = net.addHost('h1', ip='10.0.0.1/24')
h2 = net.addHost('h2', ip='10.0.0.2/24')
net.addLink(h1, s1)
net.addLink(h2, s1)
net.start()
import time
time.sleep(2)
print("Running UDP test...")
h2.cmd('nc -u -l 5002 &')
h1.cmd('echo "UDP-DEMO" | nc -u -w 1 10.0.0.2 5002')
time.sleep(6) # wait for one stats monitor cycle
net.stop()
"""
    with open("run_mn_debug.py", "w") as f:
        f.write(mn_script)
        
    print("Running Mininet...")
    subprocess.run(["sudo", "-n", "python", "run_mn_debug.py"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    
    time.sleep(1)
    os.kill(backend.pid, signal.SIGTERM)
    os.kill(ryu.pid, signal.SIGTERM)
    
    # Read the logs
    with open("ryu.log", "r") as f:
        print("--- RYU LOGS ---")
        for line in f:
            if "UDP" in line or "17" in line or "STATS" in line or "PIPELINE" in line:
                print(line.strip())
                
if __name__ == "__main__":
    main()
