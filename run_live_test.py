import subprocess
import time
import requests
import os
import signal
import json

def run_tests():
    print("Starting backend...")
    backend = subprocess.Popen(["python", "-m", "uvicorn", "backend.main:app", "--port", "8000"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    print("Starting Ryu controller...")
    ryu = subprocess.Popen(["ryu-manager", "sdn/controller/zero_trust_controller.py", "sdn/controller/stats_monitor.py"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    time.sleep(5) # wait for startup
    
    print("Starting Mininet...")
    mn_script = """
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel

setLogLevel('info')
net = Mininet(controller=RemoteController, switch=OVSKernelSwitch)
c0 = net.addController('c0', port=6653)
s1 = net.addSwitch('s1', protocols='OpenFlow13')
h1 = net.addHost('h1', mac='00:00:00:00:00:01', ip='10.0.0.1/24')
h2 = net.addHost('h2', mac='00:00:00:00:00:02', ip='10.0.0.2/24')

net.addLink(h1, s1)
net.addLink(h2, s1)

net.start()

import time
time.sleep(2)

print("--- RUNNING PING ---")
h1.cmd('ping -c 5 10.0.0.2')

print("--- RUNNING UDP ---")
h2.cmd('nc -u -l 5002 &')
h1.cmd('for i in 1 2 3 4 5; do echo "UDP-DEMO" | nc -u -w 1 10.0.0.2 5002; sleep 1; done')

print("--- RUNNING TCP ---")
h2.cmd('nc -l 5001 &')
h1.cmd('for i in 1 2 3 4 5; do echo "TCP-DEMO" | nc -w 1 10.0.0.2 5001; sleep 1; done')

time.sleep(10) # wait for controller to poll (interval=5s)

net.stop()
"""
    with open("run_mn.py", "w") as f:
        f.write(mn_script)
        
    subprocess.run(["sudo", "python", "run_mn.py"])
    
    time.sleep(2) # just to be safe
    
    print("Fetching flows...")
    try:
        flows = requests.get("http://127.0.0.1:8000/api/flows").json()
        print(f"Flows count: {len(flows)}")
        for f in flows:
            if f.get('ip_proto'):
                print(f"Flow: proto={f.get('ip_proto')} src={f.get('ipv4_src')} pkts={f.get('packet_count')}")
    except Exception as e:
        print(e)
        
    print("Fetching events...")
    try:
        events = requests.get("http://127.0.0.1:8000/api/events").json()
        print(f"Events count: {len(events)}")
        for e in events:
            print(f"Event: proto={e.get('ip_proto')} ai_prob={e.get('ai_probability')} state={e.get('trust_state')}")
    except Exception as e:
        print(e)
        
    print("Cleaning up...")
    os.kill(backend.pid, signal.SIGTERM)
    os.kill(ryu.pid, signal.SIGTERM)
    subprocess.run(["sudo", "mn", "-c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

if __name__ == "__main__":
    run_tests()
