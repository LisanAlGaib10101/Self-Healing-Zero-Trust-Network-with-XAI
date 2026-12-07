import subprocess
import time
import requests
import os
import signal
import json

def run_tests():
    print("Starting backend...")
    backend = subprocess.Popen(["python", "-m", "uvicorn", "backend.main:app", "--port", "8001"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    print("Starting Ryu controller...")
    ryu = subprocess.Popen(["ryu-manager", "sdn/controller/controller.py", "sdn/controller/stats_monitor.py"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    time.sleep(5)
    
    # We will simulate the flow_stats_reply with a python script
    
