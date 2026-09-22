import json
import urllib.request
try:
    resp = urllib.request.urlopen('http://127.0.0.1:8000/api/flows')
    data = json.loads(resp.read())
    print(f"Flows: {len(data)}")
    resp = urllib.request.urlopen('http://127.0.0.1:8000/api/events')
    data = json.loads(resp.read())
    print(f"Events: {len(data)}")
except Exception as e:
    print(e)
