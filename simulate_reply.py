import asyncio
from unittest.mock import MagicMock
from sdn.controller.stats_monitor import StatsMonitor

class _MockMatch(dict):
    def get(self, k, default=None):
        return super().get(k, default)

class _MockStat:
    def __init__(self, match_dict, packet_count, byte_count, duration_sec):
        self.match = _MockMatch(match_dict)
        self.packet_count = packet_count
        self.byte_count = byte_count
        self.duration_sec = duration_sec
        self.duration_nsec = 0
        self.priority = 1

class _MockMsg:
    def __init__(self, body):
        self.body = body
        self.datapath = MagicMock()
        self.datapath.id = 1

class _MockEvent:
    def __init__(self, body):
        self.msg = _MockMsg(body)

def main():
    app = MagicMock()
    mon = StatsMonitor(app, interval=5)
    
    # Send a UDP stat with 0 packets (simulating the first poll after PacketIn)
    udp_stat = _MockStat(
        {'in_port': 1, 'eth_src': '00:01', 'eth_dst': '00:02', 'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2', 'ip_proto': 17, 'udp_src': 5000, 'udp_dst': 5002},
        packet_count=0,
        byte_count=0,
        duration_sec=2
    )
    
    # 1. First poll
    ev = _MockEvent([udp_stat])
    
    print("--- FIRST POLL ---")
    mon.handle_flow_stats_reply(ev)
    
    # Print the features dispatched
    if hasattr(mon, 'event_dispatcher'):
        for call in mon.event_dispatcher.dispatch.call_args_list:
            print("Dispatched:", call.args)

main()
