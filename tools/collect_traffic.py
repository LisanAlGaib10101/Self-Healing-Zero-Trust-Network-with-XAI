#!/usr/bin/env python3
"""
tools/collect_traffic.py

Repeatable, labeled traffic generator for the Self-Healing Zero-Trust Network.
Executes benign and attack scenarios sequentially on Mininet hosts, recording
precise ground-truth labels with start/end epoch timestamps into JSON Lines files.

Usage:
    # Print plan without executing:
    python3 tools/collect_traffic.py --dry-list

    # Run collection with Mininet (requires sudo and system python):
    sudo python3 tools/collect_traffic.py --runs 3 --out data/labels --idle-gap 15
"""

from __future__ import annotations

import os
import sys
import time
import json
import shutil
import argparse
import logging
import threading
from pathlib import Path
from typing import Dict, List, Optional, Any, Callable, Tuple

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("collect_traffic")

# Default Mininet topology addressing
H1_IP = "10.0.0.1"
H2_IP = "10.0.0.2"


def is_tool_installed(name: str) -> bool:
    """Check if an executable is present in PATH."""
    return shutil.which(name) is not None


class Scenario:
    def __init__(
        self,
        name: str,
        label: str,  # "benign" or "attack"
        proto: int,  # 6 = TCP, 17 = UDP
        dst_port: Optional[int],
        required_tools: List[str],
        description: str,
        execute_fn: Optional[Callable[[Any, Any], None]] = None,
    ):
        self.name = name
        self.label = label
        self.proto = proto
        self.dst_port = dst_port
        self.required_tools = required_tools
        self.description = description
        self.execute_fn = execute_fn

    def check_tools(self) -> Tuple_Tools:
        for tool in self.required_tools:
            # Special case for port_scan: needs either nmap or hping3
            if "|" in tool:
                alternatives = tool.split("|")
                if not any(is_tool_installed(alt) for alt in alternatives):
                    return False, f"neither {tool} found"
            elif not is_tool_installed(tool):
                return False, tool
        return True, ""


# Type alias helper
Tuple_Tools = tuple[bool, str]


# ----------------------------------------------------------------------
# Scenario Execution Definitions (executed on Mininet host nodes h1, h2)
# ----------------------------------------------------------------------

def run_tcp_small_nc(h1, h2, benign_repeats=3, **kwargs):
    """Small TCP messages via nc, repeated across polls to yield >= 30 flows."""
    h2.cmd("nc -l -k 5001 > /dev/null 2>&1 &")
    time.sleep(1.0)
    for r in range(benign_repeats):
        cmd = (
            f'for i in $(seq 1 12); do '
            f'echo "hello r{r} m$i" | nc -w 1 10.0.0.2 5001 > /dev/null 2>&1; '
            f'sleep 0.25; done'
        )
        h1.cmd(cmd)
    h2.cmd("pkill -f 'nc -l' || true")


def run_tcp_varied_nc(h1, h2, benign_repeats=3, **kwargs):
    """Small TCP messages with varied payloads, repeated to yield >= 30 flows."""
    h2.cmd("nc -l -k 5001 > /dev/null 2>&1 &")
    time.sleep(1.0)
    sizes = [50, 200, 1000, 4000]
    for _ in range(benign_repeats):
        for size in sizes:
            for _ in range(3):
                payload = "X" * size
                h1.cmd(f'echo "{payload}" | nc -w 1 10.0.0.2 5001 > /dev/null 2>&1')
                time.sleep(0.15)
    h2.cmd("pkill -f 'nc -l' || true")


def run_tcp_bulk_iperf3(h1, h2, benign_repeats=3, **kwargs):
    """Bulk TCP traffic via iperf3 across multiple parallel streams."""
    h2.cmd("iperf3 -s -p 5201 > /dev/null 2>&1 &")
    time.sleep(1.0)
    for _ in range(benign_repeats):
        h1.cmd("timeout 15s iperf3 -c 10.0.0.2 -p 5201 -P 4 -t 4 --connect-timeout 3000 > /dev/null 2>&1")
        time.sleep(0.5)
    h2.cmd("pkill -f 'iperf3' || true")


def run_udp_iperf3(h1, h2, benign_repeats=3, **kwargs):
    """Bulk UDP traffic via iperf3 across multiple parallel streams."""
    h2.cmd("iperf3 -s -p 5201 > /dev/null 2>&1 &")
    time.sleep(1.0)
    for _ in range(benign_repeats):
        h1.cmd("timeout 15s iperf3 -u -c 10.0.0.2 -p 5201 -b 2M -P 4 -t 4 --connect-timeout 3000 > /dev/null 2>&1")
        time.sleep(0.5)
    h2.cmd("pkill -f 'iperf3' || true")


def run_udp_small_nc(h1, h2, benign_repeats=3, **kwargs):
    """Small UDP datagrams via nc, repeated to yield >= 30 flows."""
    h2.cmd("nc -u -l -k 5002 > /dev/null 2>&1 &")
    time.sleep(1.0)
    for r in range(benign_repeats):
        cmd = (
            f'for i in $(seq 1 12); do '
            f'echo "udp msg r{r} m$i" | nc -u -w 1 10.0.0.2 5002 > /dev/null 2>&1; '
            f'sleep 0.25; done'
        )
        h1.cmd(cmd)
    h2.cmd("pkill -f 'nc -u -l' || true")


def run_http_curl(h1, h2, benign_repeats=3, **kwargs):
    """HTTP downloads via curl with --max-time, repeated to yield >= 30 flows."""
    web_dir = "/tmp/collect_web"
    os.makedirs(web_dir, exist_ok=True)
    with open(f"{web_dir}/index.html", "w") as f:
        f.write("A" * 500)
    with open(f"{web_dir}/medium.dat", "w") as f:
        f.write("B" * 15000)
    with open(f"{web_dir}/large.dat", "w") as f:
        f.write("C" * 100000)

    h2.cmd(f"cd {web_dir} && python3 -m http.server 8080 > /dev/null 2>&1 &")
    time.sleep(1.5)
    for _ in range(benign_repeats):
        for _ in range(3):
            h1.cmd("curl -s --max-time 10 http://10.0.0.2:8080/index.html > /dev/null 2>&1")
            time.sleep(0.15)
            h1.cmd("curl -s --max-time 10 http://10.0.0.2:8080/medium.dat > /dev/null 2>&1")
            time.sleep(0.15)
            h1.cmd("curl -s --max-time 10 http://10.0.0.2:8080/large.dat > /dev/null 2>&1")
            time.sleep(0.15)
    h2.cmd("pkill -f 'http.server 8080' || true")


def run_tcp_syn_flood_fixed(h1, h2, attack_duration=25.0, **kwargs):
    """Bounded TCP SYN flood with fixed source port at 50 pps."""
    dur = int(attack_duration)
    count = int(dur * 50)
    h1.cmd(f"timeout {dur}s hping3 -k -S -p 80 -c {count} -i u20000 10.0.0.2 > /dev/null 2>&1 || true")


def run_tcp_syn_flood_fixed_varied(h1, h2, **kwargs):
    """Several short fixed-source-port SYN floods at different rates and ports.

    A fixed-port flood is a single OpenFlow flow, so one flood per run gives the
    model only one example. This yields 6 distinct attack flows per run
    (rates 20/50/100 pps, two source ports each, 8 s each).
    """
    plan = [(20, 41001, 80), (20, 41002, 443), (50, 41003, 80),
            (50, 41004, 22), (100, 41005, 80), (100, 41006, 8080)]
    for rate, sport, dport in plan:
        interval_us = int(1_000_000 / rate)
        h1.cmd(f"timeout 8s hping3 -S -k -s {sport} -p {dport} -i u{interval_us} 10.0.0.2 > /dev/null 2>&1 || true")
        time.sleep(1.0)


def run_tcp_syn_flood_random(h1, h2, attack_duration=25.0, random_flood_rate=50, **kwargs):
    """Bounded TCP SYN flood with random source ports (rate-limited <= 1,500 flows)."""
    dur = int(attack_duration)
    rate = int(random_flood_rate)
    count = int(dur * rate)
    interval_us = int(1_000_000 / rate) if rate > 0 else 20000
    h1.cmd(f"timeout {dur}s hping3 -S -p 80 -c {count} -i u{interval_us} 10.0.0.2 > /dev/null 2>&1 || true")


def run_udp_flood(h1, h2, attack_duration=25.0, **kwargs):
    """Bounded UDP flood at 50 pps."""
    dur = int(attack_duration)
    count = int(dur * 50)
    h1.cmd(f"timeout {dur}s hping3 --udp -p 5002 -c {count} -i u20000 10.0.0.2 > /dev/null 2>&1 || true")


def run_port_scan(h1, h2, **kwargs):
    """Bounded SYN port scan across ports 1-80 to yield >= 30 flows."""
    if is_tool_installed("nmap"):
        h1.cmd("timeout 20s nmap -sS -p 1-80 --max-rate 30 10.0.0.2 > /dev/null 2>&1 || true")
    elif is_tool_installed("hping3"):
        h1.cmd("timeout 20s hping3 --scan 1-80 -S 10.0.0.2 > /dev/null 2>&1 || true")


def run_port_scan_varied(h1, h2, **kwargs):
    """Several SYN scans with different rates and port ranges.

    The plain port_scan is one short 80-port burst, which lands in one or two
    polls; a model trained only on that misses slower scans spread over many
    polls. --min-rate pins the rate: without it nmap reads the controller's
    first-packet latency as loss and backs off to a few probes per second.
    Rates stay <= 60 pps so a poll stays under the per-poll flow cap.
    """
    plan = [("1-1000", 30, 15), ("1001-2000", 60, 12), ("1-300", 10, 15),
            ("2001-2600", 20, 12)]
    for ports, rate, dur in plan:
        h1.cmd(f"timeout {dur}s nmap -sS -Pn -n --max-retries 1 --min-rate {rate} --max-rate {rate} "
               f"-p {ports} 10.0.0.2 > /dev/null 2>&1 || true")
        time.sleep(1.0)


def run_tcp_short_conn(h1, h2, **kwargs):
    """About 100 short TCP connections with tiny payloads at varied intervals."""
    h2.cmd("nc -l -k 5003 > /dev/null 2>&1 &")
    time.sleep(1.0)
    cmd = (
        'for i in $(seq 1 100); do '
        'echo "short $i" | nc -w 1 10.0.0.2 5003 > /dev/null 2>&1; '
        'sleep 0.05; done'
    )
    h1.cmd(cmd)
    h2.cmd("pkill -f 'nc -l.*5003' || true")


def run_tcp_parallel_iperf3(h1, h2, **kwargs):
    """Parallel TCP streams via iperf3 (-P 4, 10s)."""
    h2.cmd("iperf3 -s -p 5202 > /dev/null 2>&1 &")
    time.sleep(1.0)
    h1.cmd("timeout 25s iperf3 -c 10.0.0.2 -p 5202 -P 4 -t 10 --connect-timeout 3000 > /dev/null 2>&1")
    h2.cmd("pkill -f 'iperf3.*5202' || true")


def run_http_small_files(h1, h2, benign_repeats=3, **kwargs):
    """curl loops over many small files from python3 http.server, plus a few large ones."""
    web_dir = "/tmp/collect_web_small"
    os.makedirs(web_dir, exist_ok=True)
    for i in range(1, 21):
        with open(f"{web_dir}/f{i}.html", "w") as f:
            f.write(f"Small file {i} " + "X" * 150)
    with open(f"{web_dir}/large1.dat", "w") as f:
        f.write("L1" * 25000)
    with open(f"{web_dir}/large2.dat", "w") as f:
        f.write("L2" * 50000)

    h2.cmd(f"cd {web_dir} && python3 -m http.server 8081 > /dev/null 2>&1 &")
    time.sleep(1.5)
    for _ in range(max(1, benign_repeats)):
        cmd = (
            'for i in $(seq 1 20); do '
            'curl -s --max-time 2 http://10.0.0.2:8081/f$i.html > /dev/null 2>&1; '
            'sleep 0.05; done'
        )
        h1.cmd(cmd)
        h1.cmd("curl -s --max-time 5 http://10.0.0.2:8081/large1.dat > /dev/null 2>&1")
        h1.cmd("curl -s --max-time 5 http://10.0.0.2:8081/large2.dat > /dev/null 2>&1")
    h2.cmd("pkill -f 'http.server 8081' || true")


def run_udp_single_datagram(h1, h2, **kwargs):
    """Single small datagrams to varied ports, 1-5 per second."""
    cmd = (
        'for p in $(seq 6001 6070); do '
        'echo -n "u" | nc -u -w 1 10.0.0.2 $p > /dev/null 2>&1; '
        'sleep 0.25; done'
    )
    h1.cmd(cmd)


def run_udp_iperf3_varied(h1, h2, **kwargs):
    """Varied bitrate UDP transfers via iperf3."""
    h2.cmd("iperf3 -s -p 5203 > /dev/null 2>&1 &")
    time.sleep(1.0)
    bitrates = ["500k", "1M", "2M", "5M"]
    for br in bitrates:
        h1.cmd(f"timeout 15s iperf3 -u -c 10.0.0.2 -p 5203 -b {br} -P 2 -t 3 --connect-timeout 3000 > /dev/null 2>&1")
        time.sleep(0.3)
    h2.cmd("pkill -f 'iperf3.*5203' || true")


KEEPALIVE_CLIENT = """\
import socket, threading, time

def worker():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(("10.0.0.2", 5004))
        for _ in range(5):
            s.sendall(b"ping\\n")
            time.sleep(3.5)
        s.close()
    except Exception:
        pass

threads = [threading.Thread(target=worker) for _ in range(15)]
for t in threads:
    t.start()
for t in threads:
    t.join()
"""


def run_tcp_idle_keepalive(h1, h2, **kwargs):
    """TCP connections kept open ~20s sending a few bytes every 3-5s.

    The client is written to a file and run from there. It used to be passed
    inline to `python3 -c` with embedded newlines, which was a syntax error
    (the scenario always produced 0 rows) and sent a multi-line command to the
    Mininet host shell, which can leave that shell out of step so the next
    scenario's command never returns.
    """
    script = "/tmp/collect_keepalive_client.py"
    with open(script, "w") as f:
        f.write(KEEPALIVE_CLIENT)
    h2.cmd("nc -l -k 5004 > /dev/null 2>&1 &")
    time.sleep(1.0)
    h1.cmd(f"timeout 40s python3 {script} > /dev/null 2>&1")
    h2.cmd("pkill -f 'nc -l.*5004' || true")


def get_all_scenarios() -> List[Scenario]:
    """Returns the ordered list of all collection scenarios."""
    return [
        Scenario(
            name="tcp_small_nc",
            label="benign",
            proto=6,
            dst_port=5001,
            required_tools=["nc"],
            description="20 small TCP messages (nc loop, port 5001)",
            execute_fn=run_tcp_small_nc,
        ),
        Scenario(
            name="tcp_varied_nc",
            label="benign",
            proto=6,
            dst_port=5001,
            required_tools=["nc"],
            description="Varied payload TCP messages (50B-4KB, port 5001)",
            execute_fn=run_tcp_varied_nc,
        ),
        Scenario(
            name="tcp_bulk_iperf3",
            label="benign",
            proto=6,
            dst_port=5201,
            required_tools=["iperf3"],
            description="Bulk TCP transfer via iperf3 (5s)",
            execute_fn=run_tcp_bulk_iperf3,
        ),
        Scenario(
            name="udp_iperf3",
            label="benign",
            proto=17,
            dst_port=5201,
            required_tools=["iperf3"],
            description="Bulk UDP transfer via iperf3 (5M, 5s)",
            execute_fn=run_udp_iperf3,
        ),
        Scenario(
            name="udp_small_nc",
            label="benign",
            proto=17,
            dst_port=5002,
            required_tools=["nc"],
            description="Small UDP datagrams (nc -u loop, port 5002)",
            execute_fn=run_udp_small_nc,
        ),
        Scenario(
            name="http_curl",
            label="benign",
            proto=6,
            dst_port=8080,
            required_tools=["curl", "python3"],
            description="HTTP downloads via curl (port 8080)",
            execute_fn=run_http_curl,
        ),
        Scenario(
            name="tcp_short_conn",
            label="benign",
            proto=6,
            dst_port=5003,
            required_tools=["nc"],
            description="~100 short TCP connections (tiny payloads, port 5003)",
            execute_fn=run_tcp_short_conn,
        ),
        Scenario(
            name="tcp_parallel_iperf3",
            label="benign",
            proto=6,
            dst_port=5202,
            required_tools=["iperf3"],
            description="Parallel TCP streams (iperf3 -P 4, 10s)",
            execute_fn=run_tcp_parallel_iperf3,
        ),
        Scenario(
            name="http_small_files",
            label="benign",
            proto=6,
            dst_port=8081,
            required_tools=["curl", "python3"],
            description="HTTP downloads of many small + large files (port 8081)",
            execute_fn=run_http_small_files,
        ),
        Scenario(
            name="udp_single_datagram",
            label="benign",
            proto=17,
            dst_port=None,
            required_tools=["nc"],
            description="Single UDP datagrams to varied ports (1-5/s)",
            execute_fn=run_udp_single_datagram,
        ),
        Scenario(
            name="udp_iperf3_varied",
            label="benign",
            proto=17,
            dst_port=5203,
            required_tools=["iperf3"],
            description="UDP transfers across varied bitrates (iperf3)",
            execute_fn=run_udp_iperf3_varied,
        ),
        Scenario(
            name="tcp_idle_keepalive",
            label="benign",
            proto=6,
            dst_port=5004,
            required_tools=["nc", "python3"],
            description="TCP keepalive connections open ~20s (port 5004)",
            execute_fn=run_tcp_idle_keepalive,
        ),
        Scenario(
            name="tcp_syn_flood_fixed",
            label="attack",
            proto=6,
            dst_port=80,
            required_tools=["hping3"],
            description="TCP SYN flood with fixed src port (hping3 -k, 300 pkts)",
            execute_fn=run_tcp_syn_flood_fixed,
        ),
        Scenario(
            name="tcp_syn_flood_fixed_varied",
            label="attack",
            proto=6,
            dst_port=None,  # ports 80, 443, 22, 8080
            required_tools=["hping3"],
            description="6 short fixed-src-port SYN floods (20/50/100 pps, varied ports)",
            execute_fn=run_tcp_syn_flood_fixed_varied,
        ),
        Scenario(
            name="tcp_syn_flood_random",
            label="attack",
            proto=6,
            dst_port=80,
            required_tools=["hping3"],
            description="TCP SYN flood with random src ports (hping3, 300 pkts)",
            execute_fn=run_tcp_syn_flood_random,
        ),
        Scenario(
            name="udp_flood",
            label="attack",
            proto=17,
            dst_port=5002,
            required_tools=["hping3"],
            description="UDP packet flood (hping3 --udp, 300 pkts)",
            execute_fn=run_udp_flood,
        ),
        Scenario(
            name="port_scan",
            label="attack",
            proto=6,
            dst_port=None,  # Scans multiple ports
            required_tools=["nmap|hping3"],
            description="TCP port scan ports 1-100 (nmap or hping3)",
            execute_fn=run_port_scan,
        ),
        Scenario(
            name="port_scan_varied",
            label="attack",
            proto=6,
            dst_port=None,  # Scans multiple ports
            required_tools=["nmap"],
            description="4 SYN scans pinned at 10-60 pps over different port ranges (nmap)",
            execute_fn=run_port_scan_varied,
        ),
    ]


class TrafficCollector:
    def __init__(
        self,
        runs: int = 3,
        out_dir: str = "data/labels",
        idle_gap: float = 15.0,
        flow_records_path: str = "data/flow_records.csv",
        scenarios_filter: Optional[str] = None,
        only: str = "all",
        scenario_timeout: float = 120.0,
        attack_duration: float = 25.0,
        random_flood_rate: int = 50,
        benign_repeats: int = 3,
        min_rows: int = 30,
        grace_seconds: float = 10.0,
        clock: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], None] = time.sleep,
    ):
        self.runs = runs
        self.out_dir = Path(out_dir)
        self.idle_gap = idle_gap
        self.flow_records_path = flow_records_path
        self.scenarios_filter = scenarios_filter
        self.only = only or "all"
        self.scenario_timeout = scenario_timeout
        self.attack_duration = attack_duration
        self.random_flood_rate = random_flood_rate
        self.benign_repeats = benign_repeats
        self.min_rows = min_rows
        self.grace_seconds = grace_seconds
        self.clock = clock
        self.sleep_fn = sleep_fn
        self.all_scenarios = get_all_scenarios()

    def filter_scenarios(self) -> List[Scenario]:
        scenarios = self.all_scenarios
        if self.only and self.only.lower() in ("benign", "attack"):
            scenarios = [s for s in scenarios if s.label.lower() == self.only.lower()]
        if not self.scenarios_filter:
            return scenarios
        allowed = {s.strip().lower() for s in self.scenarios_filter.split(",")}
        return [
            s for s in scenarios
            if s.name.lower() in allowed or any(a in s.name.lower() for a in allowed)
        ]

    def print_dry_list(self):
        """Prints the collection plan without executing commands."""
        scenarios = self.filter_scenarios()
        print("\n" + "=" * 76)
        print("COLLECTION PLAN (--dry-list)")
        print("=" * 76)
        print(f"Total Runs: {self.runs}")
        print(f"Output Directory: {self.out_dir}")
        print(f"Idle Gap: {self.idle_gap}s between scenarios")
        print(f"Scenario Timeout: {self.scenario_timeout}s")
        print(f"Attack Duration: {self.attack_duration}s (random flood rate: {self.random_flood_rate} pps)")
        print(f"Benign Repeats: {self.benign_repeats}")
        print(f"Target Hosts: h1 ({H1_IP}) -> h2 ({H2_IP})")
        print("-" * 76)
        print(f"{'Scenario':<24} {'Label':<8} {'Proto':<6} {'Port':<6} {'Status':<10} {'Tools'}")
        print("-" * 76)

        for s in scenarios:
            available, missing_tool = s.check_tools()
            status = "READY" if available else f"SKIP ({missing_tool})"
            port_str = str(s.dst_port) if s.dst_port is not None else ("varied" if s.label == "benign" else "1-80")
            proto_str = "TCP" if s.proto == 6 else "UDP"
            print(f"{s.name:<24} {s.label:<8} {proto_str:<6} {port_str:<6} {status:<10} {','.join(s.required_tools)}")

        print("=" * 76 + "\n")

    def _kill_scenario_processes(self, h1, h2):
        """Kill scenario background processes on Mininet hosts."""
        kill_cmd = (
            "pkill -f 'nc' || true; "
            "pkill -f 'iperf3' || true; "
            "pkill -f 'hping3' || true; "
            "pkill -f 'http.server' || true; "
            "pkill -f 'curl' || true; "
            "pkill -f 'nmap' || true"
        )
        for host in (h1, h2):
            # The timed-out worker thread is still blocked inside host.cmd(), so
            # host.cmd() here would fail its "not waiting" assertion (silently,
            # leaving every later scenario of the run broken). Kill through a
            # separate process instead, then interrupt and drain the host shell
            # so the next scenario can use it.
            if hasattr(host, 'popen'):
                try:
                    host.popen(kill_cmd, shell=True).wait(timeout=10)
                except Exception:
                    pass
            if getattr(host, 'waiting', False):
                self._reset_host_shell(host)
            elif hasattr(host, 'cmd') and not hasattr(host, 'popen'):
                try:
                    host.cmd(kill_cmd)
                except Exception:
                    pass

    @staticmethod
    def _reset_host_shell(host, timeout_s: float = 15.0):
        """Interrupt the host shell and drain it, but never wait forever: an
        unbounded waitOutput() here hung the whole collection when the shell
        did not answer."""
        name = getattr(host, 'name', host)
        try:
            host.sendInt()
            deadline = time.time() + timeout_s
            while getattr(host, 'waiting', False) and time.time() < deadline:
                host.monitor(timeoutms=500)
        except Exception as e:
            logger.warning(f"[COLLECT] Could not reset shell of {name}: {e}")
        if getattr(host, 'waiting', False):
            logger.warning(f"[COLLECT] Shell of {name} did not respond after {timeout_s:.0f}s; "
                           f"marking it free and continuing")
            host.waiting = False

    def compute_and_print_run_yield(self, run_id: int, run_labels: List[Dict[str, Any]]) -> Dict[str, int]:
        """Counts flow_records.csv rows matching each scenario in run_id and prints yield table."""
        csv_file = Path(self.flow_records_path)
        yields = {lbl["scenario"]: 0 for lbl in run_labels}
        if not csv_file.exists():
            logger.warning(f"[YIELD] {csv_file} does not exist yet. Yield counts are 0.")
            return yields

        try:
            from ai.training.build_live_dataset import read_flow_records, match_flow_to_labels
            records = read_flow_records(csv_file)
            for r in records:
                matches = match_flow_to_labels(r, run_labels, grace_seconds=self.grace_seconds)
                if len(matches) == 1:
                    scen = matches[0]["scenario"]
                    if scen in yields:
                        yields[scen] += 1
        except Exception as e:
            logger.warning(f"[YIELD] Error parsing {csv_file} for yield table: {e}")

        print("\n" + "=" * 80)
        print(f"RUN {run_id} YIELD VERIFICATION TABLE (min_rows={self.min_rows}, grace={self.grace_seconds}s)")
        print("=" * 80)
        print(f"{'Scenario':<25} {'Label':<8} {'Status':<12} {'Matched Rows':<14} {'Requirement'}")
        print("-" * 80)

        for lbl in run_labels:
            scen = lbl["scenario"]
            count = yields.get(scen, 0)
            status = lbl.get("status", "completed")
            req_str = "OK" if count >= self.min_rows else f"WARNING (<{self.min_rows})"
            print(f"{scen:<25} {lbl['label']:<8} {status:<12} {count:<14} {req_str}")
            if count < self.min_rows:
                logger.warning(
                    f"[YIELD WARNING] Run {run_id} scenario '{scen}' produced only {count} rows (< {self.min_rows})!"
                )

        print("=" * 80 + "\n")
        return yields

    def run_collection(self, h1, h2):
        """Executes the full collection on provided Mininet host handles."""
        self.out_dir.mkdir(parents=True, exist_ok=True)
        scenarios = self.filter_scenarios()

        logger.info(f"Starting traffic collection: {self.runs} runs, {len(scenarios)} candidate scenarios")

        for run_id in range(1, self.runs + 1):
            run_file = self.out_dir / f"run_{run_id}.jsonl"
            logger.info(f"=== RUN {run_id}/{self.runs} -> Writing labels to {run_file} ===")
            labels: List[Dict[str, Any]] = []

            for s in scenarios:
                available, missing = s.check_tools()
                if not available:
                    logger.warning(f"[COLLECT] SKIPPING scenario '{s.name}': required tool '{missing}' is not installed.")
                    continue

                logger.info(f"[COLLECT] Starting {s.label.upper()} scenario: {s.name} ({s.description})")
                start_epoch = self.clock()
                timed_out = False

                try:
                    if s.execute_fn:
                        worker = threading.Thread(
                            target=s.execute_fn,
                            args=(h1, h2),
                            kwargs={
                                "attack_duration": self.attack_duration,
                                "random_flood_rate": self.random_flood_rate,
                                "benign_repeats": self.benign_repeats,
                            }
                        )
                        worker.daemon = True
                        worker.start()
                        worker.join(timeout=self.scenario_timeout)
                        if worker.is_alive():
                            logger.warning(
                                f"[COLLECT] Scenario '{s.name}' timed out after {self.scenario_timeout}s! Killing processes..."
                            )
                            timed_out = True
                            self._kill_scenario_processes(h1, h2)
                            worker.join(timeout=1.0)
                except Exception as e:
                    logger.error(f"[COLLECT] Error executing scenario {s.name}: {e}")

                end_epoch = self.clock()
                status_str = "timed_out" if timed_out else "completed"
                logger.info(f"[COLLECT] Completed '{s.name}' in {end_epoch - start_epoch:.2f}s (status={status_str})")

                label_entry = {
                    "run_id": run_id,
                    "scenario": s.name,
                    "label": s.label,
                    "src_ip": H1_IP,
                    "dst_ip": H2_IP,
                    "dst_port": s.dst_port,
                    "proto": s.proto,
                    "start_epoch": start_epoch,
                    "end_epoch": end_epoch,
                    "status": status_str,
                }
                labels.append(label_entry)

                # Write incrementally to jsonl
                with open(run_file, "a") as f:
                    f.write(json.dumps(label_entry) + "\n")

                if self.idle_gap > 0:
                    logger.info(f"[COLLECT] Idling for {self.idle_gap}s to allow flow expiration...")
                    self.sleep_fn(self.idle_gap)

            logger.info(f"=== RUN {run_id} complete ({len(labels)} scenarios recorded) ===")
            self.compute_and_print_run_yield(run_id, labels)

        logger.info(f"All {self.runs} runs completed successfully. Labels saved in {self.out_dir}")


def main():
    parser = argparse.ArgumentParser(
        description="Repeatable, labeled traffic generator for Mininet"
    )
    parser.add_argument("--runs", type=int, default=3, help="Number of collection runs (default: 3)")
    parser.add_argument("--out", type=str, default="data/labels", help="Directory for label JSONL files (default: data/labels)")
    parser.add_argument("--idle-gap", type=float, default=15.0, help="Idle gap between scenarios in seconds (default: 15.0)")
    parser.add_argument("--flow-records", type=str, default="data/flow_records.csv", help="Path to flow_records.csv for yield table (default: data/flow_records.csv)")
    parser.add_argument("--scenario-timeout", type=float, default=120.0, help="Per-scenario execution timeout in seconds (default: 120.0)")
    parser.add_argument("--attack-duration", type=float, default=25.0, help="Duration for attack scenarios in seconds (default: 25.0)")
    parser.add_argument("--random-flood-rate", type=int, default=50, help="Packet rate for random-source-port flood in pps (default: 50)")
    parser.add_argument("--benign-repeats", type=int, default=3, help="Number of repetitions for benign scenarios (default: 3)")
    parser.add_argument("--min-rows", type=int, default=30, help="Minimum expected rows per scenario for yield verification (default: 30)")
    parser.add_argument("--grace-seconds", type=float, default=10.0, help="Grace period in seconds for yield table matching (default: 10.0)")
    parser.add_argument("--scenarios", type=str, default=None, help="Comma-separated filter for scenario names")
    parser.add_argument("--only", type=str, choices=["all", "benign", "attack"], default="all", help="Filter scenarios by label: all, benign, or attack (default: all)")
    parser.add_argument("--datapath", choices=["auto", "kernel", "user"], default="auto", help="Open vSwitch datapath (default: auto = kernel if the module is loaded, else user)")
    parser.add_argument("--dry-list", action="store_true", help="Print scenario plan and required tools without running")

    args = parser.parse_args()

    collector = TrafficCollector(
        runs=args.runs,
        out_dir=args.out,
        idle_gap=args.idle_gap,
        flow_records_path=args.flow_records,
        scenarios_filter=args.scenarios,
        only=args.only,
        scenario_timeout=args.scenario_timeout,
        attack_duration=args.attack_duration,
        random_flood_rate=args.random_flood_rate,
        benign_repeats=args.benign_repeats,
        min_rows=args.min_rows,
        grace_seconds=args.grace_seconds,
    )

    if args.dry_list:
        collector.print_dry_list()
        return

    # Check for Mininet and root permissions
    try:
        from mininet.net import Mininet
        from mininet.node import RemoteController
        from sdn.topology.basic_topology import BasicTopology, switch_class, prepare_hosts
    except ImportError as e:
        logger.error(
            f"Cannot import Mininet API ({e}). Ensure you are running with system python: "
            f"'sudo env PYTHONPATH=\"$PWD\" python3 tools/collect_traffic.py'"
        )
        sys.exit(1)

    if os.geteuid() != 0:
        logger.error("Mininet requires root privileges. Please run with sudo: 'sudo env PYTHONPATH=\"$PWD\" python3 tools/collect_traffic.py'")
        sys.exit(1)

    logger.info("Initializing Mininet BasicTopology...")
    topo = BasicTopology()
    controller = RemoteController("c0", ip="127.0.0.1", port=6633)
    net = Mininet(topo=topo, controller=controller, switch=switch_class(args.datapath))

    try:
        logger.info("Starting Mininet network...")
        net.start()
        prepare_hosts(net, args.datapath)
        h1 = net.get("h1")
        h2 = net.get("h2")
        logger.info(f"Network active: h1 ({h1.IP()}), h2 ({h2.IP()}). Allowing controller to discover...")
        time.sleep(3.0)

        collector.run_collection(h1, h2)
    finally:
        logger.info("Stopping Mininet network...")
        net.stop()


if __name__ == "__main__":
    main()
