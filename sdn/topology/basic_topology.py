"""
Mininet Topology for Self-Healing Zero-Trust Network.

Contains 3 hosts (h1, h2, h3) connected to 1 Open vSwitch (s1).
The switch connects to a remote Ryu controller via OpenFlow 1.3.
"""

from mininet.topo import Topo
from mininet.net import Mininet
import argparse
import os
from functools import partial

from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info


class BasicTopology(Topo):
    def build(self):
        # Add hosts
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')

        # Add switch
        s1 = self.addSwitch('s1', protocols='OpenFlow13')

        # Add links
        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)


def ovs_kernel_module_loaded() -> bool:
    return os.path.isdir('/sys/module/openvswitch')


def resolve_datapath(datapath: str = 'auto') -> str:
    if datapath == 'auto':
        return 'kernel' if ovs_kernel_module_loaded() else 'user'
    if datapath not in ('kernel', 'user'):
        raise ValueError(f"datapath must be auto, kernel or user, got {datapath!r}")
    return datapath


def prepare_hosts(net, datapath: str = 'auto') -> None:
    """With the userspace datapath, turn off checksum offload on host interfaces.

    veth interfaces leave TCP/UDP checksums for the hardware to fill in; the
    userspace datapath forwards the packets as-is, so the receiver drops them as
    corrupt. ICMP still works (its checksum is computed in software), which is
    why pingall passes while every TCP/UDP connection silently fails.
    """
    if resolve_datapath(datapath) != 'user':
        return
    for host in net.hosts:
        for intf in host.intfList():
            if intf.name != 'lo':
                host.cmd(f'ethtool -K {intf.name} tx off rx off >/dev/null 2>&1')
    info('*** Userspace datapath: checksum offload disabled on host interfaces\n')


def switch_class(datapath: str = 'auto'):
    """Open vSwitch class for the requested datapath.

    'kernel' needs the openvswitch kernel module (not present in some WSL2
    kernels); 'user' runs the datapath in ovs-vswitchd (slower, works anywhere);
    'auto' picks kernel when the module is loaded, else user.
    """
    datapath = resolve_datapath(datapath)
    info(f'*** Open vSwitch datapath: {datapath}\n')
    return partial(OVSSwitch, datapath=datapath, protocols='OpenFlow13')


def run_topology(datapath: str = 'auto'):
    setLogLevel('info')
    
    info('*** Creating network\n')
    topo = BasicTopology()
    
    info('*** Adding controller\n')
    controller = RemoteController('c0', ip='127.0.0.1', port=6633)
    
    net = Mininet(topo=topo, controller=controller, switch=switch_class(datapath))
    
    info('*** Starting network\n')
    net.start()
    prepare_hosts(net, datapath)
    
    info('*** Running CLI\n')
    CLI(net)
    
    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description='3-host, 1-switch Mininet topology')
    ap.add_argument('--datapath', choices=['auto', 'kernel', 'user'], default='auto',
                    help='Open vSwitch datapath (default: auto = kernel if the module is loaded, else user)')
    run_topology(ap.parse_args().datapath)
