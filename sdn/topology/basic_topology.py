"""
Mininet Topology for Self-Healing Zero-Trust Network.

Contains 3 hosts (h1, h2, h3) connected to 1 Open vSwitch (s1).
The switch connects to a remote Ryu controller via OpenFlow 1.3.
"""

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info


class BasicTopology(Topo):
    def build(self):
        # Add hosts
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip='10.0.0.3/24', mac='00:00:00:00:00:03')

        # Add switch
        s1 = self.addSwitch('s1', cls=OVSKernelSwitch, protocols='OpenFlow13')

        # Add links
        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)


def run_topology():
    setLogLevel('info')
    
    info('*** Creating network\n')
    topo = BasicTopology()
    
    info('*** Adding controller\n')
    controller = RemoteController('c0', ip='127.0.0.1', port=6633)
    
    net = Mininet(topo=topo, controller=controller, switch=OVSKernelSwitch)
    
    info('*** Starting network\n')
    net.start()
    
    info('*** Running CLI\n')
    CLI(net)
    
    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    run_topology()
