import time
from sdn.features.schema import FlowFeatureRecord

class FeatureExtractor:
    """
    Extracts FlowFeatureRecords from OpenFlow statistics replies.
    """
    
    @staticmethod
    def extract_features(datapath_id: int, stat, extra_packets: int = 0, extra_bytes: int = 0) -> FlowFeatureRecord:
        """
        Convert an OFPFlowStats object into a FlowFeatureRecord.

        extra_packets / extra_bytes account for traffic the switch forwarded
        via the controller (PacketIn -> PacketOut) before the flow entry
        existed. OpenFlow counters never include that packet, so a flow whose
        only traffic was that packet (e.g. a single UDP datagram from a fresh
        source port) would otherwise appear to carry 0 packets.
        """
        match = stat.match
        
        in_port = match.get('in_port', 0)
        eth_src = match.get('eth_src', '00:00:00:00:00:00')
        eth_dst = match.get('eth_dst', '00:00:00:00:00:00')
        
        ipv4_src = match.get('ipv4_src')
        ipv4_dst = match.get('ipv4_dst')
        ip_proto = match.get('ip_proto')
        
        tcp_src = match.get('tcp_src')
        tcp_dst = match.get('tcp_dst')
        udp_src = match.get('udp_src')
        udp_dst = match.get('udp_dst')
        
        duration_sec = stat.duration_sec + (stat.duration_nsec / 1e9)
        packet_count = stat.packet_count + int(extra_packets or 0)
        byte_count = stat.byte_count + int(extra_bytes or 0)
        
        # Derived features
        # Prevent division by zero
        safe_duration = duration_sec if duration_sec > 0 else 1.0
        safe_packets = packet_count if packet_count > 0 else 1
        
        packet_rate = packet_count / safe_duration
        byte_rate = byte_count / safe_duration
        avg_packet_size = byte_count / safe_packets
        
        return FlowFeatureRecord(
            timestamp=time.time(),
            dpid=datapath_id,
            in_port=in_port,
            eth_src=eth_src,
            eth_dst=eth_dst,
            ipv4_src=ipv4_src,
            ipv4_dst=ipv4_dst,
            ip_proto=ip_proto,
            tcp_src=tcp_src,
            tcp_dst=tcp_dst,
            udp_src=udp_src,
            udp_dst=udp_dst,
            duration_sec=duration_sec,
            packet_count=packet_count,
            byte_count=byte_count,
            packet_rate=packet_rate,
            byte_rate=byte_rate,
            avg_packet_size=avg_packet_size
        )

    @staticmethod
    def extract_features_from_delta(
        datapath_id: int,
        stat,
        delta_packets: int,
        delta_bytes: int,
        delta_duration: float,
    ) -> FlowFeatureRecord:
        """
        Convert an OFPFlowStats object into a FlowFeatureRecord using
        **delta** values (activity since the last polling cycle) instead
        of the cumulative OpenFlow counters.

        The match fields (MACs, IPs, ports) are still read from the stat
        object, but packet_count, byte_count, and duration_sec come from
        the deltas supplied by StatsMonitor.
        """
        match = stat.match

        in_port = match.get('in_port', 0)
        eth_src = match.get('eth_src', '00:00:00:00:00:00')
        eth_dst = match.get('eth_dst', '00:00:00:00:00:00')

        ipv4_src = match.get('ipv4_src')
        ipv4_dst = match.get('ipv4_dst')
        ip_proto = match.get('ip_proto')

        tcp_src = match.get('tcp_src')
        tcp_dst = match.get('tcp_dst')
        udp_src = match.get('udp_src')
        udp_dst = match.get('udp_dst')

        # Derived features from deltas
        safe_duration = delta_duration if delta_duration > 0 else 1.0
        safe_packets = delta_packets if delta_packets > 0 else 1

        packet_rate = delta_packets / safe_duration
        byte_rate = delta_bytes / safe_duration
        avg_packet_size = delta_bytes / safe_packets

        return FlowFeatureRecord(
            timestamp=time.time(),
            dpid=datapath_id,
            in_port=in_port,
            eth_src=eth_src,
            eth_dst=eth_dst,
            ipv4_src=ipv4_src,
            ipv4_dst=ipv4_dst,
            ip_proto=ip_proto,
            tcp_src=tcp_src,
            tcp_dst=tcp_dst,
            udp_src=udp_src,
            udp_dst=udp_dst,
            duration_sec=delta_duration,
            packet_count=delta_packets,
            byte_count=delta_bytes,
            packet_rate=packet_rate,
            byte_rate=byte_rate,
            avg_packet_size=avg_packet_size
        )
