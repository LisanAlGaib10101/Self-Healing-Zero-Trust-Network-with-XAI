import time
from sdn.features.schema import FlowFeatureRecord

class FeatureExtractor:
    """
    Extracts FlowFeatureRecords from OpenFlow statistics replies.
    """
    
    @staticmethod
    def extract_features(datapath_id: int, stat) -> FlowFeatureRecord:
        """
        Convert an OFPFlowStats object into a FlowFeatureRecord.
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
        packet_count = stat.packet_count
        byte_count = stat.byte_count
        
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
