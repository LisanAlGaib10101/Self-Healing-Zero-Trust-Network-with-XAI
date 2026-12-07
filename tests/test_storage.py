import os
import tempfile
from pathlib import Path
from sdn.features.schema import FlowFeatureRecord
from sdn.features.storage import CSVStorage

def test_csv_storage_writes_flow_id():
    """
    Test that CSVStorage can successfully write a FlowFeatureRecord
    including the computed flow_id property without throwing
    'dict contains fields not in fieldnames'.
    """
    # Create a temporary file
    with tempfile.TemporaryDirectory() as tmpdir:
        csv_path = Path(tmpdir) / "test_flow_records.csv"
        
        # Initialize storage
        storage = CSVStorage(file_path=str(csv_path))
        
        # Create a dummy record
        record = FlowFeatureRecord(
            timestamp=1234567.89,
            dpid=1,
            in_port=2,
            eth_src="00:11:22:33:44:55",
            eth_dst="66:77:88:99:aa:bb",
            ipv4_src="10.0.0.1",
            ipv4_dst="10.0.0.2",
            ip_proto=6,
            tcp_src=1234,
            tcp_dst=80
        )
        
        # Attempt to store record.
        # This will fail with 'fields not in fieldnames' if get_csv_headers doesn't match to_dict()
        storage.store_record(record)
        
        # Verify the file was written to
        assert csv_path.exists()
        
        with open(csv_path, 'r') as f:
            lines = f.readlines()
            
        assert len(lines) == 2, "Expected 1 header line and 1 data line"
        
        # Verify flow_id is in the header
        header = lines[0].strip().split(',')
        assert "flow_id" in header, "flow_id should be in CSV headers"
        
        # Verify the flow_id value is correctly written
        data = lines[1].strip().split(',')
        
        flow_id_idx = header.index("flow_id")
        expected_flow_id = "10.0.0.1:1234->10.0.0.2:80:TCP"
        
        assert data[flow_id_idx] == expected_flow_id, "flow_id value should match the expected string"
