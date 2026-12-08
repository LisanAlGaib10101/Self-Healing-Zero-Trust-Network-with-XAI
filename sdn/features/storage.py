import csv
import os
import logging
from pathlib import Path
from sdn.features.schema import FlowFeatureRecord

logger = logging.getLogger(__name__)

class CSVStorage:
    """
    Handles local CSV storage for collected FlowFeatureRecords.
    """
    def __init__(self, file_path: str = "data/flow_records.csv"):
        self.file_path = Path(file_path).resolve()
        self._ensure_file_ready()

    def _ensure_file_ready(self):
        """Creates the directory and CSV headers if the file does not exist."""
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        
        write_header = not self.file_path.exists() or self.file_path.stat().st_size == 0

        if not write_header:
            # Appending rows under a header with different columns silently
            # misaligns every field. If the schema changed, move the old file
            # aside and start a new one with the current header.
            try:
                with open(self.file_path, newline='') as f:
                    existing = next(csv.reader(f), [])
            except Exception:
                existing = []
            if existing != FlowFeatureRecord.get_csv_headers():
                import time as _time
                old = self.file_path.with_name(
                    f"{self.file_path.stem}.old-schema-{int(_time.time())}{self.file_path.suffix}")
                self.file_path.rename(old)
                logger.warning(f"[STORAGE] {self.file_path.name} had an older column layout; moved it to {old.name}")
                write_header = True
        
        if write_header:
            try:
                with open(self.file_path, mode='w', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames=FlowFeatureRecord.get_csv_headers())
                    writer.writeheader()
            except Exception as e:
                logger.error(f"[STORAGE] Failed to initialize CSV file: {e}")

    def store_record(self, record: FlowFeatureRecord):
        """Appends a single FlowFeatureRecord to the CSV file."""
        try:
            with open(self.file_path, mode='a', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=FlowFeatureRecord.get_csv_headers())
                writer.writerow(record.to_dict())
        except Exception as e:
            logger.error(f"[STORAGE] Failed to write record: {e}")

    def store_records_batch(self, records: list):
        """Appends a batch of FlowFeatureRecords to the CSV file in a single file operation."""
        if not records:
            return
        try:
            with open(self.file_path, mode='a', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=FlowFeatureRecord.get_csv_headers())
                writer.writerows([r.to_dict() for r in records])
                f.flush()
        except Exception as e:
            logger.error(f"[STORAGE] Failed to write batch records: {e}")
