#!/usr/bin/env python3
"""
ai/training/build_live_dataset.py

Constructs a labeled dataset from controller flow records (data/flow_records.csv)
and runner label files (data/labels/run_*.jsonl).

Rules:
1. Exact join on time window + src/dst IP + dst port.
2. Dropped and ambiguous records are counted and reported (never guessed).
3. Exclude ICMP and non-TCP/UDP.
4. Keep the 7 model features in canonical units (Flow Duration in microseconds).
5. Split by RUN (hold out the last run of each scenario as test, earlier as train).
6. Raises ValueError if < 2 runs are found.
"""

from __future__ import annotations

import os
import sys
import csv
import json
import argparse
import logging
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from collections import defaultdict

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("build_live_dataset")

MODEL_FEATURE_NAMES = [
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "TotLen Fwd Pkts",
    "Flow Byts/s",
    "Flow Pkts/s",
    "Fwd Pkt Len Mean",
]
# Per-source context features (present in flow records written by the current
# controller; 0 for records collected before they existed).
HOST_FEATURE_NAMES = ["Src Flow Count", "Src Dst Port Count", "Is Reply"]

OUTPUT_COLUMNS = MODEL_FEATURE_NAMES + HOST_FEATURE_NAMES + [
    "sample_weight",
    "direction",
    "label",
    "scenario",
    "run_id",
    "flow_id",
    "timestamp",
    "split",
]


def load_labels(
    labels_dirs: Union[Path, str, List[Union[Path, str]]]
) -> List[Dict[str, Any]]:
    """
    Loads all label entries from JSON lines files across one or more labels directories.
    If multiple directories are provided, prefixes run_ids with the directory name to prevent collisions.
    Returns list of all label dicts.
    """
    if isinstance(labels_dirs, (str, Path)):
        s = str(labels_dirs)
        if "," in s:
            dirs_list = [Path(p.strip()) for p in s.split(",") if p.strip()]
        else:
            dirs_list = [Path(labels_dirs)]
    else:
        dirs_list = []
        for d in labels_dirs:
            s = str(d)
            if "," in s:
                dirs_list.extend([Path(p.strip()) for p in s.split(",") if p.strip()])
            else:
                dirs_list.append(Path(d))

    all_labels: List[Dict[str, Any]] = []
    multi_dir = len(dirs_list) > 1

    for d in dirs_list:
        dir_name = d.name
        dir_labels: List[Dict[str, Any]] = []
        if not d.exists():
            continue

        jsonl_files = sorted(d.glob("*.jsonl"))
        if not jsonl_files:
            jsonl_files = sorted(d.glob("*.json"))

        for path in jsonl_files:
            try:
                with open(path, "r") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        entry = json.loads(line)
                        if multi_dir:
                            entry["run_id"] = f"{dir_name}_{entry['run_id']}"
                        entry["_dir"] = dir_name
                        dir_labels.append(entry)
            except Exception as e:
                logger.warning(f"Error reading labels file {path}: {e}")

        all_labels.extend(dir_labels)

    return all_labels


def parse_flow_record_row(row: Dict[str, str], header_len: int) -> Optional[Dict[str, Any]]:
    """Parses a row from flow_records.csv into typed fields."""
    try:
        ts = float(row.get("timestamp", 0.0))
        ipv4_src = row.get("ipv4_src") or None
        ipv4_dst = row.get("ipv4_dst") or None
        
        proto_str = row.get("ip_proto")
        ip_proto = int(proto_str) if proto_str and proto_str.strip() else None

        tcp_dst_str = row.get("tcp_dst")
        tcp_dst = int(tcp_dst_str) if tcp_dst_str and tcp_dst_str.strip() else None

        udp_dst_str = row.get("udp_dst")
        udp_dst = int(udp_dst_str) if udp_dst_str and udp_dst_str.strip() else None

        tcp_src_str = row.get("tcp_src")
        tcp_src = int(tcp_src_str) if tcp_src_str and tcp_src_str.strip() else None

        udp_src_str = row.get("udp_src")
        udp_src = int(udp_src_str) if udp_src_str and udp_src_str.strip() else None

        dur = float(row.get("duration_sec", 0.0))
        pkts = float(row.get("packet_count", 0.0))
        bytes_cnt = float(row.get("byte_count", 0.0))
        pkt_rate = float(row.get("packet_rate", 0.0))
        byte_rate = float(row.get("byte_rate", 0.0))
        avg_pkt_size = float(row.get("avg_packet_size", 0.0))
        src_flow_count = float(row.get("src_flow_count") or 0.0)
        src_dst_port_count = float(row.get("src_dst_port_count") or 0.0)
        is_reply = float(row.get("is_reply") or 0.0)

        flow_id = row.get("flow_id")
        if not flow_id:
            src_str = ipv4_src or row.get("eth_src", "0")
            dst_str = ipv4_dst or row.get("eth_dst", "0")
            if ip_proto == 6:
                flow_id = f"{src_str}:{tcp_src or 0}->{dst_str}:{tcp_dst or 0}:TCP"
            elif ip_proto == 17:
                flow_id = f"{src_str}:{udp_src or 0}->{dst_str}:{udp_dst or 0}:UDP"
            else:
                flow_id = f"{src_str}->{dst_str}:{ip_proto}"

        return {
            "timestamp": ts,
            "ipv4_src": ipv4_src,
            "ipv4_dst": ipv4_dst,
            "ip_proto": ip_proto,
            "tcp_src": tcp_src,
            "tcp_dst": tcp_dst,
            "udp_src": udp_src,
            "udp_dst": udp_dst,
            "duration_sec": dur,
            "packet_count": pkts,
            "byte_count": bytes_cnt,
            "packet_rate": pkt_rate,
            "byte_rate": byte_rate,
            "avg_packet_size": avg_pkt_size,
            "src_flow_count": src_flow_count,
            "src_dst_port_count": src_dst_port_count,
            "is_reply": is_reply,
            "flow_id": flow_id,
        }
    except Exception:
        return None


def read_flow_records(csv_path: Path) -> List[Dict[str, Any]]:
    """Reads all flow records from CSV file, robust to varying column widths."""
    records: List[Dict[str, Any]] = []
    if not csv_path.exists():
        logger.error(f"Flow records file does not exist: {csv_path}")
        return records

    with open(csv_path, "r", newline="") as f:
        reader = csv.reader(f)
        try:
            first_row = next(reader)
        except StopIteration:
            return records

        # Base header without MODEL_FEATURE_NAMES
        base_headers = [
            "timestamp", "dpid", "in_port", "eth_src", "eth_dst",
            "ipv4_src", "ipv4_dst", "ip_proto", "tcp_src", "tcp_dst",
            "udp_src", "udp_dst", "duration_sec", "packet_count",
            "byte_count", "packet_rate", "byte_rate", "avg_packet_size"
        ]

        # Determine header format
        has_named_header = "timestamp" in first_row
        if has_named_header:
            file_header = first_row
        else:
            # File started immediately with data
            file_header = base_headers
            # Rewind
            f.seek(0)
            reader = csv.reader(f)

        for row in reader:
            if not row or not any(row):
                continue
            # If a row happens to be another header row appended later
            if row[0] == "timestamp":
                continue

            # Files written by the current controller have a correct named
            # header (with src_flow_count etc.); read those by column name.
            if has_named_header and "src_flow_count" in file_header:
                parsed = parse_flow_record_row(dict(zip(file_header, row)), len(row))
                if parsed is not None:
                    records.append(parsed)
                continue

            # Map row to dictionary
            row_dict: Dict[str, str] = {}
            if len(row) <= 18:
                for idx, col in enumerate(row):
                    if idx < len(base_headers):
                        row_dict[base_headers[idx]] = col
            else:
                # 19 or 20 column format (includes flow_id at end)
                for idx, col in enumerate(row):
                    if idx < len(base_headers):
                        row_dict[base_headers[idx]] = col
                # The last item is usually flow_id
                if len(row) >= 19:
                    row_dict["flow_id"] = row[-1]

            parsed = parse_flow_record_row(row_dict, len(row))
            if parsed is not None:
                records.append(parsed)

    return records


def match_flow_to_labels(
    record: Dict[str, Any], labels: List[Dict[str, Any]], grace_seconds: float = 10.0
) -> List[Dict[str, Any]]:
    """Finds all label entries matching a flow record, applying grace_seconds after end_epoch."""
    matches = []
    r_ts = record["timestamp"]
    r_src = record["ipv4_src"]
    r_dst = record["ipv4_dst"]
    r_proto = record["ip_proto"]
    r_dst_port = record["tcp_dst"] if r_proto == 6 else record["udp_dst"]

    for lbl in labels:
        if not (lbl["start_epoch"] <= r_ts <= lbl["end_epoch"] + grace_seconds):
            continue
        if lbl["src_ip"] != r_src or lbl["dst_ip"] != r_dst:
            continue
        if lbl["proto"] != r_proto:
            continue

        lbl_port = lbl.get("dst_port")
        # If dst_port is specified, must match; if None (port scan), matches any port
        if lbl_port is not None and lbl_port != 0:
            if lbl_port != r_dst_port:
                continue

        matches.append(lbl)

    return matches


def match_reply_to_labels(
    record: Dict[str, Any], labels: List[Dict[str, Any]], grace_seconds: float = 10.0
) -> List[Dict[str, Any]]:
    """Label entries for which this record is the REVERSE direction (dst -> src).

    These are the victim's/server's replies (SYN-ACKs, RSTs, HTTP responses).
    The live controller scores them too, so the model must see them. They are
    always benign: the replying host is not the one attacking.
    """
    matches = []
    r_ts = record["timestamp"]
    r_proto = record["ip_proto"]
    r_src_port = record["tcp_src"] if r_proto == 6 else record["udp_src"]
    for lbl in labels:
        if not (lbl["start_epoch"] <= r_ts <= lbl["end_epoch"] + grace_seconds):
            continue
        if lbl["src_ip"] != record["ipv4_dst"] or lbl["dst_ip"] != record["ipv4_src"]:
            continue
        if lbl["proto"] != r_proto:
            continue
        lbl_port = lbl.get("dst_port")
        if lbl_port is not None and lbl_port != 0 and lbl_port != r_src_port:
            continue
        matches.append(lbl)
    return matches


def build_live_dataset(
    flow_records_path: str = "data/flow_records.csv",
    labels_dir_path: Union[str, Path, List[Union[str, Path]]] = "data/labels",
    output_path: str = "data/live_dataset.csv",
    grace_seconds: float = 10.0,
    min_rows: int = 30,
    max_rows_per_scenario_run: Optional[int] = None,
    include_replies: bool = True,
) -> Dict[str, Any]:
    """
    Main pipeline to join flow records with labels, assign train/test splits,
    and write the live dataset CSV.
    """
    flow_path = Path(flow_records_path)
    out_file = Path(output_path)

    # 1. Load labels
    labels = load_labels(labels_dir_path)
    if not labels:
        raise ValueError(f"No labels found in directory: {labels_dir_path}")

    # Determine unique runs and per-directory runs
    dir_to_runs: Dict[str, Set[Any]] = defaultdict(set)
    for lbl in labels:
        dir_to_runs[lbl.get("_dir", "default")].add(lbl["run_id"])

    unique_runs = sorted(list({lbl["run_id"] for lbl in labels}), key=str)
    if len(unique_runs) < 2:
        raise ValueError(
            f"At least 2 runs are required to build train/test splits, found {len(unique_runs)}: {unique_runs}"
        )

    # For each directory, the highest run is assigned to test, earlier runs to train
    test_runs: Set[Any] = set()
    train_runs: Set[Any] = set()
    for d, d_runs in dir_to_runs.items():
        sorted_d_runs = sorted(list(d_runs), key=str)
        if len(sorted_d_runs) >= 2:
            test_runs.add(sorted_d_runs[-1])
            train_runs.update(sorted_d_runs[:-1])
        else:
            train_runs.update(sorted_d_runs)

    if not test_runs:
        test_runs.add(unique_runs[-1])
        train_runs = set(unique_runs[:-1])

    logger.info(
        f"Loaded {len(labels)} label entries across runs {unique_runs} "
        f"(train runs={sorted(list(train_runs), key=str)}, test runs={sorted(list(test_runs), key=str)}, "
        f"grace={grace_seconds}s, min_rows={min_rows}, max_rows_per_scenario_run={max_rows_per_scenario_run})"
    )

    # 2. Read flow records
    records = read_flow_records(flow_path)
    logger.info(f"Loaded {len(records)} raw flow records from {flow_path}")

    # 3. Counters for reporting
    total_records = len(records)
    dropped_non_ipv4 = 0
    excluded_icmp_or_other = 0
    dropped_no_window = 0
    dropped_ambiguous = 0

    matched_rows: List[Dict[str, Any]] = []

    # Per run and per scenario tracking: (run_id, scenario) -> dict
    run_scen_stats: Dict[Tuple[Any, str], Dict[str, Any]] = {}
    for lbl in labels:
        key = (lbl["run_id"], lbl["scenario"])
        if key not in run_scen_stats:
            run_scen_stats[key] = {
                "run_id": lbl["run_id"],
                "scenario": lbl["scenario"],
                "label": lbl["label"],
                "matched": 0,
                "ambiguous": 0,
                "dropped": 0,
            }

    run_scen_kept: Dict[Tuple[Any, str], int] = defaultdict(int)

    for r in records:
        r_ts = r["timestamp"]

        # Check if timestamp falls in any label window (+ grace)
        in_any_window = any(
            (lbl["start_epoch"] <= r_ts <= lbl["end_epoch"] + grace_seconds)
            for lbl in labels
        )

        if not r["ipv4_src"] or not r["ipv4_dst"]:
            dropped_non_ipv4 += 1
            if in_any_window:
                for lbl in labels:
                    if lbl["start_epoch"] <= r_ts <= lbl["end_epoch"] + grace_seconds:
                        run_scen_stats[(lbl["run_id"], lbl["scenario"])]["dropped"] += 1
            continue

        if r["ip_proto"] not in (6, 17):
            excluded_icmp_or_other += 1
            if in_any_window:
                for lbl in labels:
                    if lbl["start_epoch"] <= r_ts <= lbl["end_epoch"] + grace_seconds:
                        run_scen_stats[(lbl["run_id"], lbl["scenario"])]["dropped"] += 1
            continue

        matches = match_flow_to_labels(r, labels, grace_seconds=grace_seconds)
        direction = "forward"
        if len(matches) == 0 and include_replies:
            reply_matches = match_reply_to_labels(r, labels, grace_seconds=grace_seconds)
            if reply_matches:
                matches = reply_matches
                direction = "reply"
        if len(matches) == 0:
            dropped_no_window += 1
            if in_any_window:
                for lbl in labels:
                    if lbl["start_epoch"] <= r_ts <= lbl["end_epoch"] + grace_seconds:
                        run_scen_stats[(lbl["run_id"], lbl["scenario"])]["dropped"] += 1
        elif len(matches) > 1:
            dropped_ambiguous += 1
            for m in matches:
                run_scen_stats[(m["run_id"], m["scenario"])]["ambiguous"] += 1
        else:
            lbl = matches[0]
            key = (lbl["run_id"], lbl["scenario"])
            run_scen_stats[key]["matched"] += 1

            if max_rows_per_scenario_run is not None:
                if run_scen_kept[key] >= max_rows_per_scenario_run:
                    continue

            run_scen_kept[key] += 1

            # Convert Flow Duration from seconds to microseconds
            duration_us = r["duration_sec"] * 1_000_000.0

            numeric_label = 1 if (lbl["label"] == "attack" and direction == "forward") else 0
            row = {
                "Protocol": float(r["ip_proto"]),
                "Flow Duration": float(duration_us),
                "Tot Fwd Pkts": float(r["packet_count"]),
                "TotLen Fwd Pkts": float(r["byte_count"]),
                "Flow Byts/s": float(r["byte_rate"]),
                "Flow Pkts/s": float(r["packet_rate"]),
                "Fwd Pkt Len Mean": float(r["avg_packet_size"]),
                "Src Flow Count": float(r.get("src_flow_count", 0.0)),
                "Src Dst Port Count": float(r.get("src_dst_port_count", 0.0)),
                "Is Reply": float(r.get("is_reply", 0.0)),
                "sample_weight": 1.0,
                "direction": direction,
                "label": numeric_label,
                "scenario": lbl["scenario"] if direction == "forward" else f"{lbl['scenario']}_reply",
                "run_id": lbl["run_id"],
                "flow_id": r["flow_id"],
                "timestamp": r["timestamp"],
            }
            matched_rows.append(row)

    logger.info(
        f"Matching summary: Total={total_records} | Kept={len(matched_rows)} | "
        f"No-Window={dropped_no_window} | Ambiguous={dropped_ambiguous} | "
        f"Non-IPv4={dropped_non_ipv4} | Non-TCP/UDP={excluded_icmp_or_other}"
    )

    # Validate that attack rows were matched at all
    total_attack_rows = sum(1 for r in matched_rows if r["label"] == 1)
    if total_attack_rows == 0:
        err_msg = (
            "No attack rows matched at all across any scenario! "
            "Dataset cannot be built without attack data."
        )
        logger.error(err_msg)
        raise ValueError(err_msg)

    # 4. Assign Split by Run
    for row in matched_rows:
        row["split"] = "test" if row["run_id"] in test_runs else "train"

    # The controller writes a new cumulative snapshot of every active flow on
    # every poll, so a long flow (a flood, an iperf3 transfer) appears many
    # times. Weight each row 1/n so every FLOW counts once in training.
    snapshots: Dict[Tuple[Any, str], int] = defaultdict(int)
    for row in matched_rows:
        snapshots[(row["run_id"], row["flow_id"])] += 1
    for row in matched_rows:
        row["sample_weight"] = 1.0 / snapshots[(row["run_id"], row["flow_id"])]

    # Validate that the train split contains attack rows
    train_attack_rows = sum(1 for r in matched_rows if r["split"] == "train" and r["label"] == 1)
    if train_attack_rows == 0:
        err_msg = (
            f"Train split (runs {sorted(list(train_runs), key=str)}) contains 0 attack rows! "
            f"Refusing to produce an unbalanced split with no training attacks."
        )
        logger.error(err_msg)
        raise ValueError(err_msg)

    # Check for min_rows warnings
    for key, stat in sorted(run_scen_stats.items(), key=lambda x: (str(x[0][0]), str(x[0][1]))):
        if stat["matched"] < min_rows:
            logger.warning(
                f"[MIN-ROWS WARNING] Run {stat['run_id']} scenario '{stat['scenario']}' "
                f"matched only {stat['matched']} rows (< {min_rows})"
            )

    # 5. Write output CSV
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        for row in matched_rows:
            writer.writerow(row)

    logger.info(f"Saved {len(matched_rows)} labeled rows to {out_file}")

    # 6. Generate statistics tables
    table_stats = print_dataset_summary(
        matched_rows,
        total_records,
        dropped_no_window,
        dropped_ambiguous,
        dropped_non_ipv4,
        excluded_icmp_or_other,
        run_scen_stats,
        min_rows,
        max_rows_per_scenario_run,
    )

    return {
        "total_records": total_records,
        "kept_records": len(matched_rows),
        "benign_rows": sum(1 for r in matched_rows if r["label"] == 0),
        "attack_rows": sum(1 for r in matched_rows if r["label"] == 1),
        "dropped_no_window": dropped_no_window,
        "dropped_ambiguous": dropped_ambiguous,
        "dropped_non_ipv4": dropped_non_ipv4,
        "excluded_icmp_or_other_proto": excluded_icmp_or_other,
        "train_attack_rows": train_attack_rows,
        "table": table_stats,
        "run_scen_stats": run_scen_stats,
    }


def print_dataset_summary(
    rows: List[Dict[str, Any]],
    total: int,
    no_win: int,
    ambig: int,
    non_ip: int,
    non_tcp_udp: int,
    run_scen_stats: Dict[Tuple[Any, str], Dict[str, Any]],
    min_rows: int,
    max_rows_per_scenario_run: Optional[int] = None,
) -> Dict[str, Any]:
    """Prints a clear terminal summary table of dataset composition."""
    stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
        "label": "", "total": 0, "train": 0, "test": 0, "runs": set()
    })

    for r in rows:
        scen = r["scenario"]
        stats[scen]["label"] = "attack" if r["label"] == 1 else "benign"
        stats[scen]["total"] += 1
        stats[scen]["runs"].add(r["run_id"])
        if r["split"] == "train":
            stats[scen]["train"] += 1
        else:
            stats[scen]["test"] += 1

    benign_count = sum(1 for r in rows if r["label"] == 0)
    attack_count = sum(1 for r in rows if r["label"] == 1)
    cap_str = str(max_rows_per_scenario_run) if max_rows_per_scenario_run is not None else "None (no cap)"
    ratio_str = f"{attack_count / benign_count:.1f}:1" if benign_count > 0 else "N/A"

    print("\n" + "=" * 90)
    print("LIVE DATASET GENERATION SUMMARY")
    print("=" * 90)
    print(f"Total raw flow records:        {total:>8}")
    print(f"Dropped (non-IPv4):            {non_ip:>8}")
    print(f"Excluded (ICMP / non-TCP/UDP): {non_tcp_udp:>8}")
    print(f"Dropped (no matching window):  {no_win:>8}")
    print(f"Dropped (ambiguous windows):   {ambig:>8}")
    print(f"Total matched & retained:      {len(rows):>8}")
    print(f"Scenario-run row cap:          {cap_str:>8}")
    print(f"Benign rows retained:          {benign_count:>8}")
    print(f"Attack rows retained:          {attack_count:>8}")
    print(f"Class ratio (attack:benign):   {ratio_str:>8}")
    print("-" * 90)
    print("PER-RUN & PER-SCENARIO YIELD BREAKDOWN")
    print(f"{'Run':<15} {'Scenario':<25} {'Label':<8} {'Matched':<9} {'Ambiguous':<11} {'Dropped':<9} {'Status'}")
    print("-" * 90)

    for (run_id, scen), s in sorted(run_scen_stats.items(), key=lambda x: (str(x[0][0]), str(x[0][1]))):
        status = "OK" if s["matched"] >= min_rows else f"WARN (<{min_rows})"
        print(
            f"{str(run_id):<15} {scen:<25} {s['label']:<8} "
            f"{s['matched']:<9} {s['ambiguous']:<11} {s['dropped']:<9} {status}"
        )

    print("-" * 90)
    print("OVERALL SCENARIO SPLIT SUMMARY")
    print(f"{'Scenario':<25} {'Label':<8} {'Runs':<15} {'Total':<8} {'Train':<8} {'Test':<8}")
    print("-" * 90)

    for scen, s in sorted(stats.items()):
        runs_str = ",".join(str(r) for r in sorted(s["runs"], key=str))
        print(
            f"{scen:<25} {s['label']:<8} {runs_str:<15} "
            f"{s['total']:<8} {s['train']:<8} {s['test']:<8}"
        )

    print("=" * 90 + "\n")
    return stats


def main():
    parser = argparse.ArgumentParser(
        description="Build labeled dataset from flow records and runner labels."
    )
    parser.add_argument(
        "--flow-records",
        type=str,
        default="data/flow_records.csv",
        help="Path to data/flow_records.csv",
    )
    parser.add_argument(
        "--labels-dir",
        type=str,
        nargs="+",
        default=["data/labels"],
        help="Path(s) to directory containing run_*.jsonl files",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="data/live_dataset.csv",
        help="Path to output dataset CSV file",
    )
    parser.add_argument(
        "--grace-seconds",
        type=float,
        default=10.0,
        help="Grace period in seconds applied after end_epoch (default: 10.0)",
    )
    parser.add_argument(
        "--min-rows",
        type=int,
        default=30,
        help="Minimum required matched rows per scenario/run before warning (default: 30)",
    )
    parser.add_argument(
        "--max-rows-per-scenario-run",
        type=int,
        default=None,
        help="Maximum rows to retain per scenario per run (default: no cap)",
    )
    parser.add_argument(
        "--no-replies",
        action="store_true",
        help="Do not include reverse-direction (reply) flows as benign rows",
    )

    args = parser.parse_args()

    labels_dirs = args.labels_dir
    if len(labels_dirs) == 1:
        labels_dirs = labels_dirs[0]

    try:
        build_live_dataset(
            flow_records_path=args.flow_records,
            labels_dir_path=labels_dirs,
            output_path=args.out,
            grace_seconds=args.grace_seconds,
            min_rows=args.min_rows,
            max_rows_per_scenario_run=args.max_rows_per_scenario_run,
            include_replies=not args.no_replies,
        )
    except Exception as e:
        logger.error(f"Dataset build failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
