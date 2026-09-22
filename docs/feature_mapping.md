# InSDN Dataset Feature Mapping

This document analyzes the compatibility of live OpenFlow statistics with the **InSDN** dataset features and details our extraction approach.

## Overview
The InSDN dataset relies heavily on bi-directional flow features typically extracted using tools like CICFlowMeter. OpenFlow (OF) counters, however, are strictly unidirectional per flow entry. To bridge this gap without breaking the lightweight nature of the SDN controller, we rely on extracting unidirectional variants of those features and deriving rate metrics directly from `OFPFlowStatsReply`.

## Feature Status Categories
* **A. Direct:** Readily available from OpenFlow matches and stats.
* **B. Derived:** Calculated using math on available OF counters.
* **C. Not Available:** Standard OpenFlow does not provide packet-level timestamps or lengths for flows in the hardware datapath without mirroring all traffic to the controller (which defeats the purpose of SDN).

## Mapping Table

| InSDN Dataset Feature | Live Feature Equivalent | Category | Extraction Method / Note |
|-----------------------|-------------------------|----------|--------------------------|
| Src IP | `ipv4_src` | A | Extracted from `OFPMatch` |
| Dst IP | `ipv4_dst` | A | Extracted from `OFPMatch` |
| Src Port | `tcp_src` / `udp_src` | A | Extracted from `OFPMatch` |
| Dst Port | `tcp_dst` / `udp_dst` | A | Extracted from `OFPMatch` |
| Protocol | `ip_proto` | A | Extracted from `OFPMatch` |
| Flow Duration | `duration` | B | `duration_sec` + (`duration_nsec` / 1e9) |
| Tot Fwd Pkts | `packet_count` | A | OF flow `packet_count` |
| TotLen Fwd Pkts | `byte_count` | A | OF flow `byte_count` |
| Tot Bwd Pkts | N/A | C | OpenFlow rules are unidirectional. Requires stateful correlation of the reverse flow. |
| Flow Pkts/s | `packet_rate` | B | `packet_count` / `duration` |
| Flow Bytes/s | `byte_rate` | B | `byte_count` / `duration` |
| Fwd Pkt Len Mean | `avg_packet_size` | B | `byte_count` / `packet_count` |
| Flow IAT Mean | N/A | C | Impossible without per-packet datapath timestamps. |
| Fwd Pkt Len Std | N/A | C | Impossible without per-packet lengths. |

## Limitations
Our AI model must be trained *only* on the features mapped as **A** and **B** above. Training on features like IAT or Pkt Len Std will result in a model that cannot be deployed, as the SDN controller cannot extract those features in real-time.
