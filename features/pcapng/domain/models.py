from dataclasses import dataclass
from typing import Optional, Dict, List


@dataclass
class PacketSummary:
    ts_sec: float
    length: int
    interface_id: int
    link_type: int
    eth_type: Optional[int] = None
    ip_version: Optional[int] = None
    ip_proto: Optional[int] = None
    src: Optional[str] = None
    dst: Optional[str] = None
    sport: Optional[int] = None
    dport: Optional[int] = None
    # L2
    l2_src: Optional[str] = None
    l2_dst: Optional[str] = None
    # IPv4
    ipv4_id: Optional[int] = None
    # TCP specifics
    tcp_flags: Optional[int] = None
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    tcp_data_len: Optional[int] = None


@dataclass
class CaptureSummary:
    total_packets: int
    total_bytes: int
    duration_sec: float
    start_time: Optional[float]
    end_time: Optional[float]
    per_interface: dict
    per_protocol: dict


@dataclass
class TCPAnalysis:
    total_segments: int
    total_connections: int
    handshakes_ok: int
    handshakes_no_synack: int
    handshakes_no_final_ack: int
    syn_retransmissions: int
    data_retransmissions: int
    resets: int
    graceful_teardowns: int
    incomplete_teardowns: int
    retransmission_rate: float
    top_retx_endpoints: List[tuple]


@dataclass
class UDPAnalysis:
    total_datagrams: int
    total_flows: int
    multicast_broadcast_packets: int
    multicast_broadcast_ratio: float
    top_ports: List[tuple]


@dataclass
class NetworkIssues:
    total_frames: int
    l2_broadcast_packets: int
    l2_multicast_packets: int
    l3_broadcast_packets: int
    l3_multicast_packets: int
    arp_packets: int
    tcp_retransmission_rate: float
    high_broadcast: bool
    heavy_loss: bool
    notes: List[str]
