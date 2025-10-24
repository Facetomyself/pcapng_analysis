from collections import Counter, defaultdict
from typing import Iterable, List, Tuple, Dict, Optional

from .timeutils import bucketize
from ..domain.models import PacketSummary, CaptureSummary, TCPAnalysis, UDPAnalysis, NetworkIssues


def build_capture_summary(packets: List[PacketSummary]) -> CaptureSummary:
    total_packets = len(packets)
    total_bytes = sum(p.length for p in packets)
    start_time = min((p.ts_sec for p in packets), default=None)
    end_time = max((p.ts_sec for p in packets), default=None)
    duration_sec = (end_time - start_time) if start_time is not None and end_time is not None else 0.0

    per_interface = Counter(p.interface_id for p in packets)

    proto_counter = Counter()
    for p in packets:
        if p.ip_proto is not None:
            proto_counter[p.ip_proto] += 1
        elif p.eth_type is not None:
            proto_counter[p.eth_type] += 1

    return CaptureSummary(
        total_packets=total_packets,
        total_bytes=total_bytes,
        duration_sec=duration_sec,
        start_time=start_time,
        end_time=end_time,
        per_interface=dict(per_interface),
        per_protocol=dict(proto_counter),
    )


def packets_per_second(packets: Iterable[PacketSummary], bin_size: float = 1.0) -> List[Tuple[float, int]]:
    buckets = defaultdict(int)
    for p in packets:
        key = bucketize(p.ts_sec, bin_size)
        buckets[key] += 1
    return sorted(buckets.items(), key=lambda kv: kv[0])


def bytes_per_second(packets: Iterable[PacketSummary], bin_size: float = 1.0) -> List[Tuple[float, int]]:
    buckets = defaultdict(int)
    for p in packets:
        key = bucketize(p.ts_sec, bin_size)
        buckets[key] += p.length
    return sorted(buckets.items(), key=lambda kv: kv[0])


def top_endpoints(packets: Iterable[PacketSummary], top_n: int = 10) -> List[Tuple[str, int]]:
    counter = Counter()
    for p in packets:
        if p.src:
            counter[p.src] += p.length
        if p.dst:
            counter[p.dst] += p.length
    return counter.most_common(top_n)


def protocol_breakdown(packets: Iterable[PacketSummary]) -> List[Tuple[str, int]]:
    counter = Counter()
    for p in packets:
        if p.ip_proto is not None:
            name = ip_proto_name(p.ip_proto)
        elif p.eth_type is not None:
            name = eth_type_name(p.eth_type)
        else:
            name = "Other"
        counter[name] += 1
    return counter.most_common()


def ip_proto_name(proto: int) -> str:
    mapping = {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
        41: "IPv6",
        58: "ICMPv6",
    }
    return mapping.get(proto, f"IP_PROTO_{proto}")


def eth_type_name(eth_type: int) -> str:
    mapping = {
        0x0800: "IPv4",
        0x86DD: "IPv6",
        0x0806: "ARP",
    }
    return mapping.get(eth_type, f"ETH_{hex(eth_type)}")


# --- Advanced analyzers ---

def _tcp_is_syn(flags: int) -> bool:
    return (flags & 0x02) != 0


def _tcp_is_ack(flags: int) -> bool:
    return (flags & 0x10) != 0


def _tcp_is_fin(flags: int) -> bool:
    return (flags & 0x01) != 0


def _tcp_is_rst(flags: int) -> bool:
    return (flags & 0x04) != 0


def _canon_pair(a_ip: str, a_port: int, b_ip: str, b_port: int) -> Tuple[Tuple[str, int], Tuple[str, int]]:
    left = (a_ip, a_port)
    right = (b_ip, b_port)
    return (left, right) if left <= right else (right, left)


def analyze_tcp(packets: Iterable[PacketSummary]) -> TCPAnalysis:
    total_segments = 0
    syn_retx = 0
    data_retx = 0
    resets = 0
    graceful = 0
    incomplete = 0

    # Connection state: keyed by canonical pair
    class Conn:
        def __init__(self):
            self.client: Optional[Tuple[str, int]] = None
            self.server: Optional[Tuple[str, int]] = None
            self.syn_seen = False
            self.synack_seen = False
            self.handshake_ok = False
            self.fin_client = False
            self.fin_server = False
            self.closed = False
            self.syn_ts_first: Optional[float] = None

    conns: Dict[Tuple[Tuple[str, int], Tuple[str, int]], Conn] = {}

    # Retrans detection: sequence numbers per direction
    seen_seq: Dict[Tuple[str, int, str, int], set] = defaultdict(set)
    retx_by_src: Counter = Counter()

    for p in packets:
        if p.ip_proto != 6 or not p.src or not p.dst or p.sport is None or p.dport is None:
            continue
        total_segments += 1
        flags = int(p.tcp_flags or 0)

        key = _canon_pair(p.src, p.sport, p.dst, p.dport)
        c = conns.get(key)
        if c is None:
            c = Conn()
            conns[key] = c

        # Identify roles on first SYN
        if _tcp_is_syn(flags) and not _tcp_is_ack(flags):
            if not c.syn_seen:
                c.syn_seen = True
                c.client = (p.src, p.sport)
                c.server = (p.dst, p.dport)
                c.syn_ts_first = p.ts_sec
            else:
                syn_retx += 1

        # SYN+ACK
        if _tcp_is_syn(flags) and _tcp_is_ack(flags):
            if c.syn_seen and c.server == (p.src, p.sport) and c.client == (p.dst, p.dport):
                c.synack_seen = True

        # Final ACK to complete handshake (heuristic): ACK from client to server after SYN+ACK
        if _tcp_is_ack(flags) and not _tcp_is_syn(flags) and not _tcp_is_fin(flags) and not _tcp_is_rst(flags):
            if c.synack_seen and c.client == (p.src, p.sport) and c.server == (p.dst, p.dport) and not c.handshake_ok:
                c.handshake_ok = True

        # FIN tracking
        if _tcp_is_fin(flags):
            if c.client == (p.src, p.sport):
                c.fin_client = True
            elif c.server == (p.src, p.sport):
                c.fin_server = True

        # RST count
        if _tcp_is_rst(flags):
            resets += 1

        # Retransmissions: repeat seq in same 4-tuple dir with data
        if p.tcp_seq is not None and (p.tcp_data_len or 0) > 0:
            dir_key = (p.src, p.sport, p.dst, p.dport)
            if p.tcp_seq in seen_seq[dir_key]:
                data_retx += 1
                retx_by_src[p.src] += 1
            else:
                seen_seq[dir_key].add(p.tcp_seq)

    # Close accounting
    total_connections = 0
    ok = 0
    no_synack = 0
    no_final_ack = 0
    for c in conns.values():
        if c.syn_seen:
            total_connections += 1
            if c.handshake_ok:
                ok += 1
            elif not c.synack_seen:
                no_synack += 1
            else:
                no_final_ack += 1
        if c.fin_client and c.fin_server:
            graceful += 1
        elif c.fin_client or c.fin_server:
            incomplete += 1

    retransmission_rate = (data_retx / total_segments) if total_segments > 0 else 0.0
    top_retx = retx_by_src.most_common(10)

    return TCPAnalysis(
        total_segments=total_segments,
        total_connections=total_connections,
        handshakes_ok=ok,
        handshakes_no_synack=no_synack,
        handshakes_no_final_ack=no_final_ack,
        syn_retransmissions=syn_retx,
        data_retransmissions=data_retx,
        resets=resets,
        graceful_teardowns=graceful,
        incomplete_teardowns=incomplete,
        retransmission_rate=retransmission_rate,
        top_retx_endpoints=top_retx,
    )


def analyze_udp(packets: Iterable[PacketSummary]) -> UDPAnalysis:
    total = 0
    flows: set = set()
    mb_packets = 0
    ports = Counter()

    def l2_is_broadcast(mac: Optional[str]) -> bool:
        return mac is not None and mac.lower() == "ff:ff:ff:ff:ff:ff"

    def l2_is_multicast(mac: Optional[str]) -> bool:
        if not mac:
            return False
        try:
            first_octet = int(mac.split(":")[0], 16)
            return (first_octet & 0x01) == 1
        except Exception:
            return False

    def l3_is_multicast(addr: Optional[str]) -> bool:
        if not addr:
            return False
        if ":" in addr:
            return addr.lower().startswith("ff")  # IPv6 multicast
        try:
            first = int(addr.split(".")[0])
            return 224 <= first <= 239
        except Exception:
            return False

    def l3_is_broadcast(addr: Optional[str]) -> bool:
        if not addr or ":" in addr:
            return False
        if addr == "255.255.255.255":
            return True
        parts = addr.split(".")
        return parts[-1] == "255"

    for p in packets:
        if p.ip_proto != 17:
            continue
        total += 1
        if p.sport is not None and p.dport is not None and p.src and p.dst:
            pair = _canon_pair(p.src, p.sport, p.dst, p.dport)
            flows.add(pair)
        if p.dport is not None:
            ports[p.dport] += 1
        if l2_is_broadcast(p.l2_dst) or l2_is_multicast(p.l2_dst) or l3_is_broadcast(p.dst) or l3_is_multicast(p.dst):
            mb_packets += 1

    ratio = (mb_packets / total) if total > 0 else 0.0
    return UDPAnalysis(
        total_datagrams=total,
        total_flows=len(flows),
        multicast_broadcast_packets=mb_packets,
        multicast_broadcast_ratio=ratio,
        top_ports=ports.most_common(10),
    )


def analyze_network_issues(packets: Iterable[PacketSummary], tcp: Optional[TCPAnalysis] = None) -> NetworkIssues:
    total_frames = 0
    l2_bc = 0
    l2_mc = 0
    l3_bc = 0
    l3_mc = 0
    arp = 0

    def l2_is_broadcast(mac: Optional[str]) -> bool:
        return mac is not None and mac.lower() == "ff:ff:ff:ff:ff:ff"

    def l2_is_multicast(mac: Optional[str]) -> bool:
        if not mac:
            return False
        try:
            first_octet = int(mac.split(":")[0], 16)
            return (first_octet & 0x01) == 1
        except Exception:
            return False

    def l3_is_multicast(addr: Optional[str]) -> bool:
        if not addr:
            return False
        if ":" in addr:
            return addr.lower().startswith("ff")
        try:
            first = int(addr.split(".")[0])
            return 224 <= first <= 239
        except Exception:
            return False

    def l3_is_broadcast(addr: Optional[str]) -> bool:
        if not addr or ":" in addr:
            return False
        if addr == "255.255.255.255":
            return True
        parts = addr.split(".")
        return parts[-1] == "255"

    for p in packets:
        total_frames += 1
        if p.eth_type == 0x0806:
            arp += 1
        if l2_is_broadcast(p.l2_dst):
            l2_bc += 1
        elif l2_is_multicast(p.l2_dst):
            l2_mc += 1
        if l3_is_broadcast(p.dst):
            l3_bc += 1
        elif l3_is_multicast(p.dst):
            l3_mc += 1

    tcp_retx_rate = tcp.retransmission_rate if tcp else 0.0
    high_broadcast = ((l2_bc + l2_mc) / total_frames >= 0.10) if total_frames > 0 else False
    heavy_loss = tcp_retx_rate >= 0.02

    notes: List[str] = []
    if high_broadcast:
        notes.append("检测到较高的广播/组播比例，可能存在广播风暴或环路。")
    if heavy_loss:
        notes.append("TCP 重传率较高，疑似丢包或链路质量问题。")
    if arp > (0.05 * total_frames):
        notes.append("ARP 流量比例偏高，可能存在地址解析异常或扫描。")

    return NetworkIssues(
        total_frames=total_frames,
        l2_broadcast_packets=l2_bc,
        l2_multicast_packets=l2_mc,
        l3_broadcast_packets=l3_bc,
        l3_multicast_packets=l3_mc,
        arp_packets=arp,
        tcp_retransmission_rate=tcp_retx_rate,
        high_broadcast=high_broadcast,
        heavy_loss=heavy_loss,
        notes=notes,
    )
