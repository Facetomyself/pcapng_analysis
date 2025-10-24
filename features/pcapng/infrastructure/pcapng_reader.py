import io
import os
import struct
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional

from ..domain.models import PacketSummary


# Minimal pcapng block types
SHB = 0x0A0D0D0A
IDB = 0x00000001
EPB = 0x00000006


@dataclass
class InterfaceInfo:
    link_type: int
    ts_resol: int  # power-of-10 resolution exponent (e.g., 6 for usec), base 10 or 2; here we treat as 10-based if high bit not set
    ts_fraction_base: float  # multiplier to convert to seconds


class PcapngReader:
    def __init__(self, path: str):
        self.path = path
        self.endian = "="  # will be set per Section Header; default native
        self.interfaces: Dict[int, InterfaceInfo] = {}

    def read(self) -> Iterable[PacketSummary]:
        with open(self.path, "rb") as f:
            stream = f
            while True:
                hdr = stream.read(8)
                if not hdr or len(hdr) < 8:
                    break
                block_type, total_len = struct.unpack("=II", hdr)
                body = stream.read(total_len - 12)
                end_len_bytes = stream.read(4)
                if len(end_len_bytes) < 4:
                    break
                (end_total_len,) = struct.unpack("=I", end_len_bytes)
                if end_total_len != total_len:
                    # skip malformed
                    continue
                if block_type == SHB:
                    self._parse_shb(body)
                elif block_type == IDB:
                    self._parse_idb(body)
                elif block_type == EPB:
                    pkt = self._parse_epb(body)
                    if pkt is not None:
                        yield pkt
                else:
                    # ignore other blocks
                    pass

    def _parse_shb(self, body: bytes) -> None:
        # Section Header Block: BOM at start of body (first 4 bytes of body)
        if len(body) < 16:
            return
        bom = body[:4]
        (bom_val,) = struct.unpack("=I", bom)
        if bom_val == 0x1A2B3C4D:
            self.endian = "<"  # little endian
        elif bom_val == 0x4D3C2B1A:
            self.endian = ">"  # big endian
        else:
            self.endian = "<"

    def _parse_idb(self, body: bytes) -> None:
        # Interface Description Block
        if len(body) < 8:
            return
        link_type, reserved, snaplen = struct.unpack(self.endian + "HHi", body[:8])
        # options follow; parse only if_tsresol (code 9)
        ts_resol = 6  # default microsecond
        opts = body[8:]
        # options TLV: 2 bytes code, 2 bytes length, value padded to 32-bit
        offset = 0
        idx = len(self.interfaces)
        while offset + 4 <= len(opts):
            code, length = struct.unpack(self.endian + "HH", opts[offset : offset + 4])
            offset += 4
            if code == 0:  # end of options
                break
            value = opts[offset : offset + length]
            pad = (4 - (length % 4)) % 4
            offset += length + pad
            if code == 9 and length == 1:  # if_tsresol
                val = value[0]
                if val & 0x80:
                    # MSB 1 => power of 2 resolution; not implemented fully
                    k = val & 0x7F
                    # treat as 2^{-k}
                    frac = 2 ** (-k)
                else:
                    # decimal power 10^{-val}
                    frac = 10 ** (-val)
                ts_resol = val
        # Convert ts_resol to fraction base seconds multiplier
        if ts_resol & 0x80:
            k = ts_resol & 0x7F
            ts_fraction_base = 2 ** (-k)
        else:
            ts_fraction_base = 10 ** (-(ts_resol & 0x7F))
        self.interfaces[idx] = InterfaceInfo(link_type=link_type, ts_resol=ts_resol, ts_fraction_base=ts_fraction_base)

    def _parse_epb(self, body: bytes) -> Optional[PacketSummary]:
        # Enhanced Packet Block
        if len(body) < 20:
            return None
        interface_id, ts_high, ts_low, captured_len, packet_len = struct.unpack(
            self.endian + "IIIII", body[:20]
        )
        # packet data follows for captured_len bytes, padded to 32-bit boundary
        pkt_data = body[20 : 20 + captured_len]
        iface = self.interfaces.get(interface_id)
        if iface is None:
            return None
        ts_64 = (ts_high << 32) | ts_low
        # Convert timestamp to seconds using interface resolution
        ts_sec = ts_64 * iface.ts_fraction_base
        link_type = iface.link_type
        eth_type = None
        ip_version = None
        ip_proto = None
        src = None
        dst = None
        sport = None
        dport = None
        l2_src = None
        l2_dst = None
        ipv4_id = None
        tcp_flags = None
        tcp_seq = None
        tcp_ack = None
        tcp_data_len = None
        try:
            if link_type == 1:  # Ethernet
                if len(pkt_data) >= 14:
                    # L2 MACs
                    l2_src = ":".join(f"{b:02x}" for b in pkt_data[6:12])
                    l2_dst = ":".join(f"{b:02x}" for b in pkt_data[0:6])
                    eth_type = struct.unpack(
                        ">H", pkt_data[12:14]
                    )[0]  # network byte order for EtherType
                    if eth_type == 0x8100 and len(pkt_data) >= 18:
                        eth_type = struct.unpack(
                            ">H", pkt_data[16:18]
                        )[0]  # VLAN tagged, adjust
                        l3_offset = 18
                    else:
                        l3_offset = 14
                    if eth_type == 0x0800 and len(pkt_data) >= l3_offset + 20:
                        ip_version = 4
                        ihl = (pkt_data[l3_offset] & 0x0F) * 4
                        # IPv4 total length and ID
                        if len(pkt_data) >= l3_offset + 4:
                            total_len = struct.unpack(">H", pkt_data[l3_offset + 2 : l3_offset + 4])[0]
                        else:
                            total_len = 0
                        if len(pkt_data) >= l3_offset + 6:
                            ipv4_id = struct.unpack(">H", pkt_data[l3_offset + 4 : l3_offset + 6])[0]
                        ip_proto = pkt_data[l3_offset + 9]
                        src = ".".join(str(b) for b in pkt_data[l3_offset + 12 : l3_offset + 16])
                        dst = ".".join(str(b) for b in pkt_data[l3_offset + 16 : l3_offset + 20])
                        if ip_proto in (6, 17) and len(pkt_data) >= l3_offset + ihl + 4:
                            sport = struct.unpack(">H", pkt_data[l3_offset + ihl : l3_offset + ihl + 2])[0]
                            dport = struct.unpack(">H", pkt_data[l3_offset + ihl + 2 : l3_offset + ihl + 4])[0]
                        if ip_proto == 6 and len(pkt_data) >= l3_offset + ihl + 20:
                            l4 = l3_offset + ihl
                            tcp_seq = struct.unpack(">I", pkt_data[l4 + 4 : l4 + 8])[0]
                            tcp_ack = struct.unpack(">I", pkt_data[l4 + 8 : l4 + 12])[0]
                            data_offset_words = (pkt_data[l4 + 12] >> 4) & 0x0F
                            tcp_hlen = data_offset_words * 4
                            tcp_flags = pkt_data[l4 + 13]
                            if total_len >= ihl + tcp_hlen:
                                tcp_data_len = max(0, int(total_len - ihl - tcp_hlen))
                    elif eth_type == 0x86DD and len(pkt_data) >= l3_offset + 40:
                        ip_version = 6
                        ip_proto = pkt_data[l3_offset + 6]
                        src = ":".join(
                            [
                                f"{struct.unpack('>H', pkt_data[l3_offset + i : l3_offset + i + 2])[0]:x}"
                                for i in range(8 * 2)
                                if i % 2 == 0
                            ]
                        )
                        dst = ":".join(
                            [
                                f"{struct.unpack('>H', pkt_data[l3_offset + 16 + i : l3_offset + 16 + i + 2])[0]:x}"
                                for i in range(8 * 2)
                                if i % 2 == 0
                            ]
                        )
                        l4_offset = l3_offset + 40
                        if ip_proto in (6, 17) and len(pkt_data) >= l4_offset + 4:
                            sport = struct.unpack(">H", pkt_data[l4_offset : l4_offset + 2])[0]
                            dport = struct.unpack(">H", pkt_data[l4_offset + 2 : l4_offset + 4])[0]
                        if ip_proto == 6 and len(pkt_data) >= l4_offset + 20:
                            l4 = l4_offset
                            tcp_seq = struct.unpack(">I", pkt_data[l4 + 4 : l4 + 8])[0]
                            tcp_ack = struct.unpack(">I", pkt_data[l4 + 8 : l4 + 12])[0]
                            data_offset_words = (pkt_data[l4 + 12] >> 4) & 0x0F
                            tcp_hlen = data_offset_words * 4
                            tcp_flags = pkt_data[l4 + 13]
                            # IPv6 payload length at offset +4..+6
                            plen = struct.unpack(">H", pkt_data[l3_offset + 4 : l3_offset + 6])[0]
                            # payload includes TCP header and data
                            if plen >= tcp_hlen:
                                tcp_data_len = max(0, int(plen - tcp_hlen))
        except Exception:
            pass

        return PacketSummary(
            ts_sec=float(ts_sec),
            length=int(packet_len),
            interface_id=int(interface_id),
            link_type=int(link_type),
            eth_type=eth_type,
            ip_version=ip_version,
            ip_proto=ip_proto,
            src=src,
            dst=dst,
            sport=sport,
            dport=dport,
            l2_src=l2_src,
            l2_dst=l2_dst,
            ipv4_id=ipv4_id,
            tcp_flags=tcp_flags,
            tcp_seq=tcp_seq,
            tcp_ack=tcp_ack,
            tcp_data_len=tcp_data_len,
        )
