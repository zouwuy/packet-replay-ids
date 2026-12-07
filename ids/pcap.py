"""Bounded PCAP/PCAPNG reader and IPv4/IPv6 header decoder."""
from collections import Counter
from contextlib import nullcontext
from dataclasses import dataclass
import ipaddress
import heapq
import math
from pathlib import Path
import struct


class CaptureError(ValueError):
    pass


@dataclass(frozen=True)
class Packet:
    number: int
    timestamp: float
    src: str
    dst: str
    protocol: str
    sport: int | None
    dport: int | None
    flags: int
    wire_length: int
    tcp_seq: int | None = None
    icmp_type: int | None = None
    ip_version: int = 4

    @property
    def initial_syn(self):
        return self.protocol == 'TCP' and bool(self.flags & 2) and not bool(self.flags & (16|4|1))


class PcapReader:
    MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1000000),
             b'\xa1\xb2\xc3\xd4': ('>', 1000000),
             b'\x4d\x3c\xb2\xa1': ('<', 1000000000),
             b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}
    LINKS = {0, 1, 101, 108, 113, 228, 229, 276}
    MAX_BLOCK = 16*1024*1024

    def __init__(self, path=None, max_packets=200000, *, stream=None,
                 allow_incomplete_tail=False, reorder_window_seconds=0,
                 max_reorder_packets=4096):
        if type(reorder_window_seconds) not in (int,float) or not math.isfinite(reorder_window_seconds) or reorder_window_seconds < 0:
            raise ValueError('重排窗口必须为有限非负数。')
        if type(max_reorder_packets) is not int or max_reorder_packets < 1:
            raise ValueError('重排容量必须为正整数。')
        self.reorder_window_seconds=reorder_window_seconds
        self.max_reorder_packets=max_reorder_packets
        self.ordering={}
        self.path = Path(path) if path is not None else None
        self.stream = stream
        self.max_packets = max_packets
        self.stats = Counter()
        self.linktype = None
        self.linktypes = set()
        self.format = None
        self.allow_incomplete_tail = allow_incomplete_tail
        self.last_complete_offset = 0
        self.truncated_tail = False

    def _complete(self, stream):
        self.last_complete_offset = stream.tell()

    def __iter__(self):
        self.stats.clear()
        self.linktype=None
        self.last_complete_offset=0
        self.truncated_tail=False
        self.linktypes.clear()
        self.ordering={'policy':'bounded_reorder' if self.reorder_window_seconds else 'strict',
                       'window_seconds':self.reorder_window_seconds,
                       'buffer_capacity':self.max_reorder_packets,
                       'out_of_order_records':0,'late_records_skipped':0,
                       'buffer_forced_flushes':0,'max_regression_seconds':0.0}
        last_timestamp=None
        maximum=None
        pending=[]
        context=nullcontext(self.stream) if self.stream is not None else self.path.open('rb')
        def decode_record(item):
            timestamp,number,raw,linktype,original=item
            if linktype not in self.LINKS:
                self.stats['unsupported_linktype']+=1
                return None
            packet,status=self.decode(raw,linktype,number,timestamp,original)
            self.stats[status]+=1
            return packet
        with context as stream:
            magic=stream.read(4)
            if magic==b'\x0a\x0d\x0d\x0a':
                self.format='pcapng';records=self._pcapng(stream,magic)
            elif magic in self.MAGIC:
                self.format='pcap';records=self._pcap(stream,magic)
            else:
                raise CaptureError('不是完整的PCAP或PCAPNG文件头。')
            try:
                for timestamp,raw,linktype,original in records:
                    if self.stats['records']>=self.max_packets:
                        raise CaptureError(f'超过max_packets={self.max_packets}，请拆分文件。')
                    self.stats['records']+=1
                    number=self.stats['records']
                    self.stats['wire_bytes']+=original
                    self.linktypes.add(linktype)
                    if len(raw)<original:self.stats['capture_truncated']+=1
                    if timestamp is None:
                        self.stats['missing_timestamp']+=1
                        continue
                    if not math.isfinite(timestamp):raise CaptureError('数据包时间戳无效。')
                    if maximum is not None and timestamp<maximum:
                        self.ordering['out_of_order_records']+=1
                        self.ordering['max_regression_seconds']=max(self.ordering['max_regression_seconds'],maximum-timestamp)
                    maximum=timestamp if maximum is None else max(maximum,timestamp)
                    if last_timestamp is not None and timestamp<last_timestamp:
                        if not self.reorder_window_seconds:
                            raise CaptureError('数据包时间戳逆序，请按时间排序后分析。')
                        self.stats['late_timestamp']+=1
                        self.ordering['late_records_skipped']+=1
                        continue
                    item=(timestamp,number,raw,linktype,original)
                    if not self.reorder_window_seconds:
                        last_timestamp=timestamp
                        packet=decode_record(item)
                        if packet:yield packet
                        continue
                    heapq.heappush(pending,item)
                    while pending and (pending[0][0]<=maximum-self.reorder_window_seconds or len(pending)>self.max_reorder_packets):
                        if len(pending)>self.max_reorder_packets:self.ordering['buffer_forced_flushes']+=1
                        item=heapq.heappop(pending)
                        last_timestamp=item[0]
                        packet=decode_record(item)
                        if packet:yield packet
                while pending:
                    item=heapq.heappop(pending)
                    last_timestamp=item[0]
                    packet=decode_record(item)
                    if packet:yield packet
            finally:
                # A manual stop can leave already-read packets in the bounded buffer.
                if pending:self.stats['buffered_unprocessed']=len(pending)

    def _pcap(self, stream, magic):
        rest = stream.read(20)
        if len(rest) != 20:
            raise CaptureError('PCAP文件头被截断。')
        endian, scale = self.MAGIC[magic]
        major, minor, _, _, snaplen, network = struct.unpack(endian+'HHIIII', rest)
        if (major, minor) != (2, 4) or not 1 <= snaplen <= self.MAX_BLOCK:
            raise CaptureError('PCAP版本或snaplen无效。')
        self.linktype = network & 0xffff
        if self.linktype not in self.LINKS:
            raise CaptureError(f'不支持链路类型 {self.linktype}。')
        self._complete(stream)
        while True:
            head = stream.read(16)
            if not head:
                return
            if len(head) != 16:
                if self.allow_incomplete_tail:
                    self.truncated_tail = True
                    return
                raise CaptureError('PCAP记录头被截断。')
            sec, subsec, captured, original = struct.unpack(endian+'IIII', head)
            if subsec >= scale or captured > snaplen or captured > original:
                raise CaptureError('PCAP记录时间或长度字段无效。')
            raw = stream.read(captured)
            if len(raw) != captured:
                if self.allow_incomplete_tail:
                    self.truncated_tail = True
                    return
                raise CaptureError('PCAP数据包内容被截断。')
            self._complete(stream)
            yield sec+subsec/scale, raw, self.linktype, original

    @staticmethod
    def _options(body, endian):
        options = {}
        offset = 0
        while offset < len(body):
            if len(body)-offset < 4:
                raise CaptureError('PCAPNG选项头被截断。')
            code, size = struct.unpack_from(endian+'HH', body, offset)
            offset += 4
            if code == 0:
                if size:
                    raise CaptureError('PCAPNG结束选项长度无效。')
                return options
            padded = (size+3) & ~3
            if offset+padded > len(body):
                raise CaptureError('PCAPNG选项内容被截断。')
            options[code] = body[offset:offset+size]
            offset += padded
        return options

    def _pcapng(self, stream, first_magic):
        endian = None
        interfaces = []
        prefix = first_magic
        while True:
            if not prefix:
                return
            if len(prefix) != 4:
                raise CaptureError('PCAPNG块头被截断。')
            head = stream.read(8 if prefix == b'\x0a\x0d\x0d\x0a' else 4)
            if prefix == b'\x0a\x0d\x0d\x0a':
                if len(head) != 8:
                    raise CaptureError('PCAPNG节头被截断。')
                endian = {b'\x4d\x3c\x2b\x1a':'<',b'\x1a\x2b\x3c\x4d':'>'}.get(head[4:])
                if endian is None:
                    raise CaptureError('PCAPNG字节序标记无效。')
                length = struct.unpack(endian+'I',head[:4])[0]
                kind = 0x0a0d0d0a
                initial = head[4:]
                header_size = 12
            else:
                if endian is None or len(head) != 4:
                    raise CaptureError('PCAPNG缺少节头或块长度。')
                kind, length = struct.unpack(endian+'II', prefix+head)
                initial = b''
                header_size = 8
            if length < (28 if kind == 0x0a0d0d0a else 12) or length % 4 or length > self.MAX_BLOCK:
                raise CaptureError('PCAPNG块长度超出范围或未对齐。')
            rest = stream.read(length-header_size)
            if len(rest) != length-header_size or struct.unpack(endian+'I',rest[-4:])[0] != length:
                raise CaptureError('PCAPNG块被截断或首尾长度不一致。')
            body = initial+rest[:-4]
            self._complete(stream)
            if kind == 0x0a0d0d0a:
                if struct.unpack_from(endian+'HH',body,4) != (1,0):
                    raise CaptureError('仅支持PCAPNG 1.0节。')
                interfaces = []
            elif kind == 1:
                if len(body) < 8:
                    raise CaptureError('PCAPNG接口描述被截断。')
                link, _, snap = struct.unpack_from(endian+'HHI',body)
                options = self._options(body[8:],endian)
                resolution = options.get(9,b'\x06')
                if len(resolution) != 1 or (14 in options and len(options[14]) != 8):
                    raise CaptureError('PCAPNG时间选项无效。')
                value = resolution[0]
                scale = 2**(value & 127) if value & 128 else 10**value
                offset = struct.unpack(endian+'q',options[14])[0] if 14 in options else 0
                if len(interfaces)>=256:
                    raise CaptureError('PCAPNG接口数量超过256。')
                interfaces.append((link,snap,scale,offset))
                if self.linktype is None:
                    self.linktype = link
            elif kind in (6,2):
                if len(body) < 20:
                    raise CaptureError('PCAPNG数据包头被截断。')
                if kind == 6:
                    interface, hi, lo, cap, original = struct.unpack_from(endian+'IIIII',body)
                else:
                    interface, _, hi, lo, cap, original = struct.unpack_from(endian+'HHIIII',body)
                if interface >= len(interfaces):
                    raise CaptureError('PCAPNG引用不存在的接口。')
                link,snap,scale,offset = interfaces[interface]
                padded = (cap+3) & ~3
                if cap > original or (snap and cap > snap) or 20+padded > len(body):
                    raise CaptureError('PCAPNG包长度无效。')
                self._options(body[20+padded:],endian)
                yield ((hi << 32)|lo)/scale+offset,body[20:20+cap],link,original
            elif kind == 3:
                if not interfaces or len(body) < 4:
                    raise CaptureError('PCAPNG简单数据包缺少接口或长度。')
                original = struct.unpack_from(endian+'I',body)[0]
                link,snap,_,_ = interfaces[0]
                cap = min(original,snap) if snap else original
                if (cap+3)&~3 != len(body)-4:
                    raise CaptureError('PCAPNG简单数据包长度无效。')
                # SPB has no timestamp: do not fabricate event times.
                yield None,body[4:4+cap],link,original
            prefix = stream.read(4)

    @staticmethod
    def network_payload(raw, linktype):
        raw = bytes(raw)
        kind = None
        if linktype == 1:
            if len(raw) < 14:
                return None,'malformed'
            kind = struct.unpack_from('!H',raw,12)[0]
            offset = 14
            for _ in range(2):
                if kind not in (0x8100,0x88a8):
                    break
                if len(raw) < offset+4:
                    return None,'malformed'
                kind = struct.unpack_from('!H',raw,offset+2)[0]
                offset += 4
            raw = raw[offset:]
        elif linktype in (113,276):
            size = 16 if linktype == 113 else 20
            if len(raw) < size:
                return None,'malformed'
            kind = struct.unpack_from('!H',raw,14 if linktype == 113 else 0)[0]
            raw = raw[size:]
        elif linktype in (0,108):
            if len(raw) < 4:
                return None,'malformed'
            family = struct.unpack('<I' if linktype == 0 else '>I',raw[:4])[0]
            if family not in (2,10,23,24,28,30) and linktype == 0:
                family = struct.unpack('>I',raw[:4])[0]
            if family not in (2,10,23,24,28,30):
                return None,'unsupported_network'
            raw = raw[4:]
        if kind is not None and kind not in (0x0800,0x86dd):
            return None,'unsupported_network'
        if kind in (0x0800,0x86dd) and raw and raw[0] >> 4 != (4 if kind==0x0800 else 6):
            return None,'malformed'
        return raw,None

    @staticmethod
    def decode(raw, linktype, number, timestamp, original):
        raw,status = PcapReader.network_payload(raw,linktype)
        if status:
            return None,status
        if not raw:
            return None,'malformed'
        version = raw[0] >> 4
        if version == 4:
            if len(raw) < 20:
                return None,'malformed'
            ihl = (raw[0] & 15)*4
            total = struct.unpack_from('!H',raw,2)[0]
            if ihl < 20 or ihl > len(raw) or total < ihl:
                return None,'malformed'
            if total > len(raw):
                return None,'truncated_ipv4'
            if struct.unpack_from('!H',raw,6)[0] & 0x3fff:
                return None,'fragmented_ipv4'
            src,dst = str(ipaddress.IPv4Address(raw[12:16])),str(ipaddress.IPv4Address(raw[16:20]))
            proto = raw[9]
            body = raw[ihl:total]
        elif version == 6:
            if len(raw) < 40:
                return None,'malformed'
            size = struct.unpack_from('!H',raw,4)[0]
            if size == 0:
                return None,'unsupported_ipv6_jumbogram'
            if size+40 > len(raw):
                return None,'truncated_ipv6'
            src,dst = str(ipaddress.IPv6Address(raw[8:24])),str(ipaddress.IPv6Address(raw[24:40]))
            proto = raw[6]
            offset,total = 40,40+size
            for _ in range(16):
                if proto == 44:
                    return None,'fragmented_ipv6'
                if proto not in (0,43,60,51):
                    break
                if offset+2 > total:
                    return None,'malformed'
                next_proto = raw[offset]
                length = (raw[offset+1]+2)*4 if proto == 51 else (raw[offset+1]+1)*8
                if offset+length > total:
                    return None,'malformed'
                offset += length
                proto = next_proto
            if proto in (0,43,60,51):
                return None,'too_many_ipv6_extensions'
            if proto == 44:
                return None,'fragmented_ipv6'
            body = raw[offset:total]
        else:
            return None,'unsupported_network'
        protocol = {6:'TCP',17:'UDP',1:'ICMP',58:'ICMPv6'}.get(proto)
        if protocol is None or (version == 4 and proto == 58) or (version == 6 and proto == 1):
            return None,'unsupported_transport'
        sport = dport = seq = icmp_type = None
        flags = 0
        if proto == 6:
            if len(body) < 20:
                return None,'malformed'
            offset = (body[12] >> 4)*4
            if offset < 20 or offset > len(body):
                return None,'malformed'
            sport,dport,seq = struct.unpack_from('!HHI',body)
            flags = body[13]
        elif proto == 17:
            if len(body) < 8:
                return None,'malformed'
            sport,dport,size = struct.unpack_from('!HHH',body)
            if size < 8 or size > len(body):
                return None,'malformed'
        elif len(body) < 8:
            return None,'malformed'
        else:
            icmp_type = body[0]
        return Packet(number,timestamp,src,dst,protocol,sport,dport,flags,original,
                      seq,icmp_type,version),'parsed'
