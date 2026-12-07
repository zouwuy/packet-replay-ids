"""Additional offline-only fixtures: IPv6 and PCAPNG; no network transmission."""
import ipaddress
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.make_samples import checksum, frame, write_pcap
ROOT=Path(__file__).resolve().parents[1]

def frame6(protocol='TCP',src='2001:db8::10',dst='2001:db8::20',dport=80,seq=1,icmp_type=128):
    a,b=ipaddress.IPv6Address(src).packed,ipaddress.IPv6Address(dst).packed
    proto={'TCP':6,'UDP':17,'ICMPv6':58}[protocol]
    if proto==6:body=struct.pack('!HHIIBBHHH',40000,dport,seq,0,0x50,2,8192,0,0);offset=16
    elif proto==17:body=struct.pack('!HHHH',40000,dport,12,0)+b'LAB4';offset=6
    else:body=struct.pack('!BBHHH',icmp_type,0,0,1,seq)+b'LAB4';offset=2
    value=checksum(a+b+struct.pack('!I3xB',len(body),proto)+body) or 0xffff
    body=body[:offset]+struct.pack('!H',value)+body[offset+2:]
    ip=struct.pack('!IHBB16s16s',6<<28,len(body),proto,64,a,b)
    return b'\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x86\xdd'+ip+body

def block(kind,body,endian='<'):
    body+=b'\0'*((-len(body))%4)
    length=len(body)+12
    return struct.pack(endian+'II',kind,length)+body+struct.pack(endian+'I',length)

def pcapng_bytes(records,endian='<',link=1,resolution=6,offset=0):
    section=block(0x0a0d0d0a,struct.pack(endian+'IHHq',0x1a2b3c4d,1,0,-1),endian)
    options=struct.pack(endian+'HHB3x',9,1,resolution)+struct.pack(endian+'HHqHH',14,8,offset,0,0)
    interface=block(1,struct.pack(endian+'HHI',link,0,65535)+options,endian)
    scale=2**(resolution&127) if resolution&128 else 10**resolution
    result=section+interface
    for timestamp,raw in records:
        ticks=round((timestamp-offset)*scale)
        result+=block(6,struct.pack(endian+'IIIII',0,ticks>>32,ticks&0xffffffff,len(raw),len(raw))+raw,endian)
    return result

def generate(destination=None):
    root=Path(destination or ROOT/'data');root.mkdir(parents=True,exist_ok=True)
    ipv6=[(1700010000+i*.1,frame6(dport=1000+i,seq=i+1)) for i in range(12)]
    horizontal=[(1700010100+i*.1,frame(dst=f'198.51.100.{i+1}',dport=443,seq=i+1)) for i in range(12)]
    retrans=[(1700010200+i*.01,frame(seq=99)) for i in range(60)]
    write_pcap(root/'ipv6_port_scan.pcap',ipv6)
    (root/'ipv6_port_scan.pcapng').write_bytes(pcapng_bytes(ipv6))
    write_pcap(root/'horizontal_scan.pcap',horizontal)
    write_pcap(root/'retransmission_burst.pcap',retrans)
    print('已生成IPv6、PCAPNG、横向扫描和SYN重传样本；未发送网络数据。')
if __name__=='__main__':generate()
