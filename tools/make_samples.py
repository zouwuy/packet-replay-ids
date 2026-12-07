"""Construct synthetic capture bytes on disk. Never opens a socket or sends traffic."""
import ipaddress
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!'+str(len(data)//2)+'H',data))
    while total >> 16:
        total = (total & 0xffff)+(total >> 16)
    return (~total) & 0xffff


def frame(protocol='TCP',src='192.0.2.10',dst='198.51.100.20',sport=40000,dport=80,flags=2,seq=1):
    src_bytes,dst_bytes = ipaddress.IPv4Address(src).packed,ipaddress.IPv4Address(dst).packed
    proto = {'TCP':6,'UDP':17,'ICMP':1}[protocol]
    if proto == 6:
        body = struct.pack('!HHIIBBHHH',sport,dport,seq,0,0x50,flags,8192,0,0)
        pseudo = src_bytes+dst_bytes+struct.pack('!BBH',0,proto,len(body))
        body = body[:16]+struct.pack('!H',checksum(pseudo+body))+body[18:]
    elif proto == 17:
        body = struct.pack('!HHHH',sport,dport,12,0)+b'LAB4'
        pseudo = src_bytes+dst_bytes+struct.pack('!BBH',0,proto,len(body))
        value = checksum(pseudo+body) or 0xffff
        body = body[:6]+struct.pack('!H',value)+body[8:]
    else:
        body = struct.pack('!BBHHH',8,0,0,1,seq & 0xffff)+b'LAB4'
        body = body[:2]+struct.pack('!H',checksum(body))+body[4:]
    ip = struct.pack('!BBHHHBBH4s4s',0x45,0,len(body)+20,seq & 0xffff,0,64,proto,0,src_bytes,dst_bytes)
    ip = ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return b'\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00'+ip+body


def write_pcap(path, records, endian='<', nano=False, linktype=1):
    path = Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    scale = 1000000000 if nano else 1000000
    with path.open('wb') as stream:
        stream.write(struct.pack(endian+'IHHIIII',0xa1b23c4d if nano else 0xa1b2c3d4,2,4,0,0,65535,linktype))
        for timestamp,raw in records:
            sec = int(timestamp)
            sub = min(scale-1,round((timestamp-sec)*scale))
            stream.write(struct.pack(endian+'IIII',sec,sub,len(raw),len(raw)))
            stream.write(raw)


def generate(destination=None):
    directory = Path(destination or ROOT/'data')
    # Semantic labels describe intended scenario, not detector output.
    specs = [
        ('port_scan','TCP',12,.1,True,'PORT_SCAN','连续访问12个不同目的端口'),
        ('syn_burst','TCP',60,.01,True,'SYN_RATE','同一目标端口60个SYN请求'),
        ('udp_burst','UDP',120,.005,True,'UDP_RATE','短时密集UDP流量'),
        ('icmp_burst','ICMP',40,.01,True,'ICMP_RATE','短时密集ICMP流量'),
        ('normal_tcp','TCP',3,.1,False,None,'低频TCP标志组合样本，不模拟完整双向握手'),
        ('normal_udp','UDP',20,.1,False,None,'低频UDP业务'),
        ('normal_icmp','ICMP',5,1.,False,None,'低频连通性检查'),
        ('syn_retransmits','TCP',20,.1,False,None,'同端口重复请求未达到频率阈值'),
        ('ack_many_ports','TCP',15,.1,False,None,'多个端口ACK报文不计为SYN扫描'),
        ('benign_diagnostic_burst','ICMP',40,.01,False,None,'已知正常诊断工具的高频流量，展示误报'),
        ('slow_port_scan','TCP',12,2.,True,'SLOW_SCAN','低速扫描由60秒窗口检测')]
    labels,combined = [],[]
    for index,(name,protocol,count,step,attack,rule,description) in enumerate(specs):
        base = 1700000000+index*100
        source = f'192.0.2.{index+10}'
        records = []
        for i in range(count):
            flags = [2,18,16][i] if name == 'normal_tcp' else 16 if name == 'ack_many_ports' else 2
            port = 1000+i if name in ('port_scan','slow_port_scan','ack_many_ports') else 80
            records.append((base+i*step,frame(protocol,source,dport=port,flags=flags,seq=i+1)))
        write_pcap(directory/f'{name}.pcap', records)
        combined.extend(records)
        labels.append({'scenario':name,'file':f'{name}.pcap','attack':attack,'target_rule':rule,
                       'source':source,'packets':count,'description':description})
    write_pcap(directory/'mixed.pcap',sorted(combined))
    (directory/'labels.json').write_text(json.dumps({'origin':'locally generated synthetic packets; not real captured traffic',
                        'unit':'one scenario / one capture file','scenarios':labels},ensure_ascii=False,indent=2),encoding='utf-8')
    return labels


if __name__ == '__main__':
    labels = generate()
    print(f'生成 {len(labels)} 个带语义标签的离线场景及 mixed.pcap；未发送网络数据。')
