"""Explainable event-time rolling-window rules; warnings, not attack proof."""
from collections import Counter, deque
from dataclasses import asdict, dataclass, fields
import ipaddress
import math


@dataclass(frozen=True)
class Config:
    window_seconds: float = 10.0
    port_scan_ports: int = 10
    rate_window_seconds: float = 1.0
    syn_packets: int = 50
    udp_packets: int = 100
    icmp_packets: int = 30
    cooldown_seconds: float = 10.0
    allow_sources: tuple = ()
    max_packets: int = 200000
    slow_window_seconds: float = 60.0
    horizontal_hosts: int = 10
    syn_dedup_seconds: float = 3.0
    enable_slow_scan: bool = True
    enable_horizontal_scan: bool = True
    icmp_echo_only: bool = True

    @classmethod
    def from_dict(cls, values):
        if not isinstance(values, dict):
            raise ValueError('配置文件顶层必须是 JSON 对象。')
        allowed = {f.name for f in fields(cls)}
        unknown = set(values)-allowed
        if unknown:
            raise ValueError('未知配置字段: '+', '.join(sorted(unknown)))
        config = cls(**values)
        for name in ('port_scan_ports','syn_packets','udp_packets','icmp_packets','max_packets','horizontal_hosts'):
            value = getattr(config, name)
            if type(value) is not int or value < 1:
                raise ValueError(f'{name} 必须为正整数。')
        for name in ('window_seconds','rate_window_seconds','cooldown_seconds','slow_window_seconds','syn_dedup_seconds'):
            value = getattr(config, name)
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise ValueError(f'{name} 必须为有限正数。')
        for name in ('enable_slow_scan','enable_horizontal_scan','icmp_echo_only'):
            if type(getattr(config,name)) is not bool:
                raise ValueError(f'{name} 必须为布尔值。')
        if config.slow_window_seconds < config.window_seconds:
            raise ValueError('slow_window_seconds不能小于window_seconds。')
        if not isinstance(config.allow_sources, (list, tuple)):
            raise ValueError('allow_sources 必须是 CIDR 列表。')
        for network in config.allow_sources:
            if not isinstance(network, str):
                raise ValueError('allow_sources 的每个条目必须是IP地址或CIDR字符串。')
            ipaddress.ip_network(network, strict=False)
        return config


class RollingWindow:
    """One global queue expires idle keys as well as active keys."""
    def __init__(self, seconds):
        self.seconds = seconds
        self.events = deque()
        self.counts = {}

    def expire(self, now):
        # Window is [now-seconds, now], including the exact left boundary.
        while self.events and self.events[0][0] < now-self.seconds:
            _, key, value = self.events.popleft()
            counts = self.counts[key]
            counts[value] -= 1
            if not counts[value]:
                del counts[value]
            if not counts:
                del self.counts[key]

    def add(self, now, key, value):
        self.events.append((now,key,value))
        counter = self.counts.setdefault(key, Counter())
        counter[value] += 1
        return counter


class Detector:
    NAMES = {'PORT_SCAN':'疑似垂直端口扫描','SLOW_SCAN':'疑似慢速端口扫描',
             'HOST_SCAN':'疑似横向主机扫描','SYN_RATE':'SYN请求频率异常',
             'UDP_RATE':'UDP报文频率异常','ICMP_RATE':'ICMP请求频率异常'}

    def __init__(self, config):
        self.config = config
        self.scan = RollingWindow(config.window_seconds)
        self.slow = RollingWindow(config.slow_window_seconds)
        self.horizontal = RollingWindow(config.window_seconds)
        self.rate = RollingWindow(config.rate_window_seconds)
        self.allow = [ipaddress.ip_network(n,strict=False) for n in config.allow_sources]
        self.last_alert = {}
        self.cooldowns = deque()
        self.syn_seen = {}
        self.syn_expiry = deque()
        self.alerts = []
        self.protocols = Counter()
        self.sources = Counter()
        self.ignored = self.syn_duplicates = 0
        self.first = self.last = None

    def process(self, packet):
        t = packet.timestamp
        if self.last is not None and t < self.last:
            raise ValueError('检测器要求时间戳非递减。')
        self.first = t if self.first is None else self.first
        self.last = t
        self.protocols[packet.protocol] += 1
        self.sources[packet.src] += 1
        for window in (self.scan,self.slow,self.horizontal,self.rate):
            window.expire(t)
        while self.cooldowns and t-self.cooldowns[0][0] >= self.config.cooldown_seconds:
            when,key = self.cooldowns.popleft()
            if self.last_alert.get(key) == when:
                del self.last_alert[key]
        while self.syn_expiry and t-self.syn_expiry[0][0] > self.config.syn_dedup_seconds:
            when,key = self.syn_expiry.popleft()
            if self.syn_seen.get(key) == when:
                del self.syn_seen[key]
        if any(ipaddress.ip_address(packet.src) in n for n in self.allow):
            self.ignored += 1
            return
        if packet.initial_syn:
            if packet.tcp_seq is not None:
                signature = (packet.src,packet.dst,packet.sport,packet.dport,packet.tcp_seq)
                if signature in self.syn_seen:
                    self.syn_duplicates += 1
                    return
                self.syn_seen[signature] = t
                self.syn_expiry.append((t,signature))
            key = (packet.src,packet.dst)
            counts = self.scan.add(t,key,packet.dport)
            if len(counts) >= self.config.port_scan_ports:
                self.emit('PORT_SCAN',packet,len(counts),self.config.port_scan_ports,
                          self.config.window_seconds,sorted(counts))
            slow = self.slow.add(t,key,packet.dport)
            if self.config.enable_slow_scan and len(slow) >= self.config.port_scan_ports and len(counts) < self.config.port_scan_ports:
                self.emit('SLOW_SCAN',packet,len(slow),self.config.port_scan_ports,
                          self.config.slow_window_seconds,sorted(slow))
            hosts = self.horizontal.add(t,(packet.src,packet.dport),packet.dst)
            if self.config.enable_horizontal_scan and len(hosts) >= self.config.horizontal_hosts:
                self.emit('HOST_SCAN',packet,len(hosts),self.config.horizontal_hosts,
                          self.config.window_seconds,[packet.dport],sorted(hosts),
                          group=f'port:{packet.dport}')
        is_icmp = packet.protocol in ('ICMP','ICMPv6')
        echo_request = packet.icmp_type in (8,128,None)
        rule = ('SYN_RATE' if packet.initial_syn else
                'UDP_RATE' if packet.protocol == 'UDP' else
                'ICMP_RATE' if is_icmp and (not self.config.icmp_echo_only or echo_request) else None)
        if rule:
            key = (rule,packet.src,packet.dst)
            counts = self.rate.add(t,key,0)
            threshold = {'SYN_RATE':self.config.syn_packets,'UDP_RATE':self.config.udp_packets,
                         'ICMP_RATE':self.config.icmp_packets}[rule]
            if counts[0] >= threshold:
                self.emit(rule,packet,counts[0],threshold,self.config.rate_window_seconds,[])

    def emit(self, rule, packet, value, threshold, window, ports, targets=None, group=None):
        key = (rule,packet.src,group or packet.dst)
        if key in self.last_alert:
            return
        self.last_alert[key] = packet.timestamp
        self.cooldowns.append((packet.timestamp,key))
        self.alerts.append({'id':len(self.alerts)+1,'rule':rule,'name':self.NAMES[rule],
                            'severity':'medium','timestamp':packet.timestamp,
                            'packet_number':packet.number,'src':packet.src,'dst':packet.dst,
                            'value':value,'threshold':threshold,'window_seconds':window,
                            'ports':ports,'targets':targets or [packet.dst],
                            'reason':f'{window:g}秒窗口内观测值{value}达到阈值{threshold}'})

    def summary(self):
        return {'protocol_counts':dict(self.protocols),'source_counts':dict(self.sources),
                'allowlisted_packets':self.ignored,'syn_retransmits_ignored':self.syn_duplicates,
                'first_timestamp':self.first,'last_timestamp':self.last,
                'alert_count':len(self.alerts),
                'rules':dict(Counter(a['rule'] for a in self.alerts)),
                'config':asdict(self.config)}
