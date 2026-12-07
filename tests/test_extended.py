from dataclasses import replace
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from ids.engine import Config, Detector
from ids.live import capture, doctor, interfaces, find_dumpcap
from ids.pcap import CaptureError, PcapReader
from ids.service import analyze
from tools.make_samples import frame, write_pcap
from tools.make_extended import block, frame6, pcapng_bytes
from tests.test_ids import packet

class ExtendedReaderTests(unittest.TestCase):
    def read(self,data):
        reader=PcapReader(stream=io.BytesIO(data));return list(reader),reader
    def test_pcapng_both_orders(self):
        for endian in '<>':
            packets,r=self.read(pcapng_bytes([(1.25,frame())],endian))
            self.assertEqual((packets[0].timestamp,r.format),(1.25,'pcapng'))
    def test_pcapng_binary_resolution_offset(self):
        packets,_=self.read(pcapng_bytes([(6.5,frame())],resolution=0x8a,offset=5))
        self.assertEqual(packets[0].timestamp,6.5)
    def test_pcapng_nanoseconds(self):
        packets,_=self.read(pcapng_bytes([(1.000000001,frame())],resolution=9))
        self.assertAlmostEqual(packets[0].timestamp,1.000000001,places=9)
    def test_multiple_sections_endian_reset(self):
        packets,_=self.read(pcapng_bytes([(1,frame())],'<')+pcapng_bytes([(2,frame())],'>'))
        self.assertEqual(len(packets),2)
    def test_unknown_block_skipped(self):
        data=pcapng_bytes([(1,frame())]);packets,_=self.read(data[:28]+block(99,b'abcd')+data[28:])
        self.assertEqual(len(packets),1)
    def test_simple_packet_discloses_no_timestamp(self):
        raw=frame();data=pcapng_bytes([])+block(3,struct.pack('<I',len(raw))+raw)
        packets,r=self.read(data)
        self.assertEqual(packets,[]);self.assertEqual(r.stats['missing_timestamp'],1)
    def test_old_packet_block(self):
        raw=frame();data=pcapng_bytes([])+block(2,struct.pack('<HHIIII',0,0,0,1000000,len(raw),len(raw))+raw)
        self.assertEqual(self.read(data)[0][0].timestamp,1)
    def test_unknown_interface_link_disclosed(self):
        packets,r=self.read(pcapng_bytes([(1,frame())],link=999))
        self.assertEqual(packets,[]);self.assertEqual(r.stats['unsupported_linktype'],1)
    def test_multiple_interface_links(self):
        raw=frame6()[14:]
        data=pcapng_bytes([(1,frame())])+block(1,struct.pack('<HHI',101,0,65535))
        data+=block(6,struct.pack('<IIIII',1,0,2000000,len(raw),len(raw))+raw)
        packets,r=self.read(data)
        self.assertEqual([p.ip_version for p in packets],[4,6]);self.assertEqual(r.linktypes,{1,101})
    def test_missing_interface_rejected(self):
        data=pcapng_bytes([(1,frame())]);raw=bytearray(data);pos=len(pcapng_bytes([]));raw[pos+8:pos+12]=struct.pack('<I',99)
        with self.assertRaises(CaptureError):self.read(raw)
    def test_bad_trailer_rejected(self):
        raw=pcapng_bytes([(1,frame())])[:-4]+b'\0'*4
        with self.assertRaises(CaptureError):self.read(raw)
    def test_incomplete_classic_tail_allowed_only_explicitly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'x.pcap';write_pcap(path,[(1,frame()),(2,frame())]);path.write_bytes(path.read_bytes()[:-5])
            reader=PcapReader(path,allow_incomplete_tail=True)
            self.assertEqual(len(list(reader)),1);self.assertTrue(reader.truncated_tail)
            with self.assertRaises(CaptureError):list(PcapReader(path))
    def test_ipv6_fixed_udp_bytes(self):
        # Fixed packet independent of the sample encoder.
        raw=bytes.fromhex('6000000000081140'+'20010db8000000000000000000000001'+'20010db8000000000000000000000002'+'9c40003500080000')
        p,status=PcapReader.decode(raw,101,1,0,len(raw))
        self.assertEqual((status,p.ip_version,p.protocol,p.dport),('parsed',6,'UDP',53))
    def test_ipv6_transports(self):
        for protocol in ('TCP','UDP','ICMPv6'):
            raw=frame6(protocol);p,status=PcapReader.decode(raw,1,1,0,len(raw))
            self.assertEqual((status,p.protocol,p.ip_version),('parsed',protocol,6))
    def test_ipv6_extension(self):
        raw=bytearray(frame6());size=struct.unpack_from('!H',raw,18)[0];raw[18:20]=struct.pack('!H',size+8);raw[20]=0
        raw=raw[:54]+b'\x06\0'+b'\0'*6+raw[54:]
        self.assertEqual(PcapReader.decode(raw,1,1,0,len(raw))[1],'parsed')
    def test_ipv6_bad_extension(self):
        raw=bytearray(frame6());raw[20]=60;raw[55]=255
        self.assertEqual(PcapReader.decode(raw,1,1,0,len(raw))[1],'malformed')
    def test_ipv6_fragment_explicit_skip(self):
        raw=bytearray(frame6());raw[20]=44
        self.assertEqual(PcapReader.decode(raw,1,1,0,len(raw))[1],'fragmented_ipv6')
    def test_ipv6_truncation(self):
        raw=frame6()[:-1]
        self.assertEqual(PcapReader.decode(raw,1,1,0,len(raw))[1],'truncated_ipv6')
    def test_loopback_ipv6(self):
        raw=struct.pack('<I',23)+frame6()[14:]
        # Windows DLT_NULL uses AF_INET6=23.
        self.assertEqual(PcapReader.decode(raw,0,1,0,len(raw))[1],'parsed')

class ExtendedRuleTests(unittest.TestCase):
    def test_slow_scan_detected(self):
        d=Detector(Config.from_dict({}))
        for i in range(12):d.process(packet(i*2,100+i))
        self.assertEqual([a['rule'] for a in d.alerts],['SLOW_SCAN'])
    def test_slow_scan_outside_long_window(self):
        d=Detector(Config.from_dict({}))
        for i in range(12):d.process(packet(i*8,100+i))
        self.assertFalse(d.alerts)
    def test_fast_scan_does_not_duplicate_slow(self):
        d=Detector(Config.from_dict({}))
        for i in range(12):d.process(packet(i*.1,100+i))
        self.assertEqual([a['rule'] for a in d.alerts],['PORT_SCAN'])
    def test_horizontal_scan(self):
        d=Detector(Config.from_dict({}))
        for i in range(12):d.process(packet(i*.1,dst=f'198.51.100.{i+1}'))
        self.assertEqual(d.alerts[0]['rule'],'HOST_SCAN');self.assertEqual(len(d.alerts[0]['targets']),10)
    def test_horizontal_separates_ports(self):
        d=Detector(Config.from_dict({}))
        for i in range(12):d.process(packet(i*.1,80+i,dst=f'198.51.100.{i+1}'))
        self.assertFalse(d.alerts)
    def test_horizontal_disable(self):
        d=Detector(Config.from_dict({'enable_horizontal_scan':False}))
        for i in range(12):d.process(packet(i*.1,dst=f'198.51.100.{i+1}'))
        self.assertFalse(d.alerts)
    def test_syn_retransmits_deduplicated(self):
        d=Detector(Config.from_dict({}))
        for i in range(60):d.process(replace(packet(i*.01),tcp_seq=1))
        self.assertFalse(d.alerts);self.assertEqual(d.syn_duplicates,59);self.assertEqual(d.protocols['TCP'],60)
    def test_syn_new_sequence_counts(self):
        d=Detector(Config.from_dict({}))
        for i in range(50):d.process(replace(packet(i*.01),tcp_seq=i))
        self.assertEqual(d.alerts[0]['rule'],'SYN_RATE')
    def test_syn_retransmit_expiry(self):
        d=Detector(Config.from_dict({}))
        for t in (0,1,4):d.process(replace(packet(t),tcp_seq=1))
        self.assertEqual(d.syn_duplicates,1)
    def test_icmp_reply_excluded(self):
        d=Detector(Config.from_dict({}))
        for i in range(40):d.process(replace(packet(i*.01,protocol='ICMP'),icmp_type=0))
        self.assertFalse(d.alerts)
    def test_ipv6_allowlist(self):
        d=Detector(Config.from_dict({'allow_sources':['2001:db8::/32']}))
        for i in range(40):d.process(replace(packet(i*.01,protocol='ICMPv6',src='2001:db8::1',dst='2001:db8::2'),icmp_type=128))
        self.assertEqual(d.ignored,40);self.assertFalse(d.alerts)
    def test_new_config_validation(self):
        for values in ({'enable_slow_scan':1},{'slow_window_seconds':1},{'horizontal_hosts':False},{'syn_dedup_seconds':0}):
            with self.assertRaises(ValueError):Config.from_dict(values)

class SessionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.source=self.root/'input.pcap'
        write_pcap(self.source,[(i*.05,frame('ICMP')) for i in range(5)])
    def test_replay_uses_event_delay(self):
        stop=threading.Event()
        with patch.object(stop,'wait',return_value=False) as wait:
            result=analyze(self.source,self.root/'out',stop_event=stop,replay_speed=2,mode='replay')
        self.assertEqual(wait.call_count,4);self.assertAlmostEqual(wait.call_args[0][0],.025)
        self.assertEqual(result['run_mode'],'replay')
    def test_stop_publishes_partial_result(self):
        stop=threading.Event()
        def event(e):
            if e['type']=='packet':stop.set()
        result=analyze(self.source,self.root/'out',stop_event=stop,on_event=event)
        self.assertEqual(result['processed_packets'],1);self.assertEqual(result['run_status'],'stopped')
        self.assertEqual(result['analysis_status'],'partial')
    def test_nonfinite_replay_speed_rejected(self):
        for value in (-1,float('nan'),float('inf')):
            with self.assertRaises(ValueError):analyze(self.source,self.root/'out',replay_speed=value)
    def test_callbacks_and_response_suggestions(self):
        events=[];out=self.root/'out'
        result=analyze(self.source,out,Config.from_dict({'icmp_packets':2}),on_event=events.append)
        self.assertEqual(events[-1]['type'],'complete')
        self.assertEqual(len((out/'alerts_live.jsonl').read_text().splitlines()),result['alert_count'])
        self.assertFalse(json.loads((out/'response_suggestions.json').read_text())[0]['automatic_block'])
    def test_mailbox_is_bounded(self):
        from gui import EventMailbox
        box=EventMailbox()
        for i in range(2200):box.put({'type':'packet','packet':i,'alerts':[i]})
        latest,packets,alerts,messages=box.drain()
        self.assertEqual((latest['packet'],len(packets),len(alerts)),(2199,200,1000))
        self.assertEqual(box.drain(),(None,[],[],[]))

class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.source=self.root/'input.pcap';self.script=self.root/'backend.py'
        write_pcap(self.source,[(i*.05,frame('ICMP')) for i in range(5)])
        self.script.write_text('''import pathlib,sys,time
source=pathlib.Path(sys.argv[1]);mode=sys.argv[2]
output=pathlib.Path(sys.argv[sys.argv.index('-w')+1])
data=source.read_bytes()
if mode=='fail':
    sys.stderr.write('simulated driver error');sys.exit(7)
with output.open('wb') as stream:
    stream.write(data[:24]);stream.flush()
    pos=24
    while pos<len(data):
        import struct
        size=16+struct.unpack_from('<I',data,pos+8)[0]
        stream.write(data[pos:pos+size]);stream.flush();pos+=size;time.sleep(.08)
    if mode=='tail':stream.write(b'bad');stream.flush()
(output.parent/'backend_finished').write_text('finished')
''',encoding='utf-8')
    def run_capture(self,**kwargs):
        mode=kwargs.pop('backend_mode','normal')
        return capture('1',self.root/'out',Config.from_dict({'icmp_packets':2}),seconds=2,
                       command_prefix=[sys.executable,str(self.script),str(self.source),mode],**kwargs)
    def test_live_alert_before_writer_finished(self):
        observations=[]
        def event(e):
            if e.get('alerts'):
                observations.append((not (self.root/'out/backend_finished').exists(),(self.root/'out/alerts_live.jsonl').stat().st_size>0))
        result=self.run_capture(on_event=event)
        self.assertEqual(observations,[(True,True)])
        self.assertEqual((result['run_mode'],result['processed_packets']),('live',5))
        self.assertTrue((self.root/'out/capture.pcap').exists())
    def test_live_reversed_timestamps_complete_report(self):
        write_pcap(self.source,[(t,frame('ICMP')) for t in (10,10.1,10.05,10.2,10.3)])
        result=self.run_capture()
        self.assertEqual(result['processed_packets'],5)
        self.assertEqual(result['timestamp_ordering']['out_of_order_records'],1)
        self.assertEqual(result['analysis_status'],'complete')
        self.assertTrue((self.root/'out/report.html').exists())
    def test_live_late_packets_export_partial_report(self):
        write_pcap(self.source,[(t,frame('ICMP')) for t in (10,11,9,11.1,11.2)])
        result=self.run_capture()
        self.assertEqual(result['processed_packets'],4)
        self.assertEqual(result['skipped_reasons'],{'late_timestamp':1})
        self.assertEqual(result['analysis_status'],'partial')
        self.assertTrue((self.root/'out/report.html').exists())
    def test_live_stop_exports(self):
        stop=threading.Event()
        def event(e):
            if e.get('alerts'):stop.set()
        result=self.run_capture(on_event=event,stop_event=stop)
        self.assertEqual(result['run_status'],'stopped');self.assertTrue((self.root/'out/report.html').exists())
        self.assertGreaterEqual(result['session']['capture_records_saved'],result['processed_packets'])
    def test_interrupted_tail_trimmed(self):
        result=self.run_capture(backend_mode='tail')
        self.assertEqual(result['session']['discarded_incomplete_tail_bytes'],3)
        self.assertEqual(len(list(PcapReader(self.root/'out/capture.pcap'))),5)
    def test_backend_start_failure(self):
        with self.assertRaisesRegex(CaptureError,'simulated driver error'):self.run_capture(backend_mode='fail')
        self.assertTrue((self.root/'out/capture_stderr.log').exists())
        self.assertFalse((self.root/'out/report.html').exists())
    def test_existing_capture_not_overwritten(self):
        out=self.root/'out';out.mkdir();raw=out/'capture.pcap';raw.write_bytes(b'keep')
        with self.assertRaises(ValueError):self.run_capture()
        self.assertEqual(raw.read_bytes(),b'keep')
    def test_live_argument_validation(self):
        for seconds in (0,float('nan'),3601):
            with self.assertRaises(ValueError):capture('1',self.root/'out',seconds=seconds)
        for interface in ('','-bad','rpcap://remote'):
            with self.assertRaises(ValueError):capture(interface,self.root/'out')
    def test_missing_dependency_diagnostic(self):
        with patch('ids.live.find_dumpcap',side_effect=CaptureError('missing')):
            result=doctor()
        self.assertFalse(result['live_ready']);self.assertTrue(result['offline_ready'])
    def test_interface_enumeration(self):
        import subprocess
        response=subprocess.CompletedProcess([],0,b'1. eth0 (Ethernet)\n2. loop (Loopback)\n',b'')
        with patch('ids.live.find_dumpcap',return_value='dumpcap'),patch('ids.live.subprocess.run',return_value=response):
            self.assertEqual([r['id'] for r in interfaces()],['1','2'])
    def test_interface_permission_error(self):
        import subprocess
        response=subprocess.CompletedProcess([],1,b'',b'permission denied')
        with patch('ids.live.find_dumpcap',return_value='dumpcap'),patch('ids.live.subprocess.run',return_value=response):
            with self.assertRaisesRegex(CaptureError,'permission denied'):interfaces()
