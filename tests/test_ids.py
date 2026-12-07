import csv
from dataclasses import replace
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from ids.engine import Config, Detector
from ids.pcap import CaptureError, Packet, PcapReader
from ids.service import analyze
from tools.make_samples import frame, generate, write_pcap
from tools.evaluate import evaluate


def packet(t=0,port=80,flags=2,protocol='TCP',src='192.0.2.1',dst='198.51.100.2'):
    return Packet(1,t,src,dst,protocol,40000,port,flags,54)


class DecoderTests(unittest.TestCase):
    def decode(self, raw, link=1):
        return PcapReader.decode(raw,link,1,1.,len(raw))

    def test_fixed_independent_tcp_bytes(self):
        raw=bytes.fromhex('0200000000020200000000010800' '450000280001000040060000c0000201c6336402'
                          '9c40005000000001000000005002200000000000')
        p,status=self.decode(raw)
        self.assertEqual((status,p.src,p.dst,p.sport,p.dport,p.flags),('parsed','192.0.2.1','198.51.100.2',40000,80,2))

    def test_udp(self):
        p,status=self.decode(frame('UDP',dport=53))
        self.assertEqual((p.protocol,p.dport,status),('UDP',53,'parsed'))

    def test_icmp(self):
        p,status=self.decode(frame('ICMP'))
        self.assertEqual((p.protocol,p.sport,status),('ICMP',None,'parsed'))

    def test_vlan(self):
        raw=frame()
        p,status=self.decode(raw[:12]+b'\x81\x00\x00\x01'+raw[12:])
        self.assertEqual(status,'parsed')

    def test_double_vlan(self):
        raw=frame()
        self.assertEqual(self.decode(raw[:12]+b'\x88\xa8\x00\x01\x81\x00\x00\x02'+raw[12:])[1],'parsed')

    def test_raw_ipv4(self):
        self.assertEqual(self.decode(frame()[14:],101)[1],'parsed')

    def test_sll(self):
        self.assertEqual(self.decode(b'\0'*14+b'\x08\x00'+frame()[14:],113)[1],'parsed')

    def test_sll2(self):
        self.assertEqual(self.decode(b'\x08\x00'+b'\0'*18+frame()[14:],276)[1],'parsed')

    def test_arp_skipped(self):
        self.assertEqual(self.decode(b'\0'*12+b'\x08\x06'+b'\0'*28)[1],'unsupported_network')

    def test_fragment_skipped(self):
        raw=bytearray(frame());raw[20:22]=b'\x20\x00'
        self.assertEqual(self.decode(raw)[1],'fragmented_ipv4')

    def test_nonfirst_fragment_skipped(self):
        raw=bytearray(frame());raw[20:22]=b'\x00\x01'
        self.assertEqual(self.decode(raw)[1],'fragmented_ipv4')

    def test_bad_ihl(self):
        raw=bytearray(frame());raw[14]=0x44
        self.assertEqual(self.decode(raw)[1],'malformed')

    def test_bad_tcp_offset(self):
        raw=bytearray(frame());raw[46]=0x40
        self.assertEqual(self.decode(raw)[1],'malformed')

    def test_truncated_ipv4(self):
        self.assertEqual(self.decode(frame()[:-1])[1],'truncated_ipv4')

    def test_short_ethernet(self):
        self.assertEqual(self.decode(b'\0'*4)[1],'malformed')

    def test_bad_udp_length(self):
        raw=bytearray(frame('UDP'));raw[38:40]=b'\x00\x07'
        self.assertEqual(self.decode(raw)[1],'malformed')


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.file=Path(self.temp.name)/'input.pcap'

    def test_endian_and_resolution(self):
        for endian in '<>':
            for nano in (False,True):
                with self.subTest(endian=endian,nano=nano):
                    write_pcap(self.file,[(100.25,frame())],endian,nano)
                    self.assertEqual(list(PcapReader(self.file))[0].timestamp,100.25)

    def test_empty_capture(self):
        write_pcap(self.file,[])
        self.assertEqual(list(PcapReader(self.file)),[])

    def test_pcapng_error(self):
        self.file.write_bytes(b'\x0a\x0d\x0d\x0a'+b'\0'*20)
        with self.assertRaisesRegex(CaptureError,'PCAPNG'):
            list(PcapReader(self.file))

    def test_truncated_record(self):
        write_pcap(self.file,[(1,frame())]);self.file.write_bytes(self.file.read_bytes()[:-1])
        with self.assertRaises(CaptureError):list(PcapReader(self.file))

    def test_truncated_record_header(self):
        write_pcap(self.file,[]);self.file.write_bytes(self.file.read_bytes()+b'\0'*3)
        with self.assertRaises(CaptureError):list(PcapReader(self.file))

    def test_timestamp_reverse(self):
        write_pcap(self.file,[(2,frame()),(1,frame())])
        with self.assertRaisesRegex(CaptureError,'逆序'):list(PcapReader(self.file))

    def test_packet_limit(self):
        write_pcap(self.file,[(1,frame()),(2,frame())])
        with self.assertRaisesRegex(CaptureError,'max_packets'):list(PcapReader(self.file,1))

    def test_invalid_length(self):
        write_pcap(self.file,[(1,frame())]);raw=bytearray(self.file.read_bytes());raw[32:36]=struct.pack('<I',65536);self.file.write_bytes(raw)
        with self.assertRaises(CaptureError):list(PcapReader(self.file))

    def test_unsupported_link(self):
        write_pcap(self.file,[],linktype=999)
        with self.assertRaisesRegex(CaptureError,'链路'):list(PcapReader(self.file))


class DetectionTests(unittest.TestCase):
    def test_scan_at_threshold(self):
        d=Detector(Config.from_dict({}))
        for i in range(9):d.process(packet(i,100+i))
        self.assertFalse(d.alerts)
        d.process(packet(9,109))
        self.assertEqual((d.alerts[0]['rule'],d.alerts[0]['value']),('PORT_SCAN',10))

    def test_repeated_port_not_scan(self):
        d=Detector(Config.from_dict({}))
        for i in range(20):d.process(packet(i*.1))
        self.assertFalse(d.alerts)

    def test_scan_window_expiry(self):
        d=Detector(Config.from_dict({'enable_slow_scan':False}))
        for i in range(12):d.process(packet(i*2,100+i))
        self.assertFalse(d.alerts)

    def test_exact_window_boundary(self):
        d=Detector(Config.from_dict({'port_scan_ports':2}))
        d.process(packet(0,80));d.process(packet(10,81))
        self.assertEqual(len(d.alerts),1)

    def test_after_window_boundary(self):
        d=Detector(Config.from_dict({'port_scan_ports':2,'enable_slow_scan':False}))
        d.process(packet(0,80));d.process(packet(10.001,81))
        self.assertFalse(d.alerts)

    def test_destinations_isolated(self):
        d=Detector(Config.from_dict({}))
        for i in range(12):d.process(packet(i*.1,100+i,dst=f'198.51.100.{i+1}'))
        self.assertFalse(d.alerts)

    def test_ack_and_synack_excluded(self):
        for flags in (16,18,6,3):
            d=Detector(Config.from_dict({}))
            for i in range(60):d.process(packet(i*.001,100+i,flags))
            self.assertFalse(d.alerts)

    def test_rate_thresholds(self):
        for protocol,n,rule in [('TCP',50,'SYN_RATE'),('UDP',100,'UDP_RATE'),('ICMP',30,'ICMP_RATE')]:
            with self.subTest(protocol=protocol):
                d=Detector(Config.from_dict({}))
                for i in range(n-1):d.process(packet(i*.001,protocol=protocol))
                self.assertFalse(d.alerts)
                d.process(packet((n-1)*.001,protocol=protocol))
                self.assertEqual(d.alerts[0]['rule'],rule)

    def test_cooldown_and_rearm(self):
        d=Detector(Config.from_dict({'icmp_packets':2}))
        for t in (0,.1,.2,11,11.1):d.process(packet(t,protocol='ICMP'))
        self.assertEqual(len(d.alerts),2)

    def test_allowlist_counts_but_no_alert(self):
        d=Detector(Config.from_dict({'allow_sources':['192.0.2.0/24'],'icmp_packets':2}))
        for i in range(4):d.process(packet(i*.1,protocol='ICMP'))
        self.assertFalse(d.alerts);self.assertEqual(d.ignored,4)
        self.assertEqual(d.protocols['ICMP'],4)

    def test_idle_state_expired(self):
        d=Detector(Config.from_dict({}));d.process(packet());d.process(packet(100,flags=16))
        self.assertFalse(d.scan.events);self.assertFalse(d.rate.counts)

    def test_invalid_config(self):
        for config in ({'udp_packets':True},{'syn_packets':0},{'window_seconds':float('nan')},
                       {'cooldown_seconds':-1},{'allow_sources':['bad']},{'surprise':1}):
            with self.subTest(config=config):
                with self.assertRaises(ValueError):Config.from_dict(config)

    def test_config_root_must_be_object(self):
        for value in ([],None,'invalid',42):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError,'JSON 对象'):
                    Config.from_dict(value)

    def test_allowlist_entries_must_be_strings(self):
        with self.assertRaisesRegex(ValueError,'字符串'):
            Config.from_dict({'allow_sources':[10]})


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);generate(self.root/'data')

    def test_semantic_evaluation_includes_limitations(self):
        result=evaluate(self.root/'data')
        self.assertEqual((result['TP'],result['FP'],result['TN'],result['FN']),(5,1,5,0))
        self.assertAlmostEqual(result['precision'],5/6)
        self.assertTrue(all(r['target_rule_detected'] for r in result['scenarios'][:4]))

    def test_mixed_exports_consistent(self):
        dest=self.root/'out';summary=analyze(self.root/'data/mixed.pcap',dest)
        alerts=json.loads((dest/'alerts.json').read_text(encoding='utf-8'))
        self.assertEqual(summary['alert_count'],len(alerts))
        self.assertEqual(len(alerts),6)
        with (dest/'packets.csv').open(encoding='utf-8-sig') as stream:
            self.assertEqual(sum(1 for _ in csv.DictReader(stream)),summary['capture']['parsed'])
        self.assertIn('id="rule"',(dest/'report.html').read_text(encoding='utf-8'))

    def test_invalid_input_preserves_existing_result(self):
        dest=self.root/'out';dest.mkdir();(dest/'summary.json').write_text('old')
        bad=self.root/'bad.pcap';bad.write_bytes(b'bad')
        with self.assertRaises(CaptureError):analyze(bad,dest)
        self.assertEqual((dest/'summary.json').read_text(),'old')
        self.assertFalse((dest/'report.html').exists())

    def test_html_escapes_filename(self):
        # Use a legal filename on Windows and POSIX for the disk round trip.
        source=self.root/"capture & 'quoted'.pcap";write_pcap(source,[])
        analyze(source,self.root/'out')
        html=(self.root/'out/report.html').read_text(encoding='utf-8')
        self.assertIn('capture &amp; &#x27;quoted&#x27;.pcap',html)
        # Exercise markup injection in memory: '<' and '>' cannot occur in
        # Windows filenames, but the renderer must still escape arbitrary data.
        from ids.report import render
        summary=json.loads((self.root/'out/summary.json').read_text(encoding='utf-8'))
        summary['input_name']='<img onerror=alert(1)> & unsafe.pcap'
        unsafe_html=render(summary,[],[])
        self.assertNotIn('<img onerror',unsafe_html)
        self.assertIn('&lt;img onerror=alert(1)&gt; &amp; unsafe.pcap',unsafe_html)

    def test_cli_errors_are_nonzero(self):
        from app import main
        from contextlib import redirect_stderr
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(['analyze',str(self.root/'missing.pcap')]),2)

    def test_empty_capture_has_no_detection_message(self):
        source=self.root/'empty.pcap';write_pcap(source,[])
        result=analyze(source,self.root/'out')
        self.assertEqual(result['analysis_status'],'empty_capture')
        self.assertIn('未进行流量检测',result['coverage_message'])

    def test_only_unsupported_traffic_is_not_clean_bill(self):
        source=self.root/'arp.pcap'
        write_pcap(source,[(1,b'\0'*12+b'\x08\x06'+b'\0'*28)])
        result=analyze(source,self.root/'out')
        self.assertEqual(result['analysis_status'],'no_analyzable_packets')
        self.assertEqual(result['skipped_reasons'],{'unsupported_network':1})
        self.assertIn('未完成规则检测',(self.root/'out/report.html').read_text(encoding='utf-8'))

    def test_partial_coverage_accounts_for_skipped_records(self):
        source=self.root/'partial.pcap'
        write_pcap(source,[(1,frame()),(2,b'\0'*12+b'\x08\x06'+b'\0'*28)])
        result=analyze(source,self.root/'out')
        self.assertEqual(result['analysis_status'],'partial')
        self.assertEqual(result['capture']['parsed']+result['skipped_record_count'],result['capture']['records'])
        self.assertIn('1/2',result['coverage_message'])

    def test_allowlist_exclusion_is_disclosed_in_report(self):
        config=Config.from_dict({'allow_sources':['192.0.2.0/24']})
        result=analyze(self.root/'data/icmp_burst.pcap',self.root/'out',config)
        self.assertEqual(result['allowlisted_packets'],40)
        self.assertEqual(result['alert_count'],0)
        self.assertIn('白名单跳过规则检测',result['coverage_message'])

    def test_no_alert_report_has_explicit_empty_state(self):
        analyze(self.root/'data/normal_tcp.pcap',self.root/'out')
        html=(self.root/'out/report.html').read_text(encoding='utf-8')
        self.assertIn('本次没有产生规则告警',html)

    def test_complete_coverage_does_not_claim_safety(self):
        result=analyze(self.root/'data/mixed.pcap',self.root/'out')
        self.assertEqual(result['analysis_status'],'complete')
        self.assertEqual(result['skipped_record_count'],0)
        self.assertIn('只覆盖已配置的规则',result['coverage_message'])


if __name__=='__main__':
    unittest.main()
