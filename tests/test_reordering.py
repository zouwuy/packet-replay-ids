import hashlib
from pathlib import Path
import tempfile
import unittest
from ids.pcap import CaptureError,PcapReader
from ids.service import analyze
from tools.make_samples import frame,write_pcap

class OrderingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.source=Path(self.tmp.name)/'input.pcap'
    def reader(self,times,**kwargs):
        write_pcap(self.source,[(t,frame('ICMP',seq=i)) for i,t in enumerate(times)])
        return PcapReader(self.source,reorder_window_seconds=.1,**kwargs)
    def test_small_reversal_sorted_original_numbers_preserved(self):
        r=self.reader([10,10.06,10.04,10.2]);packets=list(r)
        self.assertEqual([p.timestamp for p in packets],[10,10.04,10.06,10.2])
        self.assertEqual([p.number for p in packets],[1,3,2,4])
        self.assertEqual(r.ordering['out_of_order_records'],1)
    def test_equal_timestamps_stable(self):
        r=self.reader([10,10,10,10.2])
        self.assertEqual([p.number for p in r],[1,2,3,4])
    def test_late_record_is_counted_and_skipped(self):
        r=self.reader([10,11,9,11.1]);packets=list(r)
        self.assertEqual([p.number for p in packets],[1,2,4])
        self.assertEqual(r.stats['late_timestamp'],1)
        self.assertEqual(r.ordering['late_records_skipped'],1)
    def test_capacity_forces_flush(self):
        r=self.reader([10,10.01,10.02],max_reorder_packets=2)
        self.assertEqual(len(list(r)),3)
        self.assertEqual(r.ordering['buffer_forced_flushes'],1)
    def test_close_accounts_for_pending_records(self):
        r=self.reader([10,10.05,10.2]);iterator=iter(r)
        next(iterator);iterator.close()
        self.assertEqual(r.stats['buffered_unprocessed'],2)
    def test_source_bytes_unchanged(self):
        r=self.reader([10,10.06,10.04,10.2]);before=hashlib.sha256(self.source.read_bytes()).digest()
        list(r)
        self.assertEqual(hashlib.sha256(self.source.read_bytes()).digest(),before)
    def test_options_validated(self):
        for value in (-1,True,float('nan'),float('inf')):
            with self.assertRaises(ValueError):PcapReader(self.source,reorder_window_seconds=value)
        for value in (0,False,1.5):
            with self.assertRaises(ValueError):PcapReader(self.source,max_reorder_packets=value)
    def test_strict_mode_still_rejects_reversal(self):
        self.reader([10,10.06,10.04,10.2])
        with self.assertRaisesRegex(CaptureError,'逆序'):list(PcapReader(self.source))
    def test_report_discloses_late_packets(self):
        r=self.reader([10,11,9,11.1]);output=self.source.parent/'out'
        result=analyze(self.source,output,reader=r)
        self.assertEqual(result['analysis_status'],'partial')
        self.assertEqual(result['skipped_reasons'],{'late_timestamp':1})
        self.assertIn('超出已输出时间范围的1条记录',result['coverage_message'])
        self.assertEqual(result['processed_packets'],3)
