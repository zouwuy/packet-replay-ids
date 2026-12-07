"""Shared offline, timed replay and live analysis pipeline."""
from dataclasses import asdict, fields
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import tempfile
import threading
import time
from . import __version__
from .pcap import PcapReader, Packet
from .engine import Config, Detector
from .report import render


def analyze(source, output, config=None, *, on_event=None, stop_event=None,
            replay_speed=0, reader=None, mode='offline', finalize_source=None,
            session_info=None):
    config = config or Config.from_dict({})
    source,output = Path(source).resolve(),Path(output).resolve()
    names = ('summary.json','alerts.json','alerts.csv','packets.csv','report.html',
             'alerts_live.jsonl','response_suggestions.json')
    if output == source or source in [output/n for n in names]:
        raise ValueError('输入文件不能与输出文件重名。')
    if type(replay_speed) not in (int,float) or not math.isfinite(replay_speed) or replay_speed < 0:
        raise ValueError('回放倍速不能小于0。')
    stop_event = stop_event or threading.Event()
    reader = reader or PcapReader(source,config.max_packets)
    output.parent.mkdir(parents=True,exist_ok=True)
    info = dict(session_info or {})
    with tempfile.TemporaryDirectory(prefix='.ids-',dir=output.parent) as temp:
        stage=Path(temp)
        detector=Detector(config)
        preview=[]
        last_timestamp=None
        stopped=False
        begin=time.perf_counter()
        # Live alert stream is visible immediately, including before final HTML.
        live_log = output/'alerts_live.jsonl' if mode=='live' else stage/'alerts_live.jsonl'
        if mode=='live':
            output.mkdir(parents=True,exist_ok=True)
        with (stage/'packets.csv').open('w',encoding='utf-8-sig',newline='') as stream, \
                live_log.open('w',encoding='utf-8') as alert_stream:
            writer=csv.DictWriter(stream,fieldnames=[f.name for f in fields(Packet)])
            writer.writeheader()
            iterator=iter(reader)
            try:
                for packet in iterator:
                    if stop_event.is_set():
                        stopped=True
                        break
                    if replay_speed and last_timestamp is not None:
                        if stop_event.wait((packet.timestamp-last_timestamp)/replay_speed):
                            stopped=True
                            break
                    last_timestamp=packet.timestamp
                    before=len(detector.alerts)
                    detector.process(packet)
                    row=asdict(packet);writer.writerow(row)
                    if len(preview)<200:
                        preview.append(row)
                    alerts=detector.alerts[before:]
                    for alert in alerts:
                        alert_stream.write(json.dumps(alert,ensure_ascii=False)+'\n')
                    if alerts:
                        alert_stream.flush()
                    if on_event:
                        on_event({'type':'packet','packet':row,'alerts':alerts,
                                  'parsed':sum(detector.protocols.values()),
                                  'records':reader.stats['records'],
                                  'alert_count':len(detector.alerts),
                                  'protocol_counts':dict(detector.protocols)})
            finally:
                close=getattr(iterator,'close',None)
                if close:
                    close()
        elapsed=time.perf_counter()-begin
        if finalize_source:
            extra=finalize_source(reader) or {}
            info.update(extra)
        digest=hashlib.sha256()
        with source.open('rb') as stream:
            for chunk in iter(lambda:stream.read(1024*1024),b''):
                digest.update(chunk)
        summary=detector.summary()
        records=reader.stats['records'];parsed=reader.stats['parsed']
        skipped=records-parsed
        reasons={key:value for key,value in reader.stats.items()
                 if key not in ('records','parsed','wire_bytes','capture_truncated') and value}
        if not records:
            status,message='empty_capture','文件没有数据包记录，未进行流量检测。'
        elif not parsed:
            status,message='no_analyzable_packets','没有可解析数据包，未完成规则检测；0告警不能表示流量正常。'
        elif skipped:
            status,message='partial',f'解析{parsed}/{records}条记录，未解析部分不在检测结论范围内。'
        else:
            status,message='complete','全部已读取记录均完成协议解析；检测结论只覆盖已配置的规则。'
        if stopped or info.get('stopped_by_user'):
            status='partial'
            message='已主动停止，仅对已处理数据进行检测。'+message
        if detector.ignored:
            message+=f' {detector.ignored}个包因源地址白名单跳过规则检测。'
        if reader.truncated_tail:
            message+=' 采集结束时不完整的尾部记录已舍弃并记入采集信息。'
        if reader.ordering.get('out_of_order_records'):
            message+=f" 检测到{reader.ordering['out_of_order_records']}条逆序记录，已按有界时间缓冲重排；超出已输出时间范围的{reader.ordering['late_records_skipped']}条记录跳过检测，原始时间戳和抓包文件保留。"
        summary.update({'schema_version':2,'software_version':__version__,
                        'python':platform.python_version(),'platform':platform.platform(),
                        'run_mode':mode,'run_status':'stopped' if stopped or info.get('stopped_by_user') else 'completed',
                        'input_name':source.name,'input_sha256':digest.hexdigest(),
                        'processed_packets':sum(detector.protocols.values()),
                        'capture':dict(reader.stats),'capture_format':reader.format,
                        'timestamp_ordering':reader.ordering,
                        'linktype':reader.linktype,'linktypes':sorted(reader.linktypes),
                        'analysis_status':status,'coverage_message':message,
                        'skipped_record_count':skipped,'skipped_reasons':reasons,
                        'processing_seconds':elapsed,
                        'records_per_second':records/elapsed if elapsed else 0,
                        'timing_scope':'read + decode + detect + CSV; replay/live include waiting time',
                        'session':info,
                        'coverage':'PCAP / PCAPNG; IPv4 / IPv6; TCP UDP ICMP ICMPv6; no stream reassembly'})
        for name,value in [('summary.json',summary),('alerts.json',detector.alerts)]:
            (stage/name).write_text(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False),encoding='utf-8')
        with (stage/'alerts.csv').open('w',encoding='utf-8-sig',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=['id','rule','name','severity','timestamp','packet_number',
                'src','dst','value','threshold','window_seconds','ports','targets','reason'])
            writer.writeheader();writer.writerows(detector.alerts)
        suggestions=[{'src':src,'alert_ids':[a['id'] for a in detector.alerts if a['src']==src],
                      'action':'核查源主机、目标服务和对应包号；确认业务性质后再决定处置',
                      'automatic_block':False} for src in sorted({a['src'] for a in detector.alerts})]
        (stage/'response_suggestions.json').write_text(json.dumps(suggestions,ensure_ascii=False,indent=2),encoding='utf-8')
        (stage/'report.html').write_text(render(summary,detector.alerts,preview),encoding='utf-8')
        output.mkdir(parents=True,exist_ok=True)
        for file in stage.iterdir():
            os.replace(file,output/file.name)
    if on_event:
        on_event({'type':'complete','summary':summary,'report':str(output/'report.html')})
    return summary
