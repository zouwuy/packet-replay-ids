"""Command-line entry: offline, replay and passive local capture."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import signal
import sys
import threading
from ids import __version__
from ids.engine import Config
from ids.pcap import CaptureError, PcapReader
from ids.service import analyze
from ids.live import capture, doctor, interfaces

ROOT=Path(__file__).resolve().parent

def main(argv=None):
    parser=argparse.ArgumentParser(description='网络入侵检测：PCAP/PCAPNG、回放、实时采集')
    parser.add_argument('--version',action='version',version=__version__)
    commands=parser.add_subparsers(dest='command',required=True)
    for name,help_text in [('doctor','检查实时采集依赖'),('interfaces','列出本机网卡')]:
        sub=commands.add_parser(name,help=help_text)
        sub.add_argument('--dumpcap')
    for name in ('analyze','replay','capture'):
        sub=commands.add_parser(name)
        sub.add_argument('-o','--output',type=Path)
        sub.add_argument('--config',type=Path,default=ROOT/'config/default.json')
        if name=='capture':
            sub.add_argument('-i','--interface',required=True)
            sub.add_argument('--seconds',type=float,default=30)
            sub.add_argument('--capture-filter',default='')
            sub.add_argument('--dumpcap')
        else:
            sub.add_argument('pcap',type=Path)
            sub.add_argument('--reorder-window',type=float,default=0,help='显式启用有界重排窗口（秒），默认严格校验')
            if name=='replay':
                sub.add_argument('--speed',type=float,default=1.0)
    args=parser.parse_args(argv)
    stop=threading.Event()
    previous=None
    try:
        if args.command in ('doctor','interfaces'):
            value=doctor(args.dumpcap) if args.command=='doctor' else interfaces(args.dumpcap)
            print(json.dumps(value,ensure_ascii=False,indent=2))
            return 0 if args.command=='interfaces' or value['live_ready'] else 2
        config=Config.from_dict(json.loads(args.config.read_text(encoding='utf-8-sig')))
        output=args.output or ROOT/'output'/('live_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f') if args.command=='capture' else 'latest')
        if threading.current_thread() is threading.main_thread():
            previous=signal.signal(signal.SIGINT,lambda *_:stop.set())
        def event(value):
            for alert in value.get('alerts',[]):
                print(f"[告警] {alert['name']} {alert['src']} → {alert['dst']}；{alert['reason']}",flush=True)
        if args.command=='capture':
            result=capture(args.interface,output,config,seconds=args.seconds,
                           capture_filter=args.capture_filter,dumpcap=args.dumpcap,
                           on_event=event,stop_event=stop)
        else:
            result=analyze(args.pcap,output,config,on_event=event,stop_event=stop,
                           replay_speed=args.speed if args.command=='replay' else 0,
                           mode='replay' if args.command=='replay' else 'offline',
                           reader=PcapReader(args.pcap,config.max_packets,reorder_window_seconds=args.reorder_window))
        print(f"记录 {result['capture'].get('records',0)}；处理 {result['processed_packets']}；告警 {result['alert_count']}")
        print(f"覆盖情况：{result['coverage_message']}")
        print(f'报告：{(output/"report.html").resolve()}')
        return 0
    except (OSError,ValueError,TypeError,CaptureError) as error:
        print(f'执行失败：{error}',file=sys.stderr)
        return 2
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT,previous)

if __name__=='__main__':
    raise SystemExit(main())
