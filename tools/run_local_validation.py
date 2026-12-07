"""Coordinate localhost capture, finite probes and actual alert checks."""
import argparse
from datetime import datetime,timezone
from html import escape
import json
from pathlib import Path
import platform
import sys
import threading
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ids import __version__
from ids.engine import Config
from ids.live import capture,interfaces
try:
    from tools.local_probe import LocalProbe,CASES,TARGET
except ImportError:
    from local_probe import LocalProbe,CASES,TARGET
ROOT=Path(__file__).resolve().parents[1]


def loopback_interface(dumpcap):
    rows=interfaces(dumpcap)
    for row in rows:
        name=row['description'].lower()
        if 'npf_loopback' in name or 'adapter for loopback' in name:
            return row
    raise ValueError('未找到Npcap回环采集接口，请检查Npcap安装；本测试不使用WLAN。')


def run_case(case,destination,dumpcap,interface,*,capture_fn=capture,
             probe_factory=LocalProbe,seconds=5,warmup=.4):
    destination=Path(destination);destination.mkdir(parents=True,exist_ok=False)
    stop=threading.Event();done=threading.Event();state={};worker=None
    row={'case':case,'target':TARGET,'expected_rules':[CASES[case][2]] if CASES[case][2] else [],
         'actual_rules':[],'status':'INCONCLUSIVE','report':case+'/report.html'}
    try:
        with probe_factory(case) as probe:
            row['capture_filter']=probe.capture_filter
            def collect():
                try:
                    state['summary']=capture_fn(interface,destination,Config.from_dict({}),
                        seconds=seconds,dumpcap=dumpcap,capture_filter=probe.capture_filter,stop_event=stop)
                except Exception as error:state['error']=str(error)
                finally:done.set()
            worker=threading.Thread(target=collect,daemon=True);worker.start()
            ready_limit=time.monotonic()+8
            while not (destination/'capture.pcap').exists():
                if done.wait(.02):raise RuntimeError(state.get('error','采集在发流量前已结束。'))
                if time.monotonic()>ready_limit:raise RuntimeError('采集启动超时，未生成capture.pcap。')
            if done.wait(warmup):raise RuntimeError(state.get('error','采集在发流量前已结束。'))
            print('  已启动回环采集，正在发送本轮流量。',flush=True)
            stimulus=probe.run()
            (destination/'probe.json').write_text(json.dumps(stimulus,ensure_ascii=False,indent=2),encoding='utf-8')
            row['stimulus']=stimulus
            if not done.wait(seconds+10):raise RuntimeError('采集未按时结束，请查看本轮后端日志。')
            worker.join(timeout=1)
            if 'error' in state:raise RuntimeError(state['error'])
        summary=state['summary']
        alerts=json.loads((destination/'alerts.json').read_text(encoding='utf-8'))
        row['actual_rules']=sorted(summary['rules'])
        row['records']=summary['capture'].get('records',0)
        row['processed']=summary['processed_packets'];row['alert_count']=summary['alert_count']
        row['stimulus_complete']=stimulus.get('rate_stimulus_within_one_second',False)
        if case=='port_scan':row['stimulus_complete'] &= stimulus['tcp_main_phase_seconds']<=10
        if stimulus['udp_datagrams_in_main_phase']:
            row['stimulus_complete'] &= stimulus['udp_received_including_marker']==stimulus['udp_datagrams_in_main_phase']+1
        row['capture_complete']=summary['run_status']=='completed' and summary.get('session',{}).get('dumpcap_returncode')==0
        row['alert_addresses_match']=all(a['src']==TARGET and a['dst']==TARGET for a in alerts)
        row['expected_observed']=set(row['actual_rules'])==set(row['expected_rules'])
        if not row['stimulus_complete'] or not row['capture_complete'] or not row['processed']:
            row['message']='输入或采集没有完整完成，不能判定规则效果。'
        else:
            row['status']='PASS' if row['expected_observed'] and row['alert_addresses_match'] else 'FAIL'
            row['message']='与预期一致。' if row['status']=='PASS' else '实际告警与预期不一致，请核对本轮原始数据。'
    except Exception as error:
        row['message']=str(error)
    finally:
        stop.set()
        if worker:worker.join(timeout=8)
    (destination/'validation_case.json').write_text(json.dumps(row,ensure_ascii=False,indent=2),encoding='utf-8')
    return row


def save_index(output,rows):
    result={'software_version':__version__,'timestamp_utc':datetime.now(timezone.utc).isoformat(),
            'python':platform.python_version(),'platform':platform.platform(),
            'scope':'localhost controlled behavior; default IDS rules; no exploit or host compromise tested',
            'cases':rows,'passed':sum(r['status']=='PASS' for r in rows),'total':len(rows),
            'successful':bool(rows) and all(r['status']=='PASS' for r in rows)}
    (output/'validation.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    body=''
    for r in rows:
        values=[r['case'],', '.join(r['expected_rules']) or '无',', '.join(r['actual_rules']) or '无',r.get('records',0),r.get('processed',0),r['status'],r.get('message','')]
        link='<a href="'+escape(r['report'],quote=True)+'">报告</a>' if (output/r['report']).is_file() else '未生成，见说明'
        body+='<tr>'+''.join('<td>'+escape(str(v))+'</td>' for v in values)+'<td>'+link+'</td></tr>'
    (output/'validation.html').write_text('<!doctype html><meta charset="utf-8"><title>本机受控异常验收</title><style>body{font:16px/1.6 system-ui;margin:32px;color:#17324a}table{border-collapse:collapse}th,td{padding:10px;border:1px solid #ccd7e0}th{background:#edf3f7}</style><h1>本机受控异常验收</h1><p>程序版本'+escape(__version__)+'。PASS '+str(result['passed'])+'/'+str(result['total'])+'。结果来自本轮实际抓包；INCONCLUSIVE表示输入或捕获条件未满足。</p><table><tr><th>场景</th><th>预期规则</th><th>实际规则</th><th>记录</th><th>处理</th><th>结果</th><th>说明</th><th>详情</th></tr>'+body+'</table>',encoding='utf-8')
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description='自动完成回环采集、有限测试流量和告警核对，无需GUI手动配合')
    parser.add_argument('--dumpcap')
    parser.add_argument('--case',choices=['all',*CASES],default='all')
    parser.add_argument('-o','--output',type=Path)
    args=parser.parse_args(argv)
    output=args.output or ROOT/'output'/('local_validation_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    if output.exists():parser.error('输出目录已存在，请指定新目录。')
    try:
        adapter=loopback_interface(args.dumpcap)
        print('回环网卡：'+adapter['id']+' | '+adapter['description'],flush=True)
        output.mkdir(parents=True,exist_ok=False)
        names=list(CASES) if args.case=='all' else [args.case];rows=[]
        for i,case in enumerate(names,1):
            print(f'[{i}/{len(names)}] {case}：自动采集5秒。',flush=True)
            row=run_case(case,output/case,args.dumpcap,adapter['id']);rows.append(row)
            print('  '+row['status']+'；实际规则：'+str(row['actual_rules'])+'；'+row.get('message',''),flush=True)
            if row['status']=='INCONCLUSIVE' and not row.get('stimulus'):break
        result=save_index(output,rows)
        print('验收页：'+str((output/'validation.html').resolve()))
        print('请保留整个输出目录，内含原始抓包、探测记录和每轮报告。')
        return 0 if result['successful'] and len(rows)==len(names) else 2
    except (OSError,ValueError,KeyboardInterrupt) as error:
        print('未完成验收：'+str(error),file=sys.stderr);return 2

if __name__=='__main__':raise SystemExit(main())
