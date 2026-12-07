"""Acceptance checks for all six rules using the existing offline fixtures."""
from datetime import datetime,timezone
from html import escape
import json
from pathlib import Path
import platform
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ids import __version__
from ids.service import analyze
ROOT=Path(__file__).resolve().parents[1]
CASES=[('normal_tcp.pcap',set(),'正常TCP'),('normal_udp.pcap',set(),'正常UDP'),
 ('normal_icmp.pcap',set(),'正常ICMP'),('port_scan.pcap',{'PORT_SCAN'},'垂直扫描'),
 ('slow_port_scan.pcap',{'SLOW_SCAN'},'慢速扫描'),('horizontal_scan.pcap',{'HOST_SCAN'},'横向扫描'),
 ('syn_burst.pcap',{'SYN_RATE'},'SYN突发'),('udp_burst.pcap',{'UDP_RATE'},'UDP突发'),
 ('icmp_burst.pcap',{'ICMP_RATE'},'ICMP突发'),('ipv6_port_scan.pcapng',{'PORT_SCAN'},'IPv6 PCAPNG扫描'),
 ('retransmission_burst.pcap',set(),'相同SYN去重'),('ack_many_ports.pcap',set(),'ACK不计初始SYN扫描'),
 ('benign_diagnostic_burst.pcap',{'ICMP_RATE'},'已知误报对照')]

def main():
    output=ROOT/'output'/('sample_acceptance_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    output.mkdir(parents=True,exist_ok=False);rows=[]
    for file,expected,label in CASES:
        destination=output/Path(file).stem
        summary=analyze(ROOT/'data'/file,destination)
        actual=set(summary['rules']);passed=actual==expected
        row={'file':file,'case':label,'expected_rules':sorted(expected),'actual_rules':sorted(actual),
             'passed':passed,'records':summary['capture']['records'],'alerts':summary['alert_count'],
             'report':destination.name+'/report.html'}
        rows.append(row)
        print(('PASS' if passed else 'FAIL')+' '+label+' '+str(sorted(actual)),flush=True)
    result={'software_version':__version__,'timestamp_utc':datetime.now(timezone.utc).isoformat(),
            'python':platform.python_version(),'platform':platform.platform(),'cases':rows,
            'passed':sum(r['passed'] for r in rows),'total':len(rows),
            'scope':'synthetic fixture acceptance, not independent real-world detection accuracy'}
    (output/'acceptance.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    body=''.join('<tr>'+''.join('<td>'+escape(str(v))+'</td>' for v in [r['case'],', '.join(r['expected_rules']) or '无',', '.join(r['actual_rules']) or '无',r['records'],r['alerts'],'PASS' if r['passed'] else 'FAIL'])+'<td><a href="'+escape(r['report'],quote=True)+'">报告</a></td></tr>' for r in rows)
    (output/'acceptance.html').write_text('<!doctype html><meta charset="utf-8"><title>规则样本验收</title><style>body{font:16px/1.6 system-ui;margin:32px;color:#17324a}table{border-collapse:collapse}th,td{padding:10px;border:1px solid #ccd7e0}th{background:#edf3f7}</style><h1>规则样本验收</h1><p>版本'+escape(__version__)+'，通过'+str(result['passed'])+'/'+str(result['total'])+'。本表验证既定样本的预期行为，不代表独立测试准确率。已知误报行PASS表示程序仍如实暴露该误报。</p><table><tr><th>场景</th><th>预期规则</th><th>实际规则</th><th>包数</th><th>告警数</th><th>结果</th><th>详情</th></tr>'+body+'</table>',encoding='utf-8')
    print('验收页：'+str((output/'acceptance.html').resolve()))
    return 0 if result['passed']==result['total'] else 1
if __name__=='__main__':raise SystemExit(main())
