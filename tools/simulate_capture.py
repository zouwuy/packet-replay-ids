"""Exercise the live pipeline with a local file writer, without a capture driver."""
import json
from pathlib import Path
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ids.live import capture
from ids.engine import Config
from tools.make_samples import frame, write_pcap
ROOT=Path(__file__).resolve().parents[1]

def main():
    output=ROOT/'output/live_simulation'
    if (output/'capture.pcap').exists():
        print('已有演示结果，请删除output/live_simulation或移到其他目录后再运行。');return 2
    observed=[]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);source=root/'input.pcap';script=root/'writer.py'
        write_pcap(source,[(1700020000+i*.05,frame('ICMP')) for i in range(40)])
        script.write_text('''import pathlib,struct,sys,time
raw=pathlib.Path(sys.argv[1]).read_bytes()
output=pathlib.Path(sys.argv[sys.argv.index('-w')+1])
with output.open('wb') as stream:
    stream.write(raw[:24]);stream.flush();pos=24
    while pos<len(raw):
        size=16+struct.unpack_from('<I',raw,pos+8)[0]
        stream.write(raw[pos:pos+size]);stream.flush();pos+=size;time.sleep(.01)
(output.parent/'writer_completed.txt').write_text('completed')
''',encoding='utf-8')
        def event(e):
            if e.get('alerts'):
                observed.append(not (output/'writer_completed.txt').exists())
                print('[模拟实时告警]',e['alerts'][0]['name'],flush=True)
        result=capture('simulation',output,Config.from_dict({'icmp_packets':10}),seconds=5,
                       command_prefix=[sys.executable,str(script),str(source)],on_event=event)
    evidence={'software_version':result['software_version'],'validation':'local writer simulation; no NIC or driver tested',
              'alerts_before_writer_completion':all(observed) and bool(observed),
              'processed_packets':result['processed_packets'],'alert_count':result['alert_count'],
              'python':result['python'],'platform':result['platform']}
    (ROOT/'evidence').mkdir(exist_ok=True)
    (ROOT/'evidence/live_simulation.json').write_text(json.dumps(evidence,indent=2),encoding='utf-8')
    print(json.dumps(evidence,ensure_ascii=False,indent=2));return 0
if __name__=='__main__':raise SystemExit(main())
