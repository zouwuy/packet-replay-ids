"""Finite, localhost-only traffic for testing the IDS capture-to-alert path."""
import argparse
from contextlib import ExitStack
from datetime import datetime,timezone
import json
from pathlib import Path
import platform
import socket
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
TARGET='127.0.0.1'
CASES={'normal':(3,3,None),'port_scan':(12,0,'PORT_SCAN'),
       'syn_rate':(1,0,'SYN_RATE'),'udp_rate':(0,150,'UDP_RATE')}

class LocalProbe:
    def __init__(self,case):
        if case not in CASES:raise ValueError('未知测试场景')
        self.case=case;self.stack=ExitStack();self.listeners=[];self.received=[]
        self.stop=threading.Event();self.receiver=None;self.udp=None
        try:
            tcp_ports,udp_count,self.expected=CASES[case]
            for _ in range(tcp_ports):
                server=self.stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_STREAM))
                server.bind((TARGET,0));server.listen(2);server.settimeout(2)
                self.listeners.append(server)
            if udp_count:
                self.udp=self.stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
                self.udp.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1024*1024)
                self.udp.bind((TARGET,0));self.udp.settimeout(.05)
        except Exception:
            self.stack.close();raise
    @property
    def ports(self):return [s.getsockname()[1] for s in self.listeners]
    @property
    def udp_port(self):return self.udp.getsockname()[1] if self.udp else None
    @property
    def capture_filter(self):
        groups=[]
        if self.ports:groups.append('(tcp and ('+' or '.join('port '+str(p) for p in self.ports)+'))')
        if self.udp_port:groups.append('(udp and port '+str(self.udp_port)+')')
        return 'host '+TARGET+' and ('+' or '.join(groups)+')'
    def connect(self,server):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as client:
            client.settimeout(2);client.connect((TARGET,server.getsockname()[1]))
            connection,_=server.accept()
            connection.close()
    def run(self):
        started=datetime.now(timezone.utc).isoformat()
        connections=60 if self.case=='syn_rate' else len(self.listeners)
        udp_count=CASES[self.case][1]
        if self.udp:
            def receive():
                while not self.stop.is_set():
                    try:
                        data,source=self.udp.recvfrom(256)
                        if source[0]==TARGET and data.startswith(b'ISSA_LAB4:'):self.received.append(data)
                    except socket.timeout:pass
            self.receiver=threading.Thread(target=receive,daemon=True);self.receiver.start()
        begin=time.perf_counter()
        for i in range(connections):self.connect(self.listeners[i%len(self.listeners)])
        tcp_seconds=time.perf_counter()-begin
        udp_seconds=0
        if self.udp:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
                begin=time.perf_counter()
                for i in range(udp_count):sender.sendto(('ISSA_LAB4:'+str(i)).encode(),(TARGET,self.udp_port))
                udp_seconds=time.perf_counter()-begin
                # An explicit, separately counted marker advances the bounded replay
                # buffer after an idle burst; it is not included in burst timing.
                time.sleep(.2);sender.sendto(b'ISSA_LAB4:END',(TARGET,self.udp_port))
                limit=time.monotonic()+2
                while len(self.received)<udp_count+1 and time.monotonic()<limit:time.sleep(.01)
        else:
            time.sleep(.2);self.connect(self.listeners[-1])
        within_window=(tcp_seconds<1 if self.case=='syn_rate' else udp_seconds<1 if self.case=='udp_rate' else True)
        return {'tool':'local_probe','case':self.case,'target':TARGET,'expected_rule':self.expected,
                'started_utc':started,'python':platform.python_version(),'platform':platform.platform(),
                'tcp_destination_ports':self.ports,'udp_destination_port':self.udp_port,
                'tcp_connections_in_main_phase':connections,'tcp_main_phase_seconds':tcp_seconds,
                'udp_datagrams_in_main_phase':udp_count,'udp_main_phase_seconds':udp_seconds,
                'udp_received_including_marker':len(self.received),
                'post_burst_marker_count':1,'rate_stimulus_within_one_second':within_window,
                'capture_filter':self.capture_filter,
                'interpretation':'controlled local behavior pattern; no vulnerability exploitation or compromise tested'}
    def close(self):
        self.stop.set()
        if self.receiver:self.receiver.join(timeout=1)
        self.stack.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()

def main(argv=None):
    parser=argparse.ArgumentParser(description='仅向127.0.0.1产生有限测试流量；不接受远程目标参数')
    parser.add_argument('--case',choices=list(CASES),default='port_scan')
    parser.add_argument('--no-wait',action='store_true',help='直接发送，供已有采集流程或自动验证使用')
    parser.add_argument('-o','--output',type=Path)
    args=parser.parse_args(argv)
    output=args.output or ROOT/'output/local_probe'/f"{args.case}_{datetime.now():%Y%m%d_%H%M%S_%f}.json"
    if output.exists():parser.error('输出记录已存在，请使用新路径。')
    try:
        with LocalProbe(args.case) as probe:
            print('场景：'+args.case+'；目标固定为127.0.0.1',flush=True)
            print('预期：'+(probe.expected or '不产生告警'),flush=True)
            print('请在控制台选择实时采集和Adapter for loopback traffic capture。',flush=True)
            print('将下面一整行复制到采集过滤器(BPF)：',flush=True)
            print(probe.capture_filter,flush=True)
            if not args.no_wait:input('控制台点击“开始”后，回到此终端按Enter发送测试流量：')
            result=probe.run()
        output.parent.mkdir(parents=True,exist_ok=True)
        output.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
        print(json.dumps(result,ensure_ascii=False,indent=2))
        print('探测记录：'+str(output.resolve()))
        print('等待控制台采集结束，核对报告中的规则、127.0.0.1和上述目标端口。')
        if not result['rate_stimulus_within_one_second']:
            print('本次突发耗时超过1秒，输入未满足默认速率测试条件，不能据此判定检测失败。')
            return 3
        return 0
    except (OSError,ValueError,EOFError,KeyboardInterrupt) as error:
        print('本机探测未完成：'+str(error));return 2

if __name__=='__main__':raise SystemExit(main())
