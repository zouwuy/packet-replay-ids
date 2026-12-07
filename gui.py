"""Tk desktop console. Detection runs in a worker; Tk is touched only by UI thread."""
from collections import deque
from datetime import datetime
import json
from pathlib import Path
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import webbrowser
from ids import __version__
from ids.engine import Config, Detector
from ids.live import capture, doctor, interfaces
from ids.service import analyze

ROOT=Path(__file__).resolve().parent

class EventMailbox:
    """Bounded UI preview; complete packets/alerts remain in export files."""
    def __init__(self):
        self.lock=threading.Lock()
        self.packets=deque(maxlen=200)
        self.alerts=deque(maxlen=1000)
        self.messages=deque()
        self.latest=None
    def put(self,event):
        with self.lock:
            if event['type']=='packet':
                self.latest=event
                self.packets.append(event['packet'])
                self.alerts.extend(event['alerts'])
            else:
                self.messages.append(event)
    def drain(self):
        with self.lock:
            value=self.latest,list(self.packets),list(self.alerts),list(self.messages)
            self.latest=None
            self.packets.clear();self.alerts.clear();self.messages.clear()
            return value

class Console:
    def __init__(self,window):
        self.window=window
        window.title(f'网络入侵检测系统 {__version__}')
        window.geometry('1120x780');window.minsize(940,650)
        self.mail=EventMailbox();self.stop=threading.Event();self.worker=None
        self.closing=False;self.report=None;self.alert_rows=deque(maxlen=1000)
        self.vars={k:tk.StringVar(value=v) for k,v in {
            'mode':'离线分析','source':str(ROOT/'data/mixed.pcap'),
            'output':str(ROOT/'output/gui'),'dumpcap':'','interface':'',
            'seconds':'30','speed':'10','filter':'','status':'就绪',
            'count':'记录 0   已处理 0   告警 0','rule':'全部规则','query':''}.items()}
        outer=ttk.Frame(window,padding=14);outer.pack(fill='both',expand=True)
        ttk.Label(outer,text='网络入侵检测控制台',font=('Microsoft YaHei',20,'bold')).pack(anchor='w')
        ttk.Label(outer,text='PCAP / PCAPNG · IPv4 / IPv6 · 六类规则 · 被动采集与事件回放').pack(anchor='w',pady=(2,8))
        settings=ttk.LabelFrame(outer,text='输入与会话',padding=8);settings.pack(fill='x')
        settings.columnconfigure(1,weight=1);settings.columnconfigure(3,weight=1)
        def entry(label,key,row,col=0,browse=None):
            ttk.Label(settings,text=label).grid(row=row,column=col,sticky='w',padx=4,pady=3)
            item=ttk.Entry(settings,textvariable=self.vars[key]);item.grid(row=row,column=col+1,sticky='ew',padx=4)
            if browse:
                ttk.Button(settings,text='浏览',command=lambda:self.choose(key,browse)).grid(row=row,column=col+2,padx=4)
            return item
        ttk.Label(settings,text='运行方式').grid(row=0,column=0,sticky='w',padx=4)
        ttk.Combobox(settings,textvariable=self.vars['mode'],values=['离线分析','定时回放','实时采集'],state='readonly',width=15).grid(row=0,column=1,sticky='w',padx=4)
        ttk.Button(settings,text='检查采集环境',command=self.check).grid(row=0,column=3,sticky='w')
        entry('抓包文件','source',1,browse='file')
        entry('输出目录','output',2,browse='dir')
        entry('dumpcap 路径（可空）','dumpcap',3,browse='file')
        ttk.Label(settings,text='本机网卡').grid(row=4,column=0,sticky='w',padx=4)
        self.interface=ttk.Combobox(settings,textvariable=self.vars['interface'],state='readonly')
        self.interface.grid(row=4,column=1,sticky='ew',padx=4)
        ttk.Button(settings,text='刷新网卡',command=self.refresh).grid(row=4,column=2,padx=4)
        line=ttk.Frame(settings);line.grid(row=5,column=0,columnspan=5,sticky='ew',pady=4)
        for label,key,width in [('采集时长(s)','seconds',8),('回放倍速','speed',8),('采集过滤器(BPF)','filter',35)]:
            ttk.Label(line,text=label).pack(side='left',padx=4)
            ttk.Entry(line,textvariable=self.vars[key],width=width).pack(side='left',padx=4)
        actions=ttk.Frame(outer);actions.pack(fill='x',pady=8)
        self.start_button=ttk.Button(actions,text='开始',command=self.start);self.start_button.pack(side='left')
        self.stop_button=ttk.Button(actions,text='停止并导出',command=self.stop.set,state='disabled');self.stop_button.pack(side='left',padx=6)
        self.report_button=ttk.Button(actions,text='打开报告',command=self.open_report,state='disabled');self.report_button.pack(side='left')
        ttk.Label(actions,textvariable=self.vars['count'],font=('Microsoft YaHei',11,'bold')).pack(side='right')
        tabs=ttk.Notebook(outer);tabs.pack(fill='both',expand=True)
        alerts=ttk.Frame(tabs);packets=ttk.Frame(tabs);rules=ttk.Frame(tabs);logs=ttk.Frame(tabs)
        for box,name in [(alerts,'告警监视'),(packets,'数据包预览'),(rules,'规则配置'),(logs,'运行日志')]:tabs.add(box,text=name)
        filters=ttk.Frame(alerts);filters.pack(fill='x',pady=4)
        cb=ttk.Combobox(filters,textvariable=self.vars['rule'],values=['全部规则']+list(Detector.NAMES),state='readonly',width=17);cb.pack(side='left',padx=4);cb.bind('<<ComboboxSelected>>',lambda _:self.show_alerts())
        ttk.Entry(filters,textvariable=self.vars['query']).pack(side='left',padx=4)
        self.vars['query'].trace_add('write',lambda *_:self.show_alerts())
        ttk.Label(filters,text='筛选源/目标地址；界面最多显示最近1000条，导出保留完整记录').pack(side='left')
        self.alert_tree=self.tree(alerts,['编号','规则','源地址','目标地址','触发包','依据'])
        self.packet_tree=self.tree(packets,['包号','时间戳','协议','源地址','源端口','目标地址','目标端口'])
        rule_actions=ttk.Frame(rules);rule_actions.pack(fill='x')
        ttk.Button(rule_actions,text='载入配置',command=self.load_config).pack(side='left',padx=4,pady=4)
        ttk.Button(rule_actions,text='校验并保存',command=self.save_config).pack(side='left',padx=4)
        ttk.Label(rule_actions,text='开始时使用此处的JSON；白名单支持IPv4/IPv6 CIDR。').pack(side='left')
        self.config_text=tk.Text(rules,wrap='none',font=('Consolas',11));self.config_text.pack(fill='both',expand=True)
        self.config_text.insert('1.0',(ROOT/'config/default.json').read_text(encoding='utf-8'))
        self.log_text=tk.Text(logs,wrap='word',state='disabled');self.log_text.pack(fill='both',expand=True)
        ttk.Label(outer,textvariable=self.vars['status'],wraplength=1050).pack(anchor='w',pady=(6,0))
        ttk.Label(outer,text='告警需要人工核查；分片和TCP流重组、应用载荷检测不在本版范围。实时采集依赖Wireshark/Npcap。').pack(anchor='w')
        window.protocol('WM_DELETE_WINDOW',self.close)
        window.after(100,self.poll)
    def tree(self,parent,columns):
        frame=ttk.Frame(parent);frame.pack(fill='both',expand=True)
        tree=ttk.Treeview(frame,columns=columns,show='headings')
        for name in columns:
            tree.heading(name,text=name);tree.column(name,width=135,stretch=True)
        scroll=ttk.Scrollbar(frame,orient='vertical',command=tree.yview);tree.configure(yscrollcommand=scroll.set)
        horizontal=ttk.Scrollbar(frame,orient='horizontal',command=tree.xview);tree.configure(xscrollcommand=horizontal.set)
        scroll.pack(side='right',fill='y');horizontal.pack(side='bottom',fill='x');tree.pack(fill='both',expand=True)
        return tree
    def choose(self,key,kind):
        value=filedialog.askdirectory() if kind=='dir' else filedialog.askopenfilename()
        if value:self.vars[key].set(value)
    def config(self):return Config.from_dict(json.loads(self.config_text.get('1.0','end')))
    def load_config(self):
        path=filedialog.askopenfilename(filetypes=[('JSON','*.json')])
        if not path:return
        try:
            data=Path(path).read_text(encoding='utf-8-sig');Config.from_dict(json.loads(data))
            self.config_text.delete('1.0','end');self.config_text.insert('1.0',data)
        except Exception as error:messagebox.showerror('配置无效',str(error))
    def save_config(self):
        try:
            config=self.config()
            path=filedialog.asksaveasfilename(defaultextension='.json',initialfile='custom.json')
            if path:Path(path).write_text(json.dumps(config.__dict__,ensure_ascii=False,indent=2),encoding='utf-8')
        except Exception as error:messagebox.showerror('配置无效',str(error))
    def background(self,kind,fn):
        def work():
            try:self.mail.put({'type':kind,'value':fn()})
            except Exception as error:self.mail.put({'type':'notice','value':str(error)})
        threading.Thread(target=work,daemon=True).start()
    def refresh(self):
        value=self.vars['dumpcap'].get() or None
        self.background('interfaces',lambda:interfaces(value))
    def check(self):
        value=self.vars['dumpcap'].get() or None
        self.background('notice',lambda:json.dumps(doctor(value),ensure_ascii=False,indent=2))
    def start(self):
        if self.worker and self.worker.is_alive():return
        try:
            config=self.config();mode=self.vars['mode'].get();source=self.vars['source'].get()
            output=Path(self.vars['output'].get()).resolve()
            speed=float(self.vars['speed'].get());seconds=float(self.vars['seconds'].get())
            interface=self.vars['interface'].get().split(' | ',1)[0]
            dumpcap=self.vars['dumpcap'].get() or None;capture_filter=self.vars['filter'].get()
            if mode=='实时采集':
                if not interface:raise ValueError('请先刷新并选择本机网卡。')
                output=output/('live_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
        except Exception as error:messagebox.showerror('无法开始',str(error));return
        self.stop=threading.Event();self.mail=EventMailbox();self.alert_rows.clear()
        self.log('\n=== '+datetime.now().strftime('%Y-%m-%d %H:%M:%S')+' '+mode+' ===')
        self.log('输出目录：'+str(output))
        self.report=None
        self.alert_tree.delete(*self.alert_tree.get_children());self.packet_tree.delete(*self.packet_tree.get_children())
        self.start_button.config(state='disabled');self.stop_button.config(state='normal');self.report_button.config(state='disabled')
        self.vars['status'].set(f'正在{mode}，输出目录：{output}');self.vars['count'].set('记录 0   已处理 0   告警 0')
        def work():
            try:
                if mode=='实时采集':capture(interface,output,config,seconds=seconds,capture_filter=capture_filter,dumpcap=dumpcap,on_event=self.mail.put,stop_event=self.stop)
                else:analyze(source,output,config,on_event=self.mail.put,stop_event=self.stop,replay_speed=speed if mode=='定时回放' else 0,mode='replay' if mode=='定时回放' else 'offline')
            except Exception as error:self.mail.put({'type':'error','value':str(error)})
        self.worker=threading.Thread(target=work,daemon=True);self.worker.start()
    def show_alerts(self):
        self.alert_tree.delete(*self.alert_tree.get_children())
        rule=self.vars['rule'].get();query=self.vars['query'].get().strip()
        for a in self.alert_rows:
            if rule!='全部规则' and a['rule']!=rule:continue
            if query and not any(query in value for value in [a['src'],*a['targets']]):continue
            self.alert_tree.insert('', 'end',values=(a['id'],a['name'],a['src'],', '.join(a['targets']),a['packet_number'],a['reason']))
    def log(self,text):
        self.log_text.config(state='normal');self.log_text.insert('end',str(text)+'\n');
        if int(self.log_text.index('end-1c').split('.')[0])>3000:self.log_text.delete('1.0','1000.0')
        self.log_text.see('end');self.log_text.config(state='disabled')
    def open_report(self):
        if self.report:webbrowser.open(self.report.as_uri())
    def poll(self):
        latest,packets,alerts,messages=self.mail.drain()
        if latest:self.vars['count'].set(f"记录 {latest['records']}   已处理 {latest['parsed']}   告警 {latest['alert_count']}")
        for p in packets:self.packet_tree.insert('','end',values=(p['number'],f"{p['timestamp']:.6f}",p['protocol'],p['src'],p['sport'],p['dst'],p['dport']))
        children=self.packet_tree.get_children()
        if len(children)>200:self.packet_tree.delete(*children[:-200])
        if alerts:
            self.alert_rows.extend(alerts);self.show_alerts()
            for a in alerts:self.log(f"[告警 {a['id']}] {a['name']} {a['src']} → {a['targets']}")
        for message in messages:
            kind=message['type']
            if kind=='interfaces':
                values=[r['id']+' | '+r['description'] for r in message['value']]
                self.interface['values']=values
                if self.vars['interface'].get() not in values:self.vars['interface'].set('')
                self.log('网卡列表已刷新，请选择实际联网的WLAN或以太网网卡。')
            elif kind in ('complete','error'):
                self.start_button.config(state='normal');self.stop_button.config(state='disabled')
                if kind=='complete':
                    s=message['summary'];self.report=Path(message['report']);self.report_button.config(state='normal')
                    self.vars['count'].set(f"记录 {s['capture'].get('records',0)}   已处理 {s['processed_packets']}   告警 {s['alert_count']}")
                    self.vars['status'].set(s['coverage_message']);self.log(f"{s['run_status']}：{self.report}")
                else:
                    self.vars['status'].set(message['value']);self.log('[本轮失败] '+message['value'])
                    if not self.closing:messagebox.showerror('本轮未生成报告',message['value']+'\n实时模式的原始capture.pcap和采集日志保留在本轮输出目录。')
            else:self.log(message.get('value',''))
        if self.closing and (not self.worker or not self.worker.is_alive()):self.window.destroy();return
        self.window.after(100,self.poll)
    def close(self):
        if self.worker and self.worker.is_alive():
            self.closing=True;self.stop.set();self.vars['status'].set('正在停止并保存结果……')
        else:self.window.destroy()

def main():
    window=tk.Tk();Console(window);window.mainloop()

if __name__=='__main__':main()
