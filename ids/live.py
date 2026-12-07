"""Passive local capture with dumpcap; consume a growing capture file in real time."""
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
from .engine import Config
from .pcap import CaptureError, PcapReader
from .service import analyze


def find_dumpcap(explicit=None):
    if explicit and not Path(explicit).is_file():
        raise CaptureError('指定的dumpcap路径不存在：'+str(explicit))
    candidates = [explicit,os.environ.get('ISSA_DUMPCAP'),shutil.which('dumpcap')]
    for key in ('ProgramFiles','ProgramFiles(x86)'):
        base=os.environ.get(key)
        if base:
            candidates.append(str(Path(base)/'Wireshark/dumpcap.exe'))
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise CaptureError('未找到dumpcap。实时采集需安装Wireshark及Npcap，或用--dumpcap指定dumpcap.exe；离线与回放不需要它。')


def interfaces(explicit=None):
    executable=find_dumpcap(explicit)
    try:
        result=subprocess.run([executable,'-D'],capture_output=True,timeout=8)
    except (OSError,subprocess.TimeoutExpired) as error:
        raise CaptureError(f'网卡枚举失败：{error}') from error
    text=(result.stdout+result.stderr).decode('utf-8',errors='replace')
    if result.returncode:
        raise CaptureError('网卡枚举失败，请检查Npcap或抓包权限：'+text[-3000:])
    rows=[]
    for line in result.stdout.decode('utf-8',errors='replace').splitlines():
        match=re.match(r'^(\d+)\.\s+(.+)$',line)
        if match:
            rows.append({'id':match[1],'description':match[2]})
    if not rows:
        raise CaptureError('未发现可采集网卡，请检查Npcap安装和抓包权限。')
    return rows


def doctor(explicit=None):
    result={'offline_ready':True,'live_ready':False,'dumpcap':None,'interfaces':[]}
    try:
        result['dumpcap']=find_dumpcap(explicit)
        result['interfaces']=interfaces(result['dumpcap'])
        result['live_ready']=True
    except CaptureError as error:
        result['message']=str(error)
    return result


class GrowingFile:
    """Return exactly n bytes while the writer is alive, or its final short tail."""
    def __init__(self, path, process):
        self.file=Path(path).open('rb')
        self.process=process

    def read(self, size):
        chunks=[]
        remaining=size
        while remaining:
            data=self.file.read(remaining)
            if data:
                chunks.append(data);remaining-=len(data)
            elif self.process.poll() is not None:
                break
            else:
                time.sleep(.02)
        return b''.join(chunks)

    def tell(self):
        return self.file.tell()

    def close(self):
        self.file.close()


def capture(interface, output, config=None, *, seconds=30, capture_filter='',
            dumpcap=None, on_event=None, stop_event=None, command_prefix=None):
    config=config or Config.from_dict({})
    if type(seconds) not in (int,float) or not math.isfinite(seconds) or not .05 <= seconds <= 3600:
        raise ValueError('采集时长必须在0.05至3600秒之间。')
    interface=str(interface).strip()
    if not interface or interface.startswith(('-', 'rpcap:', 'TCP@', '\\\\.\\pipe\\')):
        raise ValueError('请选择本机网卡编号或名称。')
    output=Path(output).resolve()
    raw=output/'capture.pcap'
    if raw.exists():
        raise ValueError('该目录已有capture.pcap，请使用新的采集输出目录。')
    prefix=list(command_prefix) if command_prefix else [find_dumpcap(dumpcap)]
    output.mkdir(parents=True,exist_ok=True)
    stop_event=stop_event or threading.Event()
    command=prefix+['-i',interface,'-p','-P','-s','65535','-a',f'duration:{seconds:g}',
                    '-c',str(config.max_packets),'-w',str(raw)]
    if capture_filter:
        command+=['-f',capture_filter]
    state={'stopped_by_user':False,'watchdog_timeout':False}
    process=None
    watcher=None
    stream=None
    def end_process():
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill();process.wait(timeout=2)
    try:
        with (output/'capture_stderr.log').open('wb') as errors:
            process=subprocess.Popen(command,stdout=subprocess.DEVNULL,stderr=errors,
                                     creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            start=time.monotonic()
            def watch():
                while process.poll() is None:
                    if stop_event.wait(.02):
                        state['stopped_by_user']=True
                        end_process();return
                    if time.monotonic()-start > seconds+8:
                        state['watchdog_timeout']=True
                        end_process();return
            watcher=threading.Thread(target=watch,daemon=True);watcher.start()
            while not raw.exists() and process.poll() is None:
                time.sleep(.02)
            if not raw.exists():
                process.wait(timeout=2)
                message=(output/'capture_stderr.log').read_text(encoding='utf-8',errors='replace')
                raise CaptureError('采集启动失败：'+message[-3000:])
            stream=GrowingFile(raw,process)
            reader=PcapReader(raw,config.max_packets,stream=stream,allow_incomplete_tail=True,reorder_window_seconds=.1)
            def finalize(reader):
                # Stop the writer before hashing the saved input.
                if stop_event.is_set():
                    state['stopped_by_user']=True
                if process.poll() is None:
                    end_process()
                process.wait(timeout=3)
                watcher.join(timeout=3)
                stream.close()
                tail=(output/'capture_stderr.log').read_text(encoding='utf-8',errors='replace')[-6000:]
                if state['watchdog_timeout'] or (process.returncode and not state['stopped_by_user']):
                    raise CaptureError('采集后端异常结束，原始文件和日志已保留：'+tail)
                # A termination can interrupt the final write. Keep complete records only.
                validator=PcapReader(raw,config.max_packets,allow_incomplete_tail=True,reorder_window_seconds=.1)
                for _ in validator:
                    pass
                removed=raw.stat().st_size-validator.last_complete_offset if validator.truncated_tail else 0
                if removed:
                    with raw.open('r+b') as file:
                        file.truncate(validator.last_complete_offset)
                return {**state,'dumpcap_returncode':process.returncode,
                        'capture_file':str(raw),'capture_records_saved':validator.stats['records'],
                        'discarded_incomplete_tail_bytes':removed,
                        'driver_diagnostics':tail,
                        'driver_drop_count':'see capture_stderr.log; not assumed zero'}
            return analyze(raw,output,config,on_event=on_event,stop_event=stop_event,
                           reader=reader,mode='live',finalize_source=finalize,
                           session_info={'interface':interface,'duration_limit_seconds':seconds,
                                         'capture_filter':capture_filter,'promiscuous':False})
    finally:
        end_process()
        if watcher:
            watcher.join(timeout=3)
        if stream:
            stream.close()
