"""End-to-end parse, detect, and packet CSV export benchmark (no network)."""
import json
from pathlib import Path
import platform
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ids import __version__
from ids.service import analyze
from tools.make_samples import frame, write_pcap

ROOT=Path(__file__).resolve().parents[1]


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp:
        source=Path(temp)/'benchmark.pcap'
        # Low-rate, normal ACK traffic; does not measure a worst-case attack workload.
        packet=frame(flags=16)
        write_pcap(source,((1700000000+i*.001,packet) for i in range(20000)))
        result=analyze(source,Path(temp)/'output')
    evidence={'software_version':__version__,'python':platform.python_version(),'platform':platform.platform(),
              'workload':'20000 identical-size TCP ACK packets; generated locally; no alert workload',
              'records':result['capture']['records'], 'seconds':result['processing_seconds'],
              'records_per_second':result['records_per_second'],
              'timing_scope':'PCAP reading + parsing + detection + packets.csv; excludes hash/HTML and startup'}
    (ROOT/'evidence').mkdir(exist_ok=True)
    (ROOT/'evidence/benchmark.json').write_text(json.dumps(evidence,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(evidence,ensure_ascii=False,indent=2))
