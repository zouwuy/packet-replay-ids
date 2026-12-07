"""Scenario-level evaluation with independent semantic labels, including FP/FN."""
import json
from pathlib import Path
import platform
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ids import __version__
from ids.engine import Config, Detector
from ids.pcap import PcapReader

ROOT = Path(__file__).resolve().parents[1]


def evaluate(directory=None, config=None):
    directory = Path(directory or ROOT/'data')
    config = config or Config.from_dict({})
    labels = json.loads((directory/'labels.json').read_text(encoding='utf-8'))
    tp=fp=tn=fn=0
    rows=[]
    for case in labels['scenarios']:
        detector = Detector(config)
        for packet in PcapReader(directory/case['file'],config.max_packets):
            detector.process(packet)
        positive = bool(detector.alerts)
        if case['attack'] and positive:
            tp += 1
        elif case['attack']:
            fn += 1
        elif positive:
            fp += 1
        else:
            tn += 1
        rows.append({**case,'predicted_attack':positive,'rules':sorted(set(a['rule'] for a in detector.alerts)),
                     'target_rule_detected':case['target_rule'] in {a['rule'] for a in detector.alerts} if case['attack'] else None})
    precision = tp/(tp+fp) if tp+fp else 0
    recall = tp/(tp+fn) if tp+fn else 0
    return {'software_version':__version__,'unit':'scenario-level binary classification; any alert = positive',
            'data_origin':labels['origin'],'python':platform.python_version(),'platform':platform.platform(),
            'config':config.__dict__, 'TP':tp,'FP':fp,'TN':tn,'FN':fn,
            'precision':precision,'recall':recall,
            'f1':2*precision*recall/(precision+recall) if precision+recall else 0,
            'false_positive_rate':fp/(fp+tn) if fp+tn else 0,
            'accuracy':(tp+tn)/(tp+fp+tn+fn),'scenarios':rows}


if __name__ == '__main__':
    result = evaluate()
    (ROOT/'evidence').mkdir(exist_ok=True)
    (ROOT/'evidence/evaluation.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in result.items() if k not in ('scenarios','config')},ensure_ascii=False,indent=2))
