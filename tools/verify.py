"""Run regression tests and preserve their actual output and environment."""
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import platform
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ids import __version__


if __name__ == '__main__':
    stream=io.StringIO()
    suite=unittest.defaultTestLoader.discover(str(ROOT/'tests'))
    result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
    (ROOT/'evidence').mkdir(exist_ok=True)
    (ROOT/'evidence/tests.txt').write_text(stream.getvalue(),encoding='utf-8')
    metadata={'software_version':__version__,'timestamp_utc':datetime.now(timezone.utc).isoformat(),'python':platform.python_version(),
              'platform':platform.platform(),'tests':result.testsRun,'failures':len(result.failures),
              'errors':len(result.errors),'successful':result.wasSuccessful()}
    (ROOT/'evidence/tests.json').write_text(json.dumps(metadata,indent=2),encoding='utf-8')
    print(stream.getvalue())
    print(json.dumps(metadata,indent=2))
    raise SystemExit(0 if result.wasSuccessful() else 1)
