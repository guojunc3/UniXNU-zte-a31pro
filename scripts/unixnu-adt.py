#!/usr/bin/env python3
"""A31 Pro CLI entry: apply the device ADT converter patch in isolation.

Use instead of the upstream unixnu entry for payload/release commands until
upstream exports AAPL,phandle. All CLI arguments remain the official ones.
The upstream checkout is never modified.
"""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

DEVICE = Path(__file__).resolve().parents[1]
ROOT = DEVICE.parents[1]
UPSTREAM = ROOT / 'upstream/UniXNU'
sys.path.insert(0, str(UPSTREAM/'scripts'))
with tempfile.TemporaryDirectory(prefix='a31-adt-') as td:
    temp = Path(td)
    target = temp/'scripts/unixnu/devicetree.py'
    target.parent.mkdir(parents=True)
    shutil.copyfile(UPSTREAM/'scripts/unixnu/devicetree.py',target)
    subprocess.run(['patch','--batch','--forward','-p1','-d',str(temp),'-i',
                    str(DEVICE/'patches/tools/adt-handoff.patch')],check=True)
    import unixnu
    spec = importlib.util.spec_from_file_location('unixnu.devicetree',target)
    module = importlib.util.module_from_spec(spec)
    sys.modules['unixnu.devicetree'] = module
    spec.loader.exec_module(module)
    unixnu.devicetree = module
    from unixnu.cli import main
    main()
