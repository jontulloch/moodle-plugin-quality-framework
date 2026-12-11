"""Shared scanner execution and explicitly scoped, short-lived inventory reuse."""
import copy
import json
import subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
_session=False
_inventory={}
metrics={"phpProcesses":0,"inventoryCacheHits":0}

def start_session():
    global _session
    _session=True
    _inventory.clear()
    for key in metrics:
        metrics[key]=0

def end_session():
    global _session
    _session=False
    _inventory.clear()

def php(script,*args,timeout=60):
    metrics["phpProcesses"]+=1
    p=subprocess.run(["php",str(ROOT/"security"/script),*(str(a) for a in args)],capture_output=True,text=True,timeout=timeout)
    if p.returncode:
        raise ValueError("Static scanner execution failed")
    return json.loads(p.stdout)

def inventory_call(path):
    # Cache only the fixed normal fixture in an explicitly started session.
    # Do not resolve symlinks before invoking the inventory's own safety checks.
    key=str(path)
    reusable=_session and key=="fixtures/local_qualitytest"
    if reusable and key in _inventory:
        metrics["inventoryCacheHits"]+=1
        return copy.deepcopy(_inventory[key])
    data=php("entrypoint_inventory.php",ROOT/path)
    if reusable:
        _inventory[key]=copy.deepcopy(data)
    return data

def inspect(script,path,*args):
    return php(script,path,*args,timeout=30)
