"""Validate actual pilot Behat output, including the accessibility-enabled flag."""
import json
import re
import sys
from pathlib import Path

def parse(log):
    text=re.sub(r"\x1b\[[0-9;]*m","",log)
    enabled=re.findall(r"^\s*- Accessibility: (Yes|No)\s*$",text,re.M)
    scenarios=re.findall(r"^\s*(\d+) scenarios? \((\d+) passed\)\s*$",text,re.M)
    steps=re.findall(r"^\s*(\d+) steps? \((\d+) passed\)\s*$",text,re.M)
    return {"axeEnabled":enabled==["Yes"],"scenarios":1 if scenarios==[("1","1")] else 0,
            "steps":5 if steps==[("5","5")] else 0}
def valid(record):
    return record.get("axeEnabled") is True and record.get("scenarios")==1 and record.get("steps")==5 and record.get("exitCode")==0
def main():
    log,output,php,db,code=sys.argv[1:]
    result={**parse(Path(log).read_text()),"php":php,"database":db,"exitCode":int(code)}
    Path(output).write_text(json.dumps(result,indent=2),encoding="utf-8")
    return not valid(result)
if __name__=="__main__":
    sys.exit(main())
