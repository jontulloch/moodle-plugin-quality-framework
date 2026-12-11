"""Run eight unchanged pilot checks with shared execution and inventory."""
import importlib
import json
import os
import sys
import time
from pathlib import Path
from pilot_shared import start_session,end_session,metrics
DOMAINS={"entrypoint":"entrypoints","authentication":"authentication","capability":"capabilities","context":"contexts","csrf":"csrf","api":"api","integration":"integrations","assessment":"assessment"}

def main():
    out=Path(sys.argv[1])
    out.mkdir(parents=True,exist_ok=True)
    start=time.perf_counter()
    start_session()
    result={"schemaVersion":1,"status":"Fail","testedRevision":os.getenv("GITHUB_SHA",""),"runId":os.getenv("GITHUB_RUN_ID",""),"domains":{},"limitation":"Synthetic fixture only; timing includes scanner startup and evidence generation. No comparative speed claim."}
    original=sys.argv[:]
    try:
        for module,filename in DOMAINS.items():
            sys.argv=[module,str(out/(filename+".json"))]
            began=time.perf_counter()
            code=importlib.import_module(module+"_pilot").main()
            result["domains"][filename]={"status":"Fail" if code else "Pass","elapsedMs":round((time.perf_counter()-began)*1000)}
        result["status"]="Pass" if len(result["domains"])==8 and all(x["status"]=="Pass" for x in result["domains"].values()) else "Fail"
    except Exception as exc:
        result["error"]=type(exc).__name__
    finally:
        sys.argv=original
        end_session()
        result.update(metrics=metrics.copy(),elapsedMs=round((time.perf_counter()-start)*1000))
        (out/"scanner-consolidation.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
        print(json.dumps(result))
    return result["status"]!="Pass"
if __name__=="__main__":
    sys.exit(main())
