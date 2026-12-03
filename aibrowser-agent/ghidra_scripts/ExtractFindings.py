# ExtractFindings.py — Ghidra headless post-script (Jython).
# Runs after auto-analysis; exports a small JSON the agent ingests:
#   - count of defined functions
#   - dangerous external/imported functions with reference counts
# Invoked by: analyzeHeadless <proj> <name> -import <exe> -scriptPath <dir>
#             -postScript ExtractFindings.py <out_json>
# Defensive: any API hiccup still writes a (partial) JSON so the agent sees a result.
import json

DANGEROUS = set([
    "strcpy", "strcat", "gets", "sprintf", "vsprintf", "scanf", "sscanf",
    "memcpy", "strncpy", "system", "popen", "WinExec", "ShellExecuteA",
    "ShellExecuteW", "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
])

try:
    args = getScriptArgs()  # noqa: F821 (Ghidra-injected)
except Exception:
    args = []
out = args[0] if args else "ghidra_findings.json"

result = {"program": "", "function_count": 0, "dangerous": {}, "error": ""}
try:
    prog = currentProgram            # noqa: F821
    result["program"] = prog.getName()
    fm = prog.getFunctionManager()
    result["function_count"] = int(fm.getFunctionCount())
    st = prog.getSymbolTable()
    for ext in fm.getExternalFunctions():
        name = ext.getName()
        if name in DANGEROUS:
            refs = 0
            try:
                for sym in st.getSymbols(name):
                    refs += len(getReferencesTo(sym.getAddress()))  # noqa: F821
            except Exception:
                pass
            result["dangerous"][name] = result["dangerous"].get(name, 0) + int(refs)
except Exception as e:
    result["error"] = str(e)

try:
    fh = open(out, "w")
    json.dump(result, fh)
    fh.close()
    print("ExtractFindings wrote " + out)
except Exception as e:
    print("ExtractFindings FAILED to write: " + str(e))
