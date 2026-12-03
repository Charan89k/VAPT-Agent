"""Print the post-verification findings table: which findings now carry genuine
reproducing evidence and a conservative CVSS proposal, ready for a HUMAN to
confirm via `validation_cli confirm`. This prints only - it confirms nothing and
changes no status."""
import sqlite3
from cvss import CVSS4

DB = r"C:\TLI_OFFPST\ModernPaint\modernpaint_agent.db"
c = sqlite3.connect(DB)
c.row_factory = sqlite3.Row


def latest_prop(fid):
    return c.execute("SELECT * FROM validation_proposals WHERE finding_id=? "
                     "ORDER BY proposal_id DESC LIMIT 1", (fid,)).fetchone()


def score(vec):
    try:
        return CVSS4(vec).base_score
    except Exception:
        return None


findings = c.execute("SELECT finding_id,status,category FROM findings ORDER BY status,finding_id").fetchall()
print("=" * 100)
print("POST-VERIFICATION FINDINGS  -  base URL http://127.0.0.1:47823 (loopback)  -  NOTHING CONFIRMED")
print("=" * 100)
print(f"{'FINDING':<38}{'STATUS':<14}{'EVID':<6}{'PROPOSAL':<11}{'CVSS':<7}VECTOR / NOTE")
print("-" * 100)

ready = []
for f in findings:
    fid = f["finding_id"]
    n = c.execute("SELECT COUNT(*) FROM evidence WHERE finding_id=?", (fid,)).fetchone()[0]
    p = latest_prop(fid)
    cls = p["classification"] if p else "-"
    vec = p["cvss_vector"] if p else None
    sc = score(vec) if vec else None
    short = fid.replace("modernpaint-", "")
    tag = f'{sc}' if sc is not None else '-'
    print(f"{short:<38}{f['status']:<14}{n:<6}{cls:<11}{tag:<7}{(vec or '')[:34]}")
    if f["status"] == "Detected" and n > 0 and cls == "Confirmed":
        ready.append((fid, sc, vec))

print("\n" + "=" * 100)
print("READY FOR HUMAN CONFIRMATION (genuine reproducing evidence + conservative AV:L proposal)")
print("A finding becomes 'Reproduced' ONLY when a named human runs the command below. Not done here.")
print("=" * 100)
for fid, sc, vec in ready:
    print(f"\n# {fid}  (proposed CVSS {sc})")
    print(f'python -m orchestrator.validation_cli confirm {fid} \\')
    print(f'    --by "<Assessor Name, Designation, Mobile>" \\')
    print(f'    --note "<one-line reproduction: steps + expected vs actual + impact>" \\')
    print(f'    --cvss-from-proposal')

print("\n" + "-" * 100)
print("Host-side (needs the human's desktop session to finish):")
print("  modernpaint-DLL-HIJACK-RUNTIME - preconditions + load-precedence evidenced (Evidence_08.png,")
print("  Evidence_18.txt). Build dll_hijack_poc/marker_d3d11.c, drop as d3d11.dll in the runtime dir,")
print("  launch ModernPaint, attach the marker file + screenshot, then confirm.")
print("\nAlready disproven (left as-is, False positive): FILE-INPUT-MEMSAFETY, PATH-TRAVERSAL-NULLBYTE, SQLI-API-AUTH")
c.close()
