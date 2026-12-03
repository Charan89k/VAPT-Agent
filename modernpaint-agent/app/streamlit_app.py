"""Optional MVP UI (Streamlit).  Run:  streamlit run app/streamlit_app.py"""
from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from certin_vapt.config import Settings, claude_available       # noqa: E402
from certin_vapt.scope import ScopePolicy, sha256_file          # noqa: E402
from certin_vapt.tool_registry import ToolRegistry              # noqa: E402
from certin_vapt.orchestrator import Agent                      # noqa: E402
from certin_vapt.reporting import render_all                    # noqa: E402

st.set_page_config(page_title="CERT-In VAPT Agent", layout="wide")
st.title("🛡️ CERT-In OFFPST — AI VAPT Agent")
st.caption("Claude-orchestrated · CVSS v4.0 · CERT-In report format")

settings = Settings.load(ROOT / "config" / "settings.yaml")
registry = ToolRegistry.load(ROOT / "config" / "tool_registry.yaml")

st.sidebar.header("Target")
target_path = st.sidebar.text_input("Target binary path", value="")
testbed = st.sidebar.text_input("Testbed name", value="Testbed 2 - ModernPaint")
pin_hash = st.sidebar.checkbox("Pin SHA-256 to this file", value=True)
st.sidebar.markdown(f"**Claude:** {'enabled' if claude_available() else 'deterministic fallback'}")

if st.sidebar.button("Run assessment", type="primary") and target_path:
    p = Path(target_path)
    if not p.exists():
        st.error("Target not found.")
    else:
        scope = ScopePolicy(
            name=testbed,
            targets=[{"path": str(p), "sha256": sha256_file(p) if pin_hash else None}],
            approvals={"auto_max_risk": "low"},
        )
        run_dir = ROOT / "out" / "ui_run"
        logs: list[str] = []
        agent = Agent(settings, scope, registry, run_dir, log_fn=logs.append)
        with st.spinner("Assessing…"):
            result = agent.assess(p)
            paths = render_all(result, settings, {"testbed": testbed}, run_dir / "report")
            agent.store.close()

        c1, c2, c3 = st.columns(3)
        c1.metric("Findings", len(result.findings))
        c2.metric("Confirmed", len(result.confirmed))
        highs = sum(1 for f in result.confirmed if f.severity in ("Critical", "High"))
        c3.metric("High/Critical", highs)

        st.subheader("Findings")
        st.dataframe([{
            "Severity": f.severity, "Confidence": f.confidence, "CVSS": f.cvss_score,
            "Title": f.title, "CWE": f.cwe,
        } for f in result.findings], use_container_width=True)

        st.subheader("Report")
        html = Path(paths["html"]).read_text(encoding="utf-8")
        st.download_button("Download HTML report", html,
                           file_name=Path(paths["html"]).name, mime="text/html")
        st.components.v1.html(html, height=600, scrolling=True)

        with st.expander("Agent log"):
            st.code("\n".join(logs))
else:
    st.info("Enter a target binary path in the sidebar and click **Run assessment**. "
            "Use an isolated VM for real testbed binaries.")
    st.subheader("Tool capability on this host")
    st.dataframe(registry.capability_report("native"), use_container_width=True)
