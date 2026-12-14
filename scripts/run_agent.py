#!/usr/bin/env python3
"""项目二入口:读取项目一的 alert.json,用 LangGraph Agent 研判并落盘报告。

用法(VM 内,已激活 venv):
    python scripts/run_agent.py --input /mnt/hgfs/proj1/output/alert.json [--out output] [--print-md]

产物:output/triage.json、triage.md、triage_trace.json、usage.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.common.config import load_config  # noqa: E402
from src.common.io import load_json, write_json, write_text  # noqa: E402
from src.common.usage import MeteredLLM, UsageTracker  # noqa: E402
from src.graph.builder import build_graph  # noqa: E402
from src.ingest.alert_ingest import ingest  # noqa: E402
from src.report.render_report import build_report, render_markdown  # noqa: E402
from src.rules.fallback import build_rule_assessment  # noqa: E402
from src.tools.registry import make_tools  # noqa: E402


def _guard_cfg(cfg):
    agent = cfg.get("agent") or {}
    allow = (cfg.get("tools") or {}).get("allowlist")
    return {
        "allowlist": allow,
        "per_turn": agent.get("per_turn_tool_limit", 3),
        "total": agent.get("total_tool_limit", 10),
        "timeout": agent.get("tool_timeout_seconds", 15),
    }


def _entry_fallback(res, input_path, reason):
    """入口兜底:图抛异常(如达到 recursion limit)时,尽力产出降级报告。"""
    state = {
        "input_path": input_path,
        "input_status": res.get("input_status"),
        "candidates": res.get("candidates") or [],
        "alert_head": res.get("alert_head") or {},
        "tool_log": [],
        "trace": [{"node": "entry", "detail": f"入口兜底:{reason}"}],
        "errors": [{"code": "entry_fallback", "message": reason}],
        "step_count": 0,
        "grounding": {"ok": False, "rule_based": True},
        "fallback_used": True,
    }
    a = build_rule_assessment(state)
    state["result"] = {
        "status": "degraded", "final_risk": a["final_risk"], "risk_change": a["risk_change"],
        "conclusion": a["conclusion"] + f"(入口兜底原因:{reason})",
        "reasons": a["reasons"], "claims": [], "recommended_actions": a["recommended_actions"],
        "citations": [], "rule_based": True, "grounding_problems": [],
        "input_status": res.get("input_status"),
    }
    doc = build_report(state)
    return doc, render_markdown(doc)


def run_triage(input_path, out_dir, llm=None, max_steps=None, guard=None,
               config=None, recursion_limit=None, write=True):
    """执行一次研判,返回 (doc, markdown)。llm 为 None 时用 .env 的真实中转站模型。"""
    cfg = config if config is not None else load_config()
    agent = cfg.get("agent") or {}
    max_steps = max_steps or agent.get("max_steps", 6)
    recursion_limit = recursion_limit or agent.get("recursion_limit", 25)
    guard_cfg = _guard_cfg(cfg)
    if guard:
        guard_cfg.update(guard)

    res = ingest(input_path)
    tools = make_tools(res.get("candidates") or [], allowlist=guard_cfg.get("allowlist"))
    tracker = UsageTracker()
    if llm is None:
        from src.common.llm_loader import build_llm
        llm = build_llm(temperature=(cfg.get("model") or {}).get("temperature", 0))
    metered = MeteredLLM(llm, tracker)

    app = build_graph(metered, tools, max_steps=max_steps, guard=guard_cfg)
    try:
        out = app.invoke({"input_path": input_path, "messages": []},
                         config={"recursion_limit": recursion_limit})
        doc = out.get("report") or {}
        markdown = out.get("markdown") or ""
    except Exception as e:  # 含 LangGraph recursion limit 异常
        doc, markdown = _entry_fallback(res, input_path, f"{type(e).__name__}: {e}")

    doc["usage"] = tracker.to_dict()

    if write:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        write_json(out_dir / "triage.json", doc)
        write_text(out_dir / "triage.md", markdown)
        write_json(out_dir / "triage_trace.json",
                   {"trace": doc.get("trace", []), "investigations": doc.get("investigations", [])})
        write_json(out_dir / "usage.json", doc["usage"])
    return doc, markdown


def main(argv=None):
    ap = argparse.ArgumentParser(description="LangGraph 安全告警研判 Agent(项目二)")
    ap.add_argument("--input", help="项目一的 alert.json 路径")
    ap.add_argument("--out", default="output", help="输出目录(默认 output)")
    ap.add_argument("--max-steps", type=int, default=None, help="Planner 循环上限")
    ap.add_argument("--print-md", action="store_true", help="额外打印 Markdown 报告")
    args = ap.parse_args(argv)

    cfg = load_config()
    input_path = args.input or (cfg.get("paths") or {}).get("input_alert")
    if not input_path:
        ap.error("未指定 --input,且 config.yaml 的 paths.input_alert 为空")

    doc, md = run_triage(input_path, args.out, max_steps=args.max_steps, config=cfg)
    print(f"[ok] 研判完成:status={doc.get('assessment_status')} final_risk={doc.get('final_risk')} "
          f"upstream={doc.get('upstream_risk')} tool_calls={doc.get('usage', {}).get('api_calls', 0)}")
    print(f"     写出:{args.out}/triage.json , {args.out}/triage.md , "
          f"{args.out}/triage_trace.json , {args.out}/usage.json")
    if args.print_md:
        print("\n" + md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
