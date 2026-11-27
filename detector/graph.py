"""Same workflow expressed as a LangGraph StateGraph (as taught on 16-17 Nov).

Use it to show the evaluators "Stateful AI Agent Workflow":

    pip install langgraph
    python -m detector.graph

NOTE: the Flask app uses pipeline.run() so it works without langgraph installed.
"""
from typing import Any, TypedDict

from .pipeline import extract_node, llm_node, rules_node, verdict_node


class State(TypedDict, total=False):
    text: str
    company: str
    entities: dict
    flags: list
    signals: list
    rule_score: int
    llm: Any
    final_score: int
    verdict: str
    level: str
    advice: list


def build():
    from langgraph.graph import END, START, StateGraph

    g = StateGraph(State)
    g.add_node("extract", extract_node)
    g.add_node("rules", rules_node)
    g.add_node("llm", llm_node)
    g.add_node("verdict", verdict_node)
    g.add_edge(START, "extract")
    g.add_edge("extract", "rules")
    g.add_edge("rules", "llm")
    g.add_edge("llm", "verdict")
    g.add_edge("verdict", END)
    return g.compile()


if __name__ == "__main__":
    out = build().invoke({"text": "URGENT HIRING!!! Pay Rs 999 registration fee via UPI. No interview.", "company": ""})
    print(out["final_score"], out["verdict"])
