"""The analysis workflow as four small nodes: extract -> rules -> llm -> verdict.

Each node takes the shared `state` dict and returns the keys it adds. `run()`
executes them in order; `graph.py` wires the very same nodes into a LangGraph
StateGraph, so the architecture matches what was taught in the bootcamp.
"""
from . import llm as llm_mod
from .extract import extract_entities
from .rules import evaluate, score

MAX_CHARS = 8000


def extract_node(state: dict) -> dict:
    return {"entities": extract_entities(state["text"])}


def rules_node(state: dict) -> dict:
    result = evaluate(state["text"], state.get("company", ""), state["entities"])
    return {"flags": result["flags"], "signals": result["signals"], "rule_score": score(result)}


def llm_node(state: dict) -> dict:
    opinion = llm_mod.analyse(state["text"], [f["label"] for f in state["flags"]])
    return {"llm": opinion}


def verdict_node(state: dict) -> dict:
    rule_score = state["rule_score"]
    opinion = state.get("llm")
    final = round(0.65 * rule_score + 0.35 * opinion["risk_score"]) if opinion else rule_score
    if any(f["severity"] == "critical" for f in state["flags"]):
        final = max(final, 70)
    if final >= 60:
        label, color = "High risk - likely fake", "red"
    elif final >= 30:
        label, color = "Suspicious - verify before you proceed", "amber"
    else:
        label, color = "Looks genuine - still verify the company", "green"
    return {"final_score": final, "verdict": label, "level": color, "advice": _advice(final, state, opinion)}


def _advice(final, state, opinion):
    steps = []
    ids = {f["id"] for f in state["flags"]}
    if ids & {"upfront_fee", "payment_channel"}:
        steps.append("Do not pay anything. Genuine employers never charge for a job, internship or certificate.")
    if ids & {"sensitive_info"}:
        steps.append("Do not share Aadhaar, PAN, bank details or OTPs. Report the listing to cybercrime.gov.in / 1930.")
    if ids & {"chat_only_contact", "free_email", "domain_mismatch"}:
        steps.append("Ask for an official e-mail from the company domain and check it on the company's own website.")
    if final >= 30:
        steps.append("Search the company on LinkedIn / MCA21, and look for the same role on its official careers page.")
        steps.append("Ask your college placement cell before you reply.")
    else:
        steps.append("Still confirm the role on the company's official careers page before sharing documents.")
    if opinion and opinion["advice"]:
        steps.append(opinion["advice"])
    return steps


NODES = [extract_node, rules_node, llm_node, verdict_node]


def run(text: str, company: str = "") -> dict:
    state = {"text": text[:MAX_CHARS], "company": company[:120]}
    for node in NODES:
        state.update(node(state))
    return {
        "score": state["final_score"], "rule_score": state["rule_score"], "verdict": state["verdict"],
        "level": state["level"], "flags": sorted(state["flags"], key=lambda f: -f["weight"]),
        "signals": state["signals"], "entities": state["entities"], "llm": state["llm"],
        "advice": state["advice"], "text": state["text"],
    }
