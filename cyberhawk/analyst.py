"""AI analyst. Grounded offline answers by default; optional free local LLM through Ollama."""
import json
import os
import re
import urllib.request

from .intel import THREATS

OLLAMA_URL = "http://127.0.0.1:11434/api/chat"


def report(inc):
    info = THREATS[inc["type"]]
    lines = [
        f"Incident #{inc['id']}: {inc['name']} ({inc['severity']})",
        f"What happened: {inc['source']} produced {inc['flows']} suspicious flow(s) toward "
        f"{', '.join(inc['targets'])} across {inc['ports']} port(s).",
        f"What it means: {info['meaning']}",
        f"MITRE ATT&CK: {inc['mitre']}",
    ]
    if inc["evidence"]:
        lines.append("Why it was flagged (strongest example flow):")
        lines += [f"- {e['feature']}: {e['value']:g} (typical normal: {e['normal']:g})" for e in inc["evidence"]]
    lines.append("What to do:")
    lines += [f"{n}. {a}" for n, a in enumerate(info["actions"], 1)]
    lines.append("This is a model prediction. Verify it in your logs before acting.")
    return "\n".join(lines)


def _offline(question, result):
    incidents = result["incidents"]
    s = result["summary"]
    if not incidents:
        return f"No incidents in {s['flows']} flows. That does not prove the network is clean."
    m = re.search(r"(?:#|incident\s*)(\d+)", question.lower())
    if m:
        found = [i for i in incidents if i["id"] == int(m.group(1))]
        return report(found[0]) if found else f"There is no incident #{m.group(1)}."
    q = question.lower()
    for inc in incidents:
        if inc["source"] in q or inc["name"].lower() in q or inc["type"].replace("_", " ") in q:
            return report(inc)
    if any(w in q for w in ("first", "worst", "priority", "urgent", "fix", "do now")):
        return "Handle this first.\n\n" + report(incidents[0])
    head = f"{s['alerts']} of {s['flows']} flows were flagged, grouped into {s['incidents']} incident(s). Top ones:"
    return "\n".join([head] + [f"#{i['id']} [{i['severity']}] {i['name']} from {i['source']} ({i['flows']} flows)"
                               for i in incidents[:8]])


def _ollama(question, result, model):
    context = json.dumps({"summary": result["summary"], "incidents": result["incidents"][:10]})
    body = {"model": model, "stream": False, "messages": [
        {"role": "system", "content": "You are a defensive SOC analyst. Answer only from the JSON evidence. "
                                      "If the evidence does not show something, say so. Be concise."},
        {"role": "user", "content": f"EVIDENCE:\n{context}\n\nQUESTION: {question}"}]}
    req = urllib.request.Request(OLLAMA_URL, json.dumps(body).encode(), {"Content-Type": "application/json"})
    # empty ProxyHandler: never send local evidence through a system proxy
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=120) as resp:
        return json.load(resp)["message"]["content"]


def ask(question, result):
    model = os.getenv("CYBERHAWK_LLM")  # e.g. llama3.2:3b
    if model:
        try:
            return {"answer": _ollama(question, result, model), "engine": f"Ollama {model}"}
        except Exception:
            return {"answer": _offline(question, result), "engine": "offline (Ollama not reachable)"}
    return {"answer": _offline(question, result), "engine": "offline"}
