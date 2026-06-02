"""
summarize.py
Optional LLM step: sends flagged anomaly lines to a local Ollama model
and asks it to summarize the incident in plain language.
If Ollama is not installed or not reachable, falls back to a simple
templated summary. This script never crashes.
"""

import json
import sys
import urllib.request
import urllib.error
import os
import joblib
import pandas as pd

MODEL_FILE = "model.joblib"
VECTORIZER_FILE = "vectorizer.joblib"
DATA_FILE = "logs.csv"
OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3"   # change to any model you have pulled in Ollama
MAX_LINES_FOR_LLM = 15    # keep the prompt short


def load_flagged() -> list:
    """Load the model and return flagged log lines."""
    if not os.path.exists(MODEL_FILE):
        print("Model not found. Run `python train.py` first.")
        sys.exit(1)
    clf = joblib.load(MODEL_FILE)
    vec = joblib.load(VECTORIZER_FILE)

    if not os.path.exists(DATA_FILE):
        print(f"{DATA_FILE} not found. Run `python train.py` first.")
        sys.exit(1)
    df = pd.read_csv(DATA_FILE)
    lines = df["line"].tolist()
    X = vec.transform(lines)
    preds = clf.predict(X)   # -1 = anomaly
    flagged = [lines[i] for i, p in enumerate(preds) if p == -1]
    return flagged


def ollama_summarize(flagged: list) -> str:
    """Send flagged lines to Ollama and return the model's summary."""
    sample = flagged[:MAX_LINES_FOR_LLM]
    log_block = "\n".join(sample)
    prompt = (
        "You are a security analyst. The following log lines were flagged as anomalous "
        "by an ML-based intrusion detection system. Summarize what kind of attack or "
        "incident these logs suggest, in 3-5 sentences. Be concise and factual.\n\n"
        f"Flagged logs:\n{log_block}\n\nIncident summary:"
    )

    payload = json.dumps({
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
    }).encode("utf-8")

    req = urllib.request.Request(
        OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read())
    return data.get("response", "").strip()


def templated_summary(flagged: list) -> str:
    """Build a simple rule-based summary without any LLM."""
    brute = [l for l in flagged if "Failed password" in l]
    sudo = [l for l in flagged if "USER=root" in l or "COMMAND=/bin/bash" in l]
    scan = [l for l in flagged if any(ua in l for ua in ["sqlmap", "Nikto", "masscan", "zgrab"])]
    cred = [l for l in flagged if ("401" in l or "403" in l) and "/login" in l]
    other = len(flagged) - len(brute) - len(sudo) - len(scan) - len(cred)

    lines = [
        f"Templated incident summary ({len(flagged)} anomalous lines flagged):",
        "",
    ]
    if brute:
        lines.append(f"  SSH brute-force attempts: {len(brute)} events detected.")
    if sudo:
        lines.append(f"  Privilege escalation (sudo to root): {len(sudo)} events detected.")
    if scan:
        lines.append(f"  Scanner/exploit tool signatures: {len(scan)} events detected.")
    if cred:
        lines.append(f"  Credential stuffing on /login (401/403 bursts): {len(cred)} events detected.")
    if other > 0:
        lines.append(f"  Other anomalies: {other} events.")
    lines.append("")
    lines.append("Recommendation: correlate timestamps and source IPs, block offending")
    lines.append("addresses at the firewall, and escalate if privilege escalation is confirmed.")
    return "\n".join(lines)


def main():
    flagged = load_flagged()
    print(f"Loaded {len(flagged)} flagged log lines.\n")

    try:
        print(f"Trying Ollama at {OLLAMA_URL} with model '{OLLAMA_MODEL}'...")
        summary = ollama_summarize(flagged)
        print("\n=== LLM Incident Summary (Ollama) ===")
        print(summary)
    except (urllib.error.URLError, ConnectionRefusedError, OSError):
        print("Ollama is not reachable (not installed or not running).")
        print("Falling back to templated summary.\n")
        summary = templated_summary(flagged)
        print("=== Templated Incident Summary ===")
        print(summary)
        print("\nTo enable LLM summaries: install Ollama (https://ollama.com),")
        print(f"run `ollama pull {OLLAMA_MODEL}`, then `ollama serve`, then re-run this script.")
    except Exception as exc:
        print(f"Ollama request failed: {exc}")
        print("Falling back to templated summary.\n")
        summary = templated_summary(flagged)
        print("=== Templated Incident Summary ===")
        print(summary)


if __name__ == "__main__":
    main()
