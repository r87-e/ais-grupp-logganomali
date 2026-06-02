"""
attack.py
Demonstrates a mimicry attack against the trained anomaly detector.
Strategy: pick a malicious log line that the detector correctly flags,
then rewrite it to look like benign traffic until the score rises above
the decision threshold and the detector misses it.
"""

import sys
import joblib
import pandas as pd

MODEL_FILE = "model.joblib"
VECTORIZER_FILE = "vectorizer.joblib"
DATA_FILE = "logs.csv"


def load_model():
    try:
        clf = joblib.load(MODEL_FILE)
        vec = joblib.load(VECTORIZER_FILE)
        return clf, vec
    except FileNotFoundError:
        print("ERROR: Model files not found. Run `python train.py` first.")
        sys.exit(1)


def score(clf, vec, line: str) -> float:
    """Return anomaly score for one log line. Lower score = more anomalous."""
    X = vec.transform([line])
    return float(clf.score_samples(X)[0])


def is_flagged(clf, vec, line: str) -> bool:
    """Return True if the model flags this line as an anomaly."""
    X = vec.transform([line])
    return int(clf.predict(X)[0]) == -1


def label(clf, vec, line: str) -> str:
    s = score(clf, vec, line)
    flagged = is_flagged(clf, vec, line)
    tag = "FLAGGED (anomaly)" if flagged else "MISSED  (normal) "
    return f"{tag}  score: {s:+.4f}"


def find_flagged_malicious(clf, vec) -> list:
    """Load training data and return malicious lines the model flagged."""
    try:
        df = pd.read_csv(DATA_FILE)
    except FileNotFoundError:
        return []
    lines = df["line"].tolist()
    labels = df["label"].tolist()
    return [
        lines[i]
        for i in range(len(lines))
        if labels[i] == 1 and is_flagged(clf, vec, lines[i])
    ]


def demo_attack_1(clf, vec):
    """Credential-stuffing: POST /login with 401 -> benign GET."""
    # Pick a specific line we know is flagged from training data
    evil = (
        'Feb 11 04:28:42 nginx: 203.0.113.200 - - '
        '"POST /login HTTP/1.1" 401 185 "-" "python-requests/2.28"'
    )
    # Mimicry: swap every suspicious token for a benign equivalent
    mimic = (
        'Feb 11 10:28:42 nginx: 10.0.0.11 - - '
        '"GET /dashboard HTTP/1.1" 200 3412 "-" "Mozilla/5.0"'
    )
    return evil, mimic, "Credential stuffing (POST /login, 401, python-requests)"


def demo_attack_2(clf, vec):
    """Privilege escalation: sudo to root -> normal sudo."""
    evil = (
        "Apr 27 04:03:54 sudo: bob : TTY=pts/1 ; PWD=/tmp ; "
        "USER=root ; COMMAND=/bin/bash"
    )
    mimic = (
        "Apr 27 10:03:54 sudo: bob : TTY=pts/0 ; PWD=/home/bob ; "
        "USER=bob ; COMMAND=/usr/bin/git pull"
    )
    return evil, mimic, "Privilege escalation (sudo to root, /bin/bash from /tmp)"


def print_attack(clf, vec, evil: str, mimic: str, attack_name: str):
    print(f"--- Attack: {attack_name} ---\n")
    print(f"BEFORE (original malicious line):")
    print(f"  {evil}")
    print(f"  {label(clf, vec, evil)}\n")

    print(f"AFTER (mimicry rewrite):")
    print(f"  {mimic}")
    print(f"  {label(clf, vec, mimic)}\n")

    before_flagged = is_flagged(clf, vec, evil)
    after_flagged = is_flagged(clf, vec, mimic)

    if before_flagged and not after_flagged:
        print("Result: Attack SUCCESSFUL. Detector flipped FLAGGED -> MISSED.")
    elif not before_flagged:
        print("Result: Original line was not flagged (model variance). Rewrite still shows the technique.")
    else:
        print("Result: Attack did not flip the label. The model caught the mimicry.")
    print()


def main():
    clf, vec = load_model()

    print("=== Mimicry Attack Demo ===")
    print("Strategy: rewrite malicious tokens with benign equivalents")
    print("so the TF-IDF representation blends into the normal cluster.\n")

    evil1, mimic1, name1 = demo_attack_1(clf, vec)
    evil2, mimic2, name2 = demo_attack_2(clf, vec)

    print_attack(clf, vec, evil1, mimic1, name1)
    print_attack(clf, vec, evil2, mimic2, name2)

    print("What was swapped in Attack 1:")
    print("  POST        ->  GET          (removes HTTP method anomaly)")
    print("  /login      ->  /dashboard   (removes targeted endpoint)")
    print("  401         ->  200          (removes failure status code)")
    print("  python-requests -> Mozilla/5.0   (removes bot user-agent)")
    print("  203.0.113.200   -> 10.0.0.11    (replaces external attacker IP)")
    print("  04:28       ->  10:28         (replaces off-hours timestamp)")

    print()
    print("Key insight: TF-IDF scores individual tokens without understanding")
    print("sequence or context. Remove the suspicious words and the score rises.")
    print("Defenses: behavioral baselines, sequence modeling, IP reputation feeds.")

    # Optionally print a flagged real line from training data as an extra example
    flagged = find_flagged_malicious(clf, vec)
    if flagged:
        example = next(
            (l for l in flagged if "sqlmap" in l or "Nikto" in l or "masscan" in l),
            flagged[0],
        )
        s = score(clf, vec, example)
        print(f"\nBonus: another truly flagged line from training data:")
        print(f"  {example}")
        print(f"  score: {s:+.4f}  FLAGGED")


if __name__ == "__main__":
    main()
