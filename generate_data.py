"""
generate_data.py
Generates a deterministic synthetic security log dataset.
Output: logs.csv with columns [line, label]  (label 1 = anomaly, 0 = normal)
"""

import numpy as np
import pandas as pd

SEED = 42
TOTAL_LINES = 1500
ANOMALY_FRACTION = 0.06   # ~90 anomaly lines injected into dataset

rng = np.random.default_rng(SEED)

# --- Normal log templates ---
USERS = ["alice", "bob", "charlie", "diana", "eve", "frank"]
SERVICES = ["sshd", "cron", "systemd", "nginx", "sudo"]
IPS_INTERNAL = ["10.0.0.11", "10.0.0.12", "192.168.1.5", "192.168.1.10"]
IPS_EXTERNAL = ["203.0.113.50", "198.51.100.7", "203.0.113.99"]
PATHS = ["/index.html", "/api/status", "/login", "/dashboard", "/static/app.js"]
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May"]
HOURS = [f"{h:02d}" for h in range(8, 18)]   # business hours for normal
DAYS = [f"{d:02d}" for d in range(1, 29)]


def rand_date(anomaly: bool = False) -> str:
    month = rng.choice(MONTHS)
    day = rng.choice(DAYS)
    if anomaly:
        # anomalies cluster in off-hours (3-4 AM)
        hour = rng.choice(["03", "04"])
    else:
        hour = rng.choice(HOURS)
    minute = f"{rng.integers(0, 60):02d}"
    second = f"{rng.integers(0, 60):02d}"
    return f"{month} {day} {hour}:{minute}:{second}"


def normal_lines(n: int) -> list:
    lines = []
    for _ in range(n):
        kind = rng.integers(0, 5)
        dt = rand_date(anomaly=False)
        if kind == 0:
            user = rng.choice(USERS)
            ip = rng.choice(IPS_INTERNAL)
            lines.append(f"{dt} sshd[{rng.integers(1000,9999)}]: Accepted password for {user} from {ip} port {rng.integers(40000,65000)} ssh2")
        elif kind == 1:
            lines.append(f"{dt} CRON[{rng.integers(1000,9999)}]: (root) CMD (/usr/sbin/logrotate /etc/logrotate.conf)")
        elif kind == 2:
            svc = rng.choice(["nginx", "docker", "sshd"])
            lines.append(f"{dt} systemd[1]: Started {svc}.service.")
        elif kind == 3:
            ip = rng.choice(IPS_INTERNAL + IPS_EXTERNAL)
            path = rng.choice(PATHS)
            size = rng.integers(200, 5000)
            lines.append(f'{dt} nginx: {ip} - - "GET {path} HTTP/1.1" 200 {size} "-" "Mozilla/5.0"')
        else:
            user = rng.choice(USERS)
            lines.append(f"{dt} sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER={user} ; COMMAND=/usr/bin/git pull")
    return lines


def anomaly_lines(n: int) -> list:
    lines = []
    # Split anomaly types evenly across 4 patterns
    per_type = n // 4

    # 1. SSH brute force: many Failed password from same foreign IP
    brute_ip = "185.220.101.42"
    for _ in range(per_type):
        dt = rand_date(anomaly=True)
        user = rng.choice(["root", "admin", "administrator", "test"])
        lines.append(f"{dt} sshd[{rng.integers(1000,9999)}]: Failed password for {user} from {brute_ip} port {rng.integers(40000,65000)} ssh2")

    # 2. sudo to root by non-privileged user
    for _ in range(per_type):
        dt = rand_date(anomaly=True)
        user = rng.choice(["bob", "charlie", "eve"])
        lines.append(f"{dt} sudo: {user} : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash")

    # 3. Repeated 401/403 on login endpoint (credential stuffing)
    attacker_ip = "203.0.113.200"
    for _ in range(per_type):
        dt = rand_date(anomaly=True)
        code = rng.choice([401, 403])
        lines.append(f'{dt} nginx: {attacker_ip} - - "POST /login HTTP/1.1" {code} 185 "-" "python-requests/2.28"')

    # 4. Unusual user-agent / scanner signatures
    for i in range(n - 3 * per_type):
        dt = rand_date(anomaly=True)
        ip = f"10.99.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
        ua = rng.choice(["sqlmap/1.7", "Nikto/2.1.6", "masscan/1.0", "zgrab/0.x"])
        lines.append(f'{dt} nginx: {ip} - - "GET /etc/passwd HTTP/1.1" 404 162 "-" "{ua}"')

    return lines


def build_dataset() -> pd.DataFrame:
    n_anomaly = int(TOTAL_LINES * ANOMALY_FRACTION)
    n_normal = TOTAL_LINES - n_anomaly

    normal = normal_lines(n_normal)
    anomalies = anomaly_lines(n_anomaly)

    rows = (
        [(line, 0) for line in normal]
        + [(line, 1) for line in anomalies]
    )

    # Shuffle so anomalies are not all at the end
    indices = rng.permutation(len(rows))
    rows = [rows[i] for i in indices]

    df = pd.DataFrame(rows, columns=["line", "label"])
    return df


if __name__ == "__main__":
    df = build_dataset()
    df.to_csv("logs.csv", index=False)
    total = len(df)
    n_anom = df["label"].sum()
    print(f"Generated {total} log lines: {n_anom} anomalies, {total - n_anom} normal.")
    print("Saved to logs.csv")
