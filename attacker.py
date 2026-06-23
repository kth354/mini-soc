import time
import random

LOG_FILE = "dummy_auth.log"

ATTACKER_IPS = ["192.168.1.50", "10.0.0.99", "172.16.5.12", "15.0.0.5", "200.141.12.4"]

PAYLOADS = [
    "GET /login?user=admin' OR 1=1-- HTTP/1.1",              # SQLI 시나리오
    "GET /board?search=<script>alert(1)</scripts>",          # XSS 시나리오
    "GET /../../../../etc/passwd HTTP/1.1",                  # 경로탐색 시나리오
    "POST /login - Failed password for root",                # 로그인 실패
    "GET /index.html HTTP/1.1"                               # 정상 접속
]

print(f"[공격 시나리오 시작]{LOG_FILE}에 다양한 시나리오 공격")

open(LOG_FILE, 'w').close()

with open(LOG_FILE, "a") as f:
    while True:
        ip = random.choice(ATTACKER_IPS)
        payload = random.choice(PAYLOADS)

        log_line = f"{ip} - - [{time.strftime('%Y-%m-%d %H:%M:%S')}] \"{payload}\"\n"

        f.write(log_line)
        f.flush()

        print(f"[공격] {ip} -> {payload.strip()}")
        time.sleep(2)