import time
import random

LOG_FILE = "dummy_auth.log"

def generate_attacker_ips(total=100):
    ips=[]
    for i in range(total):
        if random.random() < 0.3:
            ip = f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"
        
        else:
            ip = f"{random.randint(11, 199)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"

        ips.append(ip)
    return ips
    
ATTACKER_IPS = generate_attacker_ips(100)

PAYLOADS = [
    "GET /login?user=admin' OR 1=1-- HTTP/1.1",                         # SQLI 시나리오
    "GET /board?search=<script>alert(1)</scripts>",                     # XSS 시나리오
    "POST /login - Failed password for root",                           # 로그인 실패
    "GET /index.html HTTP/1.1",                                         # 정상 접속
    "GET /ping?ip=8.8.8.8; cat /etc/passwd HTTP/1.1",                   # 커맨드 인젝션    
    "GET /../../../../etc/passwd HTTP/1.1",                             # 경로탐색 시나리오
    "/proxy?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1"      # SSRF 시나리오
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