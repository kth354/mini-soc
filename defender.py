import time
import re
import boto3
import os
from dotenv import load_dotenv
from urllib.parse import unquote

load_dotenv()


WAF_CLIENT = boto3.client('wafv2', region_name='ap-northeast-2')
IP_SET_ID = os.getenv("IP_SET_ID")
IP_SET_NAME = "Mini-Soar-Black"
LOG_FILE = "dummy_auth.log"
ip_counts = {}
already_blocked_ips = set()
BLOCK_THRESHOLD = 5

ATTACK_PATTERNS = {
    "SQLI" : r"(?i)(union\s+select|1=1|['\"].*or.*['\"]=)",
    "XSS" : r"(?i)(<script>|javascript:|onerror=)",
    "Path_Traversal" : r"(?i)(\.\./|\.\.\\|etc/passwd)"
}

#=============================================================================
# AWS WAF ip 차단
#============================================================================= 
def block_ip_in_aws(attacker_ip):
    if not IP_SET_ID:
        print(f"현재 ID: {IP_SET_ID}")
        return
    
    try:
        response = WAF_CLIENT.get_ip_set(Name=IP_SET_NAME, Scope='REGIONAL', Id=IP_SET_ID)
        current_ips = response['IPSet']['Addresses']
        lock_token = response['LockToken']

        cidr_ip = f"{attacker_ip}/32"

        if cidr_ip not in current_ips:
            current_ips.append(cidr_ip)
            WAF_CLIENT.update_ip_set(
                Name = IP_SET_NAME,
                Scope='REGIONAL',
                Id = IP_SET_ID,
                Addresses = current_ips,
                LockToken = lock_token
            )
            print(f"[AWS WAF] {attacker_ip} 차단")
        else:
            print(f"{attacker_ip} 이미 블랙리스트에 존재")
    except Exception as e:
        print(f"[AWS WAF 에러]: {e}")

#=============================================================================
# 정규식 디코딩 될 때까지 계속 돌리다 더 이상 안될때 stop
#=============================================================================
def safe_url_decode(payload):
    try:
        decoded = payload

        while True:
            temp = unquote(decoded)
            if temp == decoded:
                break
            decoded = temp
        return decoded
    except Exception as e:
        return payload
    
print("로그 실시간 감시 중...")

#=============================================================================
# 정규식, 로그인 횟수 초과시 ip차단
#=============================================================================
with open(LOG_FILE, "r") as f:
    f.seek(0,2)

    while True:
        line = f.readline()

        if not line:
            time.sleep(0.1)
            continue
        ip_pattern = r"\d+\.\d+\.\d+\.\d+"
        match = re.search(ip_pattern, line)

        if not match:
            continue
        
        attacker_ip = match.group()

        if attacker_ip in already_blocked_ips:
            print("="*50)
            print(f"[{attacker_ip}] WAF로 차단 된 ip")
            print("="*50)
            continue

        is_hacked = False
        attack_type = ""

        decoded_line = safe_url_decode(line)
        for name, pattern in ATTACK_PATTERNS.items():
            if re.search(pattern, line):
                is_hacked = True
                attack_type = name
                break

        if is_hacked:
            print("="*50)
            print(f"[]{attacker_ip}에서 {attack_type} 시도")
            print(f"[*]{attacker_ip} 차단 ")          
            block_ip_in_aws(attacker_ip)

            already_blocked_ips.add(attacker_ip)
            print("="*50)


        if "Failed password" in line:
            if attacker_ip not in ip_counts:
                ip_counts[attacker_ip] = 1
            else:
                ip_counts[attacker_ip] += 1

            current_fail = ip_counts[attacker_ip]
            print(f"{attacker_ip} 로그인 실패 (누적: {current_fail}회)")

            if current_fail >= BLOCK_THRESHOLD:
                print("="*50)
                print(f"{attacker_ip} 5회 이상 실패로 ip 차단")
                print("="*50)