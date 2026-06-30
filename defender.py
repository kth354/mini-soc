import time
import re
import boto3
import os
import requests
import ipaddress
from dotenv import load_dotenv
from urllib.parse import unquote

load_dotenv()


WAF_CLIENT = boto3.client('wafv2', region_name='ap-northeast-2')
IP_SET_ID = os.getenv("IP_SET_ID")
IP_SET_NAME = "Mini-Soar-Black"
LOG_FILE = "dummy_auth.log"
ip_counts = {}
already_blocked_ips = {}
BLOCK_THRESHOLD = 5

ATTACK_PATTERNS = {
    "SQLI" : r"(?i)(union\s+select|1=1|['\"].*or.*['\"]=)",
    "XSS" : r"(?i)(<script>|javascript:|onerror=)",
    "Path_Traversal" : r"(?i)(\.\./|\.\.\\|etc/passwd)",
    "Command_Injection" : r"(?i)(;|\||&&|`|\$)\s*(cat|wget|curl|ping|ls|nc)",
    "SSRF_Metadata_Attack" : r"(?i)(169\.254\.169\.254|metadata/v1)"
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
# AWS WAF IP 차단 해제
#=========================================================================

def unblock_ip_in_aws(attacker_ip):
    if not IP_SET_ID:
        return
    
    try:
        response = WAF_CLIENT.get_ip_set(Name = IP_SET_NAME, Scope = 'REGIONAL', Id = IP_SET_ID)
        current_ips = response['IPSet']['Addresses']
        lock_token = response['LockToken']

        cidr_ip = f"{attacker_ip}/32"

        if cidr_ip in current_ips:
            current_ips.remove(cidr_ip)  
            WAF_CLIENT.update_ip_set(
                Name = IP_SET_NAME,
                Scope='REGIONAL',
                Id = IP_SET_ID,
                Addresses = current_ips,
                LockToken = lock_token
            )
            print(f"[AWS WAF] {attacker_ip} 블랙리스트에서 삭제")
    
    except Exception as e:
        print(f"[AWS WAS 해제 에러]: {e}")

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
# 정규식 디코딩 될 때까지 계속 돌리다 더 이상 안될때 stop
#=============================================================================

def get_country(ip_str):
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private:
            return "KR"
        
        url = f"http://ip-api.com/json/{ip_str}"
        response = requests.get(url, timeout=3).json()

        if response.get("status") == "success":
            return response.get("countryCode")
        return "UNKNOWN"
    except Exception as e:
        print(f"[IP API 에러]: {e}")
        return "UNKNOWN"
    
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

        if "POST /change_password - Success" in line:
            if attacker_ip in already_blocked_ips:
                if already_blocked_ips[attacker_ip] == "BRUTE_FORCE":
                    print("="*50)
                    print(f"[{attacker_ip}] 유저 로그인 비밀번호 변경 확인")
                    unblock_ip_in_aws(attacker_ip)
                    del already_blocked_ips[attacker_ip] 

                    if attacker_ip in ip_counts:
                        ip_counts[attacker_ip] = 0
                    print("="*50)
                else:
                    print("="*50)
                    print(f"[{attacker_ip}] 공격 기법 사용 차단ip는 해제되지 않습니다.")
                    print("="*50)
            continue

        if attacker_ip in already_blocked_ips:
            print("="*50)
            print(f"[{attacker_ip}] WAF로 차단 된 ip")
            print("="*50)
            continue
        
        country = get_country(attacker_ip)

        if country != "KR":
            print("="*50)
            print(f"[{attacker_ip}] 비정상 국가({country}) 차단")
            block_ip_in_aws(attacker_ip)

            already_blocked_ips[attacker_ip] = "GEO_BLOCK"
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

            already_blocked_ips[attacker_ip] = "WEB_ATTACK"
            print("="*50)
            continue

        if "Failed password" in line:
            current_time = time.time()
            EXPIRY_SECONDS = 60

            if attacker_ip not in ip_counts:
                ip_counts[attacker_ip] = {'count' : 1, 'last_time' : current_time}
            else:
                time_diff = current_time - ip_counts[attacker_ip]['last_time']
                
                if time_diff > EXPIRY_SECONDS:
                    print("="*50)
                    print(f"[{attacker_ip}] 카운트 초기화!")
                    print("="*50)
                    ip_counts[attacker_ip] = {'count': 1, 'last_time': current_time}
                else:
                    ip_counts[attacker_ip]['count'] += 1
                    ip_counts[attacker_ip]['last_time'] = current_time

            current_fail = ip_counts[attacker_ip]['count']
            print(f"[{attacker_ip}] 로그인 실패 (누적: {current_fail}회)")

            if current_fail >= BLOCK_THRESHOLD:
                print("="*50)
                print(f"{attacker_ip} 5회 이상 실패로 ip 차단")

                block_ip_in_aws(attacker_ip)
                already_blocked_ips[attacker_ip] = "BRUTE_FORCE"
                
                print("="*50)