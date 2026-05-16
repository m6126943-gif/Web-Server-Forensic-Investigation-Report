import random
import time
import datetime
import os

# --- Configuration ---
LOG_DIR = "./logs"
ACCESS_LOG = f"{LOG_DIR}/access.log"

NUM_ENTRIES = 800
ATTACK_PROBABILITY = 0.35  # 35% of traffic is malicious

# --- Data Banks ---
LEGITIMATE_IPS = ["192.168.1.10", "192.168.1.15", "10.0.0.5", "172.16.0.8", "8.8.8.8", "1.1.1.1", "142.250.190.46"]
ATTACKER_IPS = ["185.15.59.224", "104.24.120.2", "45.33.32.156", "111.22.33.44", "193.168.0.1"]

PATHS = ["/", "/index.html", "/about.php", "/contact.php", "/login.php", "/products.php", "/images/logo.png", "/api/v1/status"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:89.0) Gecko/20100101 Firefox/89.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 14_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1"
]
REFERERS = ["-", "https://www.google.com/", "https://bing.com/", "https://twitter.com/"]

# --- Attack Payloads ---
SQLI_PAYLOADS = [
    "/?id=1' OR '1'='1",
    "/?username=admin'--",
    "/?search=1 UNION SELECT 1,2,3,version()--",
    "/?category=electronics; DROP TABLE users;"
]

XSS_PAYLOADS = [
    "/?q=<script>alert('xss')</script>",
    "/?comment=<img src=x onerror=alert(1)>",
    "/?name=%3Cscript%3Ealert%28document.cookie%29%3C%2Fscript%3E"
]

LFI_PAYLOADS = [
    "/?file=../../../../etc/passwd",
    "/?page=../windows/system32/cmd.exe",
    "/?include=php://filter/convert.base64-encode/resource=index.php"
]

CMD_INJECTION_PAYLOADS = [
    "/?cmd=cat%20/etc/shadow",
    "/?exec=whoami",
    "/?ping=127.0.0.1;id",
    "/?dir=%7C%20ls%20-la"
]

SSRF_PAYLOADS = [
    "/?url=http://169.254.169.254/latest/meta-data/",
    "/?fetch=http://localhost:6379/",
    "/?proxy=file:///etc/passwd"
]

current_time = datetime.datetime.now() - datetime.timedelta(hours=2) # Start 2 hours ago

# Advances the global current_time by a random interval to simulate realistic traffic flow.
def advance_time():
    global current_time
    # Advance time by 1 to 15 seconds to simulate real traffic spread
    current_time += datetime.timedelta(seconds=random.randint(1, 15))
    return current_time.strftime("%d/%b/%Y:%H:%M:%S +0300")

# Helper function to append a log entry string to the specified log file.
def write_log(filename, entry):
    with open(filename, "a") as f:
        f.write(entry + "\n")

# Generates a standard, non-malicious log entry from a legitimate IP.
def create_legitimate_request():
    ip = random.choice(LEGITIMATE_IPS)
    timestamp = advance_time()
    path = random.choice(PATHS)
    method = random.choice(["GET", "GET", "POST", "HEAD"])
    status = random.choice([200, 200, 200, 301, 304, 404])
    size = random.randint(500, 5000)
    user_agent = random.choice(USER_AGENTS)
    referer = random.choice(REFERERS)
    
    log = f'{ip} - - [{timestamp}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" "{user_agent}"'
    write_log(ACCESS_LOG, log)

# Simulates an SQL Injection attack by generating a request with a malicious SQL payload.
def create_sqli_attack():
    ip = random.choice(ATTACKER_IPS)
    timestamp = advance_time()
    path = random.choice(SQLI_PAYLOADS)
    status = random.choice([200, 500])
    size = random.randint(200, 1000)
    user_agent = "sqlmap/1.5.2#dev (http://sqlmap.org)"
    
    log = f'{ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} {size} "-" "{user_agent}"'
    write_log(ACCESS_LOG, log)

# Simulates a Cross-Site Scripting (XSS) attack by injecting a JavaScript payload into the request.
def create_xss_attack():
    ip = random.choice(ATTACKER_IPS)
    timestamp = advance_time()
    path = random.choice(XSS_PAYLOADS)
    status = 200 
    size = random.randint(200, 1000)
    user_agent = random.choice(USER_AGENTS)
    referer = random.choice(["-", f"http://malicious.com/?cookie=<script>alert('steal')</script>"])
    
    log = f'{ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} {size} "{referer}" "{user_agent}"'
    write_log(ACCESS_LOG, log)

# Simulates a Local File Inclusion (LFI) or Path Traversal attack attempting to access system files.
def create_lfi_attack():
    ip = random.choice(ATTACKER_IPS)
    timestamp = advance_time()
    path = random.choice(LFI_PAYLOADS)
    status = random.choice([403, 200]) 
    size = random.randint(200, 1000)
    user_agent = "Nikto/2.1.6"
    
    log = f'{ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} {size} "-" "{user_agent}"'
    write_log(ACCESS_LOG, log)

# Simulates an OS Command Injection attack attempting to execute system commands via the web server.
def create_cmd_injection_attack():
    ip = random.choice(ATTACKER_IPS)
    timestamp = advance_time()
    path = random.choice(CMD_INJECTION_PAYLOADS)
    status = 200
    size = random.randint(100, 3000)
    user_agent = "curl/7.68.0"
    
    log = f'{ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} {size} "-" "{user_agent}"'
    write_log(ACCESS_LOG, log)

# Simulates a Server-Side Request Forgery (SSRF) attack attempting to access internal endpoints.
def create_ssrf_attack():
    ip = random.choice(ATTACKER_IPS)
    timestamp = advance_time()
    path = random.choice(SSRF_PAYLOADS)
    status = random.choice([200, 500, 504])
    size = random.randint(100, 500)
    user_agent = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
    
    log = f'{ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} {size} "-" "{user_agent}"'
    write_log(ACCESS_LOG, log)

# Simulates a Brute-Force authentication attack by generating a rapid succession of failed login attempts.
def create_bruteforce_attack():
    ip = random.choice(ATTACKER_IPS)
    user_agent = "Hydra/9.1"
    path = "/login.php"
    
    # Generate 15 failed logins rapidly
    for _ in range(15):
        global current_time
        current_time += datetime.timedelta(milliseconds=random.randint(100, 500))
        timestamp = current_time.strftime("%d/%b/%Y:%H:%M:%S +0300")
        
        status = 401
        size = 350
        log = f'{ip} - - [{timestamp}] "POST {path} HTTP/1.1" {status} {size} "-" "{user_agent}"'
        write_log(ACCESS_LOG, log)

# Simulates a Distributed Denial of Service (DDoS) flood by rapidly sending a high volume of requests.
def create_ddos_flood():
    """Simulate a DDoS volumetric flood — 50 rapid requests from one IP"""
    ip = random.choice(ATTACKER_IPS)
    user_agent = random.choice([
        "python-requests/2.25.1",
        "Go-http-client/1.1",
        "Apache-HttpClient/4.5.13"
    ])
    path = random.choice(PATHS)
    
    for _ in range(50):
        global current_time
        current_time += datetime.timedelta(milliseconds=random.randint(10, 80))
        timestamp = current_time.strftime("%d/%b/%Y:%H:%M:%S +0300")
        status = random.choice([200, 503, 429])
        size = random.randint(0, 200)
        log = f'{ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} {size} "-" "{user_agent}"'
        write_log(ACCESS_LOG, log)

# The main entry point of the script: initializes the log file and orchestrates the generation of traffic.
def main():
    os.makedirs(LOG_DIR, exist_ok=True)
    open(ACCESS_LOG, 'w').close()

    print(f"[*] Generating {NUM_ENTRIES} highly realistic log entries with advanced attacks...")
    
    attacks = [create_sqli_attack, create_xss_attack, create_lfi_attack, create_cmd_injection_attack, create_ssrf_attack, create_bruteforce_attack, create_ddos_flood]
    
    for _ in range(NUM_ENTRIES):
        if random.random() < ATTACK_PROBABILITY:
            attack_func = random.choice(attacks)
            attack_func()
        else:
            create_legitimate_request()
            
    print(f"[+] Advanced log generation complete.")

if __name__ == "__main__":
    main()
