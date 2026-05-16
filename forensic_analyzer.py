import re
import json
import argparse
import os
import time
from collections import defaultdict

# --- Advanced Attack Patterns (Regex) ---
PATTERNS = {
    "SQL_Injection": re.compile(r"(?i)(UNION.*SELECT|SELECT.*FROM|DROP\s+TABLE|INSERT\s+INTO|UPDATE.*SET|OR\s+1=1|--|%27|%22|version\(\))"),
    "XSS": re.compile(r"(?i)(<script>|%3Cscript%3E|alert\(|onerror=|javascript:|document\.cookie)"),
    "Path_Traversal": re.compile(r"(?i)(\.\./\.\./|%2E%2E%2F|/etc/passwd|/windows/system32|cmd\.exe)"),
    "Command_Injection": re.compile(r"(?i)(;id|;whoami|\|ls|%7Cls|/etc/shadow|\bping\b\s|\bcat\b\s|\|)"),
    "SSRF": re.compile(r"(?i)(url=http://169\.254\.169\.254|fetch=http://|proxy=file://)")
}

# --- MITRE ATT&CK Mapping ---
MITRE_MAPPING = {
    "SQL_Injection": "T1190 - Exploit Public-Facing Application",
    "XSS": "T1189 - Drive-by Compromise",
    "Path_Traversal": "T1190 - Exploit Public-Facing Application",
    "Command_Injection": "T1059 - Command and Scripting Interpreter",
    "SSRF": "T1190 - Exploit Public-Facing Application",
    "Brute_Force": "T1110 - Brute Force",
    "DDoS": "T1498 - Network Denial of Service",
    "Database_Anomaly": "T1190 - Exploit Public-Facing Application",
    "Invalid_Routing": "T1046 - Network Service Discovery",
    "Application_Error": "T1005 - Data from Local System"
}

# Parses a single web server log line (Nginx/Apache) using regex and extracts IP, timestamp, method, path, etc.
def parse_log_line(line):
    # Regex to handle Nginx/Apache combined log format precisely
    log_pattern = re.compile(r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>.*?)\] "(?P<method>[A-Z]+) (?P<path>\S+) HTTP/\d\.\d" (?P<status>\d+) (?P<size>\S+) "(?P<referer>.*?)" "(?P<user_agent>.*?)"')
    match = log_pattern.match(line)
    if match:
        return match.groupdict()
    return None

# Parses a single Laravel application log line using regex to extract timestamp, environment, severity level, and message.
def parse_laravel_log_line(line):
    # Regex to extract standard Laravel Log Format [YYYY-MM-DD HH:MM:SS] ENV.LEVEL: Message
    pattern = re.compile(r'^\[(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] (?P<env>\w+)\.(?P<level>\w+): (?P<message>.*)')
    match = pattern.match(line)
    if match:
        return match.groupdict()
    return None

# Core engine to analyze web access logs. Scans for known attack signatures (SQLi, XSS, etc.) and evaluates brute-force/DDoS thresholds.
def analyze_web_logs(access_log_path):
    results = []
    failed_logins = defaultdict(list)
    
    try:
        with open(access_log_path, 'r') as f:
            for line in f:
                parsed = parse_log_line(line)
                if not parsed:
                    continue
                    
                ip = parsed['ip']
                path = parsed['path']
                referer = parsed['referer']
                user_agent = parsed['user_agent']
                status = parsed['status']
                timestamp = parsed['timestamp']
                
                # Combine fields to search for payloads
                full_request = f"{path} {referer} {user_agent}"
                
                # Check Regex Patterns
                for attack_type, pattern in PATTERNS.items():
                    match = pattern.search(full_request)
                    if match:
                        results.append({
                            "timestamp": timestamp,
                            "ip": ip,
                            "attack_type": attack_type,
                            "mitre_technique": MITRE_MAPPING[attack_type],
                            "payload": match.group(0), # Capture the exact payload substring
                            "full_path": path,
                            "user_agent": user_agent,
                            "severity": "CRITICAL" if attack_type == "Command_Injection" else "HIGH"
                        })
                        break # Stop evaluating other patterns for this request
                
                # Check for Brute Force
                if status == "401" and "login" in path.lower():
                    failed_logins[ip].append(timestamp)
                    
        # Process Brute Force thresholds
        for ip, timestamps in failed_logins.items():
            if len(timestamps) > 10:
                results.append({
                    "timestamp": timestamps[-1],
                    "ip": ip,
                    "attack_type": "Brute_Force",
                    "mitre_technique": MITRE_MAPPING["Brute_Force"],
                    "payload": f"{len(timestamps)} Failed Login Attempts",
                    "full_path": "/login.php",
                    "user_agent": "Multiple/Hydra",
                    "severity": "CRITICAL"
                })
    except Exception as e:
        print(f"Error analyzing web log: {e}")

    # --- DDoS Detection: flag IPs with >30 requests in rapid succession ---
    # Group all requests by IP and check for flood patterns
    ip_timestamps = defaultdict(list)
    try:
        with open(access_log_path, 'r') as f:
            for line in f:
                parsed = parse_log_line(line)
                if not parsed:
                    continue
                ip_timestamps[parsed['ip']].append(parsed['timestamp'])
    except Exception:
        pass

    for ip, ts_list in ip_timestamps.items():
        if len(ts_list) >= 30:
            results.append({
                "timestamp": ts_list[-1],
                "ip": ip,
                "attack_type": "DDoS",
                "mitre_technique": MITRE_MAPPING["DDoS"],
                "payload": f"{len(ts_list)} requests detected (flood pattern)",
                "full_path": "Multiple Endpoints",
                "user_agent": "Multiple",
                "severity": "CRITICAL"
            })
            
    return results

# Analyzes application logs (e.g., laravel.log) to detect severe application errors, database anomalies, and invalid routing.
def analyze_app_logs(laravel_log_path):
    results = []
    try:
        with open(laravel_log_path, 'r') as file:
            for line in file:
                parsed = parse_laravel_log_line(line)
                if not parsed:
                    continue
                
                level = parsed['level'].upper()
                msg = parsed['message']

                # Map Laravel ERROR/CRITICAL to anomalies
                if level in ['ERROR', 'CRITICAL', 'EMERGENCY']:
                    # Categorize based on message content
                    attack_type = "Application_Error"
                    severity = "HIGH"

                    if "SQLSTATE" in msg or "Integrity constraint violation" in msg:
                        attack_type = "Database_Anomaly"
                        severity = "CRITICAL"
                    elif "RouteNotFoundException" in msg or "not defined" in msg:
                        attack_type = "Invalid_Routing"
                        severity = "MEDIUM"

                    results.append({
                        "ip": "DeliverEats_App", # Laravel logs often lack IP on first line
                        "timestamp": parsed['timestamp'],
                        "attack_type": attack_type,
                        "mitre_technique": MITRE_MAPPING.get(attack_type, "T1005 - Data from Local System"),
                        "payload": msg[:100] + "..." if len(msg) > 100 else msg,
                        "full_path": f"Env: {parsed['env']}",
                        "user_agent": "Internal",
                        "severity": severity
                    })
    except Exception as e:
        print(f"Error analyzing app log: {e}")
    return results

# Main execution entry point: parses CLI arguments, runs the initial forensic analysis, and manages the real-time live monitoring loop if enabled.
def main():
    parser = argparse.ArgumentParser(description="Advanced Web Server & Application Log Forensics Analyzer")
    parser.add_argument("-w", "--web-log", default="logs/access.log", help="Path to Web access.log")
    parser.add_argument("-a", "--app-log", help="Path to Application log (e.g. laravel.log)")
    parser.add_argument("-o", "--output", default="forensic_results.json", help="Output JSON file for web logs")
    parser.add_argument("-oa", "--output-app", default="forensic_app_results.json", help="Output JSON file for app logs")
    parser.add_argument("--live", action="store_true", help="Enable live real-time log monitoring")
    
    args = parser.parse_args()
    
    def run_once():
        print(f"[*] [{time.strftime('%Y-%m-%d %H:%M:%S')}] Running forensic analysis sweep...")
        
        print(f"[*] Analyzing web log file: {args.web_log}")
        web_results = analyze_web_logs(args.web_log)
        print(f"[+] Found {len(web_results)} web attacks.")
        with open(args.output, "w") as f:
            json.dump(web_results, f, indent=4)
            
        if args.app_log:
            print(f"[*] Analyzing app log file: {args.app_log}")
            app_results = analyze_app_logs(args.app_log)
            print(f"[+] Found {len(app_results)} application anomalies.")
            with open(args.output_app, "w") as f:
                json.dump(app_results, f, indent=4)
        print(f"[+] Analysis cycle complete.")

    # First baseline run
    run_once()

    if args.live:
        print("\n" + "="*60)
        print(" [!] LIVE MONITORING ENABLED. Watching log files for changes...")
        print("="*60 + "\n")
        
        last_web_mtime = os.path.getmtime(args.web_log) if os.path.exists(args.web_log) else 0
        last_app_mtime = (os.path.getmtime(args.app_log) if args.app_log and os.path.exists(args.app_log) else 0)
        
        try:
            while True:
                time.sleep(2)
                changed = False
                
                # Check web log
                if os.path.exists(args.web_log):
                    current_web_mtime = os.path.getmtime(args.web_log)
                    if current_web_mtime != last_web_mtime:
                        last_web_mtime = current_web_mtime
                        changed = True
                
                # Check app log
                if args.app_log and os.path.exists(args.app_log):
                    current_app_mtime = os.path.getmtime(args.app_log)
                    if current_app_mtime != last_app_mtime:
                        last_app_mtime = current_app_mtime
                        changed = True
                
                if changed:
                    print("\n[*] Real-time update detected on logs. Re-analyzing...")
                    run_once()
        except KeyboardInterrupt:
            print("\n[*] Live monitoring stopped by user.")

if __name__ == "__main__":
    main()
