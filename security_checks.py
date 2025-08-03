import re
import json
from datetime import datetime, timedelta
from typing import Dict, Any, Tuple, List
from pymongo import MongoClient

client = MongoClient("mongodb://localhost:27017/")
db = client["secureheal"]
security_rules_col = db["security_rules"]
blocked_ips_col = db["blocked_ips"]
rate_limit_col = db["rate_limits"]

def create_default_security_rules(api_key):
    """Create default security rules for a new API key"""
    default_rules = [
        {
            "api_key": api_key,
            "rule_name": "SQL Injection Detection",
            "attack_type": "SQLi",
            "patterns": [
                r"(?i)\bunion\s+select\b", r"(?i)\bdrop\s+table\b", r"(?i)\binsert\s+into\b",
                r"(?i)\bdelete\s+from\b", r"(?i)'\s*or\s*'1'\s*=\s*'1", r"(?i)\"\s*or\s*\"1\"\s*=\s*\"1",
                r"(?i)'\s*or\s*1\s*=\s*1", r"(?i)\bexec\s*\(", r"(?i)\bexecute\s*\(",
                r"(?i)\bsp_executesql\b", r"(?i)\bxp_cmdshell\b", r"(?i)\bwaitfor\s+delay\b",
                r"(?i)\bsleep\s*\(", r"(?i)\bbenchmark\s*\(", r"--\s*$", r";\s*--",
                r"0x[0-9a-fA-F]+", r"(?i)\bchar\s*\(", r"(?i)\bconcat\s*\(", r"(?i)\bsubstring\s*\("
            ],
            "severity": "Critical", "action": "block_ip", "enabled": True,
            "description": "Detects SQL injection attempts", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "Cross-Site Scripting (XSS)", "attack_type": "XSS",
            "patterns": [
                r"(?i)<script[^>]*>", r"(?i)</script>", r"(?i)javascript:", r"(?i)onerror\s*=",
                r"(?i)onload\s*=", r"(?i)onclick\s*=", r"(?i)onmouseover\s*=", r"(?i)onfocus\s*=",
                r"(?i)alert\s*\(", r"(?i)confirm\s*\(", r"(?i)prompt\s*\(", r"(?i)document\.cookie",
                r"(?i)window\.location", r"(?i)eval\s*\(", r"(?i)<iframe[^>]*>", r"(?i)<object[^>]*>",
                r"(?i)<embed[^>]*>", r"(?i)vbscript:", r"(?i)expression\s*\(", r"(?i)fromcharcode\s*\(",
                r"(?i)&#x[0-9a-fA-F]+;", r"(?i)&#[0-9]+;"
            ],
            "severity": "High", "action": "log_and_alert", "enabled": True,
            "description": "Detects XSS attempts", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "Command Injection", "attack_type": "Command Injection",
            "patterns": [
                r";\s*rm\s+-rf", r";\s*cat\s+", r";\s*ls\s+", r"&&", r"\|\|", r"`[^`]*`",
                r"\$$$[^)]*$$", r"(?i)wget\s+", r"(?i)curl\s+", r"(?i)nc\s+", r"(?i)netcat\s+",
                r"/bin/bash", r"/bin/sh", r"(?i)powershell", r"(?i)cmd\.exe", r"(?i)system\s*\(",
                r"(?i)exec\s*\(", r"(?i)shell_exec\s*\(", r"(?i)passthru\s*\(", r">\s*/dev/null", r"2>&1"
            ],
            "severity": "Critical", "action": "block_ip", "enabled": True,
            "description": "Detects command injection attempts", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "Directory Traversal", "attack_type": "Directory Traversal",
            "patterns": [
                r"\.\./", r"\.\.\\", r"/etc/passwd", r"/etc/shadow", r"/etc/hosts", r"web\.config",
                r"\.htaccess", r"(?i)c:\\windows\\system32", r"(?i)c:\\boot\.ini", r"\.\./\.\./",
                r"\.\.\\\.\.\\", r"%2e%2e%2f", r"%2e%2e%5c", r"..%2f", r"..%5c", r"%252e%252e%252f"
            ],
            "severity": "High", "action": "log_and_alert", "enabled": True,
            "description": "Detects directory traversal attempts", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "Remote File Inclusion (RFI)", "attack_type": "RFI",
            "patterns": [
                r"(?i)http://[^/]+/", r"(?i)https://[^/]+/", r"(?i)ftp://[^/]+/", r"(?i)file://",
                r"(?i)php://input", r"(?i)php://filter", r"(?i)data://", r"(?i)expect://",
                r"(?i)zip://", r"(?i)compress\.zlib://", r"(?i)compress\.bzip2://",
                r"\?[^=]*=http", r"\?[^=]*=ftp", r"&[^=]*=http", r"&[^=]*=ftp"
            ],
            "severity": "High", "action": "block_ip", "enabled": True,
            "description": "Detects remote file inclusion attempts", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "Local File Inclusion (LFI)", "attack_type": "LFI",
            "patterns": [
                r"(?i)\?[^=]*=\.\./", r"(?i)&[^=]*=\.\./", r"(?i)\?[^=]*=/etc/", r"(?i)&[^=]*=/etc/",
                r"(?i)\?[^=]*=c:\\", r"(?i)&[^=]*=c:\\", r"(?i)include\s*=\s*['\"]?\.\./",
                r"(?i)require\s*=\s*['\"]?\.\./", r"(?i)file\s*=\s*['\"]?\.\./",
                r"(?i)page\s*=\s*['\"]?\.\./", r"(?i)path\s*=\s*['\"]?\.\./", r"null\x00", r"%00"
            ],
            "severity": "High", "action": "log_and_alert", "enabled": True,
            "description": "Detects local file inclusion attempts", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "User Agent Spoofing/Bots", "attack_type": "Bot/Spoofing",
            "patterns": [
                r"(?i)sqlmap", r"(?i)nikto", r"(?i)nmap", r"(?i)masscan", r"(?i)zap", r"(?i)burp",
                r"(?i)acunetix", r"(?i)nessus", r"(?i)openvas", r"(?i)w3af", r"(?i)havij",
                r"(?i)pangolin", r"(?i)python-requests", r"(?i)curl/", r"(?i)wget/",
                r"(?i)libwww-perl", r"(?i)bot", r"(?i)crawler", r"(?i)spider", r"(?i)scraper",
                r"^$", r"(?i)test", r"(?i)scanner"
            ],
            "severity": "Medium", "action": "log_and_monitor", "enabled": True,
            "description": "Detects suspicious user agents", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "CSRF Token Manipulation", "attack_type": "CSRF",
            "patterns": [
                r"(?i)csrf[_-]?token\s*=\s*['\"]?\s*['\"]?", r"(?i)_token\s*=\s*['\"]?\s*['\"]?",
                r"(?i)authenticity[_-]?token\s*=\s*['\"]?\s*['\"]?", r"(?i)anti[_-]?csrf\s*=\s*['\"]?\s*['\"]?",
                r"(?i)xsrf[_-]?token\s*=\s*['\"]?\s*['\"]?"
            ],
            "severity": "Medium", "action": "log_and_alert", "enabled": True,
            "description": "Detects CSRF token manipulation", "created_at": datetime.now(), "updated_at": datetime.now()
        },
        {
            "api_key": api_key, "rule_name": "API Abuse Patterns", "attack_type": "API Abuse",
            "patterns": [
                r"(?i)admin", r"(?i)root", r"(?i)administrator", r"(?i)test", r"(?i)demo",
                r"(?i)guest", r"(?i)user", r"(?i)password", r"(?i)passwd", r"(?i)login",
                r"(?i)auth", r"(?i)token", r"(?i)key", r"(?i)secret", r"(?i)config",
                r"(?i)backup", r"(?i)database", r"(?i)db", r"(?i)sql"
            ],
            "severity": "Low", "action": "log_and_monitor", "enabled": True,
            "description": "Detects API abuse patterns", "created_at": datetime.now(), "updated_at": datetime.now()
        }
    ]
    
    security_rules_col.insert_many(default_rules)
    return len(default_rules)

def is_ip_blocked(ip_address: str) -> bool:
    """Check if IP is currently blocked"""
    blocked_entry = blocked_ips_col.find_one({
        "ip_address": ip_address,
        "status": "active",
    })
    return blocked_entry is not None

def block_ip_address(ip_address: str, reason: str, attack_type: str, api_key: str, duration_hours: int = 24):
    """Block an IP address for specified duration"""
    
    blocked_entry = {
        "ip_address": ip_address, "api_key": api_key, "reason": reason, "attack_type": attack_type,
        "blocked_at": datetime.now(), "status": "active", "block_count": 1
    }
    
    existing = blocked_ips_col.find_one({"ip_address": ip_address, "api_key": api_key, "status": "active"})
    
    if existing:
        blocked_ips_col.update_one(
            {"_id": existing["_id"]},
            {"$set": { "reason": f"{existing.get('reason', '')}; {reason}", "updated_at": datetime.now()}, "$inc": {"block_count": 1}}
        )
    else:
        blocked_ips_col.insert_one(blocked_entry)

def check_rate_limit(ip_address: str, api_key: str, limit_per_minute: int = 20) -> bool:
    """Check if IP exceeds rate limit"""
    one_minute_ago = datetime.now() - timedelta(minutes=1)
    
    request_count = rate_limit_col.count_documents({
        "ip_address": ip_address, "api_key": api_key, "timestamp": {"$gte": one_minute_ago}
    })
    
    rate_limit_col.insert_one({"ip_address": ip_address, "api_key": api_key, "timestamp": datetime.now()})
    
    one_hour_ago = datetime.now() - timedelta(hours=1)
    rate_limit_col.delete_many({"timestamp": {"$lt": one_hour_ago}})
    
    return request_count >= limit_per_minute

def analyze_payload_with_database_rules(payload: Any, api_key: str, ip_address: str, user_agent: str = "") -> Tuple[bool, str, Dict, str]:
    """Analyze payload against database-stored security rules"""
    
    # Check rate limiting first
    if check_rate_limit(ip_address, api_key):
        return True, "Rate Limiting", {
            "status": "malicious", 
            "reason": "Rate limit exceeded", 
            "confidence": "high",
            "patterns_found": [],
            "rules_triggered": [{
                "rule_name": "Rate Limiting",
                "attack_type": "Rate Limiting",
                "severity": "High",
                "action": "block_ip"
            }]
        }, "block_ip"
    
    # Convert payload to string for analysis
    if isinstance(payload, dict):
        payload_str = json.dumps(payload, default=str)
    elif isinstance(payload, (list, tuple)):
        payload_str = str(payload)
    else:
        payload_str = str(payload) if payload else ""
    
    # Get enabled rules for this API key
    rules = security_rules_col.find({"api_key": api_key, "enabled": True})
    
    # Initialize attack details
    attack_details = {
        "patterns_found": [], 
        "rules_triggered": [], 
        "confidence": "low", 
        "status": "safe"
    }
    
    highest_severity_action = "allow"
    primary_attack_type = "Safe"
    
    # Analyze against each rule
    for rule in rules:
        rule_triggered = False
        patterns_found = []
        
        # Check payload against rule patterns
        for pattern in rule.get("patterns", []):
            try:
                # Check payload content
                if payload_str and re.search(pattern, payload_str, re.IGNORECASE | re.MULTILINE):
                    patterns_found.append(pattern)
                    rule_triggered = True
                
                # Check user agent for bot/spoofing rules
                if rule["attack_type"] == "Bot/Spoofing" and user_agent:
                    if re.search(pattern, user_agent, re.IGNORECASE):
                        patterns_found.append(f"User-Agent: {pattern}")
                        rule_triggered = True
                        
            except re.error:
                # Skip invalid regex patterns
                continue
        
        # If rule was triggered, add to attack details
        if rule_triggered:
            attack_details["patterns_found"].extend(patterns_found)
            attack_details["rules_triggered"].append({
                "rule_name": rule["rule_name"], 
                "attack_type": rule["attack_type"],
                "severity": rule["severity"], 
                "action": rule["action"], 
                "patterns": patterns_found
            })
            attack_details["status"] = "malicious"
            
            # Determine highest severity action
            if rule["severity"] == "Critical":
                attack_details["confidence"] = "high"
                highest_severity_action = "block_ip"
                primary_attack_type = rule["attack_type"]
            elif rule["severity"] == "High" and highest_severity_action != "block_ip":
                attack_details["confidence"] = "medium" if attack_details["confidence"] == "low" else attack_details["confidence"]
                if highest_severity_action == "allow":
                    highest_severity_action = rule.get("action", "log_and_alert")
                    primary_attack_type = rule["attack_type"]
            elif rule["severity"] == "Medium" and highest_severity_action == "allow":
                highest_severity_action = rule.get("action", "log_and_monitor")
                primary_attack_type = rule["attack_type"]
    
    # Return results
    if attack_details["status"] == "malicious":
        return True, primary_attack_type, attack_details, highest_severity_action
    
    # For safe requests, return minimal details
    return False, "Safe", {"status": "safe"}, "allow"

def get_blocked_ips(api_key: str) -> List[Dict]:
    """Get list of blocked IPs for an API key"""
    blocked_ips = list(blocked_ips_col.find({
        "api_key": api_key, "status": "active", 
    }).sort("blocked_at", -1))

    
    return blocked_ips

def unblock_ip(ip_address: str, api_key: str) -> bool:
    """Unblock an IP address"""
    result = blocked_ips_col.update_many(
        {"ip_address": ip_address, "api_key": api_key, "status": "active"},
        {"$set": {"status": "unblocked", "unblocked_at": datetime.now()}}
    )
    return result.modified_count > 0

def analyze_payload_for_attacks(payload: Any) -> Tuple[bool, str, Dict]:
    """Legacy function for backward compatibility"""
    if not payload:
        return False, "Safe", {"status": "safe"}
    
    payload_str = str(payload)
    
    # Basic SQL injection check
    sql_patterns = [r"(?i)\bunion\s+select\b", r"(?i)'\s*or\s*'1'\s*=\s*'1", r"--"]
    for pattern in sql_patterns:
        if re.search(pattern, payload_str):
            return True, "SQLi", {"status": "malicious", "pattern": pattern}
    
    return False, "Safe", {"status": "safe"}
