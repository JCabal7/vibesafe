"""
VibeSafe — Is your vibe-coded app safe?
Static security scanner for non-technical users.
"""
import os
import re
import json
import zipfile
import tempfile
import shutil
from flask import Flask, request, jsonify, send_from_directory
from pathlib import Path
from datetime import datetime

app = Flask(__name__, static_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static'))

# Security patterns to check
CHECKS = {
    "exposed_secrets": {
        "name": "Exposed Secrets & API Keys",
        "icon": "🔑",
        "patterns": [
            (r'(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[=:]\s*["\'][\w\-]{16,}', "Hardcoded API key or secret found"),
            (r'(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}', "Hardcoded password found"),
            (r'sk-[a-zA-Z0-9]{20,}', "OpenAI API key exposed"),
            (r'AIza[a-zA-Z0-9_-]{35}', "Google API key exposed"),
            (r'ghp_[a-zA-Z0-9]{36}', "GitHub personal access token exposed"),
            (r'xox[baprs]-[a-zA-Z0-9\-]{10,}', "Slack token exposed"),
            (r'AKIA[0-9A-Z]{16}', "AWS access key exposed"),
        ],
        "severity": "critical",
        "fix": "Move all secrets to environment variables (.env) and never commit them. Add .env to .gitignore."
    },
    "missing_auth": {
        "name": "Missing Authentication",
        "icon": "🚪",
        "patterns": [
            (r'@app\.(?:get|post|put|delete|route)\([^)]*\)(?!\s*(?:def|@login_required|@auth))', "API endpoint without auth decorator"),
            (r'router\.(?:get|post|put|delete)\([^)]*\)(?!\s*(?:auth|middleware))', "Route without auth middleware"),
        ],
        "file_patterns": [
            ("**/routes/*.py", "Routes file found — check if auth middleware is applied"),
            ("**/routes/*.js", "Routes file found — check if auth middleware is applied"),
        ],
        "severity": "critical",
        "fix": "Add authentication middleware to all routes. Even a simple password check is better than nothing."
    },
    "raw_sql": {
        "name": "SQL Injection Risk",
        "icon": "💉",
        "patterns": [
            (r'(?:SELECT|INSERT|UPDATE|DELETE|DROP)\s+.*?(?:f["\']|%|\+|\.format)', "SQL with string formatting — SQL injection risk"),
            (r'execute\s*\(\s*["\'].*?(?:\+|%s|{)', "SQL query built with string concatenation"),
        ],
        "severity": "critical",
        "fix": "Use parameterized queries or an ORM. Never build SQL with string concatenation."
    },
    "exposed_env": {
        "name": "Exposed Config Files",
        "icon": "📄",
        "patterns": [],
        "file_checks": [
            ".env",
            ".env.local",
            ".env.production",
            "config.json",
            "database.yml",
            "credentials.json",
            "serviceAccountKey.json",
        ],
        "severity": "high",
        "fix": "Add these files to .gitignore. They should never be in your project repository."
    },
    "open_cors": {
        "name": "Open CORS Policy",
        "icon": "🌐",
        "patterns": [
            (r'Access-Control-Allow-Origin\s*[=:]\s*["\']?\*["\']?', "CORS allows all origins"),
            (r'CORS\s*\(\s*\*["\']', "Wildcard CORS configuration"),
            (r'cors\s*\(\s*\{[^}]*origin\s*[=:]\s*["\']?\*', "CORS allows all origins"),
        ],
        "severity": "high",
        "fix": "Restrict CORS to specific domains you trust. Never use wildcard (*) in production."
    },
    "pii_exposure": {
        "name": "Personal Data Exposure",
        "icon": "🏥",
        "patterns": [
            (r'(?:ssn|social.security|social_security)\s*[=:]', "Social security number handling found"),
            (r'(?:credit.card|card_number|cc_number)\s*[=:]', "Credit card number handling found"),
            (r'(?:patient|medical|health_record|diagnosis)\s*[=:]', "Medical/health data handling — HIPAA concern"),
            (r'(?:passport|drivers.license)\s*[=:]', "Government ID handling found"),
        ],
        "severity": "critical",
        "fix": "Sensitive personal data needs encryption at rest and in transit. Check if you comply with HIPAA/GDPR."
    },
    "debug_mode": {
        "name": "Debug Mode in Production",
        "icon": "🐛",
        "patterns": [
            (r'(?:DEBUG|debug)\s*[=:]\s*(?:True|true|1)', "Debug mode enabled"),
            (r'app\.run\([^)]*debug\s*=\s*True', "Flask debug mode enabled"),
            (r'NODE_ENV\s*[=:]\s*["\']?development', "Node running in development mode"),
        ],
        "severity": "medium",
        "fix": "Set debug mode to False in production. Debug mode exposes internal details to attackers."
    },
    "no_https": {
        "name": "Missing HTTPS",
        "icon": "🔒",
        "patterns": [
            (r'http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[^\s"\']+', "HTTP URL to non-local resource — should use HTTPS"),
        ],
        "severity": "medium",
        "fix": "Use HTTPS for all external URLs. HTTP transmits data in plaintext."
    },
    "hardcoded_db": {
        "name": "Hardcoded Database Connection",
        "icon": "🗄️",
        "patterns": [
            (r'(?:mongodb|postgres|mysql|sqlite)://[^\s"\']+', "Database connection string hardcoded"),
            (r'(?:DATABASE_URL|MONGO_URI|DB_HOST)\s*[=:]\s*["\'][^\s"\']+', "Database URL hardcoded"),
        ],
        "severity": "high",
        "fix": "Use environment variables for database connections. Never hardcode connection strings."
    }
}

def scan_file(filepath, relative_path):
    """Scan a single file for security issues."""
    findings = []
    
    try:
        with open(filepath, 'r', errors='ignore') as f:
            content = f.read()
    except:
        return findings
    
    for check_id, check in CHECKS.items():
        for pattern, description in check.get("patterns", []):
            matches = re.findall(pattern, content, re.IGNORECASE)
            if matches:
                # Get line numbers
                for i, line in enumerate(content.split('\n'), 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append({
                            "check": check_id,
                            "name": check["name"],
                            "severity": check["severity"],
                            "description": description,
                            "file": relative_path,
                            "line": i,
                            "fix": check["fix"]
                        })
                        break  # One finding per pattern per file
    
    return findings

def scan_project(zip_path):
    """Scan an uploaded project zip."""
    findings = []
    files_scanned = 0
    file_types = set()
    
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            with zipfile.ZipFile(zip_path, 'r') as z:
                z.extractall(tmpdir)
        except zipfile.BadZipFile:
            return {"error": "Invalid zip file"}
        
        for root, dirs, files in os.walk(tmpdir):
            # Skip common non-code directories
            dirs[:] = [d for d in dirs if d not in {
                'node_modules', '.git', '__pycache__', 'venv', '.venv',
                'dist', 'build', '.next', '.cache', 'vendor'
            }]
            
            for fname in files:
                fpath = os.path.join(root, fname)
                relpath = os.path.relpath(fpath, tmpdir)
                
                # Check for exposed config files
                for check_id, check in CHECKS.items():
                    for bad_file in check.get("file_checks", []):
                        if fname == bad_file:
                            findings.append({
                                "check": check_id,
                                "name": check["name"],
                                "severity": check["severity"],
                                "description": f"Exposed config file: {fname}",
                                "file": relpath,
                                "line": 0,
                                "fix": check["fix"]
                            })
                
                # Only scan text-based files
                ext = os.path.splitext(fname)[1].lower()
                if ext in {'.py', '.js', '.ts', '.jsx', '.tsx', '.rb', '.php', '.go', '.java',
                           '.env', '.yml', '.yaml', '.json', '.toml', '.cfg', '.ini', '.conf',
                           '.html', '.css', '.sql', '.sh', '.bash', '.zsh', '.vue', '.svelte'}:
                    file_types.add(ext)
                    files_scanned += 1
                    findings.extend(scan_file(fpath, relpath))
    
    # Deduplicate findings
    seen = set()
    unique = []
    for f in findings:
        key = (f["check"], f["file"], f["line"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    
    # Calculate score
    severity_weights = {"critical": 25, "high": 15, "medium": 5, "low": 1}
    total_deduction = sum(severity_weights.get(f["severity"], 0) for f in unique)
    score = max(0, 100 - total_deduction)
    
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    
    # Group findings by check
    grouped = {}
    for f in unique:
        cid = f["check"]
        if cid not in grouped:
            grouped[cid] = {
                "name": f["name"],
                "severity": f["severity"],
                "fix": f["fix"],
                "count": 0,
                "files": []
            }
        grouped[cid]["count"] += 1
        grouped[cid]["files"].append({"file": f["file"], "line": f["line"]})
    
    return {
        "score": score,
        "grade": grade,
        "files_scanned": files_scanned,
        "file_types": sorted(file_types),
        "total_issues": len(unique),
        "critical": sum(1 for f in unique if f["severity"] == "critical"),
        "high": sum(1 for f in unique if f["severity"] == "high"),
        "medium": sum(1 for f in unique if f["severity"] == "medium"),
        "findings": grouped,
        "scanned_at": datetime.utcnow().isoformat()
    }

@app.route('/')
def index():
    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
    return send_from_directory(static_dir, 'index.html')

@app.route('/api/scan', methods=['POST'])
def scan():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    
    f = request.files['file']
    if not f.filename.endswith('.zip'):
        return jsonify({"error": "Please upload a .zip file"}), 400
    
    with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tmp:
        f.save(tmp.name)
        result = scan_project(tmp.name)
        os.unlink(tmp.name)
    
    return jsonify(result)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
