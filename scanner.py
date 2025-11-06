#!/usr/bin/env python3
# scanner.py — template + static CSS aware scanner with Korean status labels (취약/안전/알 수 없음)
from flask import Flask, render_template, request, redirect, url_for
import subprocess
import os
import sys

# Use the same Python executable that's running this process. On Windows
# many systems don't have a `python3` command, so use `sys.executable`
# to ensure child modules run with the same interpreter.
PY = sys.executable

app = Flask(__name__, template_folder="templates", static_folder="static")

MODULES = {
    "web_info": {
        "label": "web_info (Basic HTTP info)",
        "cmd": lambda target, extra: [PY, os.path.join("modules", "web_info.py"), "--url", target]
    },
    "dirscan": {
        "label": "dirscan (Directory discovery)",
        "cmd": lambda target, extra: [
            PY, os.path.join("modules", "dirscan.py"),
            "--url", target,
            "--wordlist", extra.get("wordlist") or os.path.join("payloads", "directory.txt")
        ]
    },
    "sql": {
        "label": "SQL (SQLi checks)",
        "cmd": lambda target, extra: [PY, os.path.join("modules", "SQL.py")]
    },
    "xss": {
        "label": "XSS (Selenium-based XSS checks)",
        "cmd": lambda target, extra: [
            PY, os.path.join("modules", "XSS.py"),
            "--url", target,
            "--chromedriver", extra.get("chromedriver") or "/usr/local/bin/chromedriver",
            "--headless"
        ]
    },
    "cmdinj": {
        "label": "command_injection (Command injection checks)",
        "cmd": lambda target, extra: (
            [PY, os.path.join("modules", "command_injection.py"), "--url", target]
            + (["--param", extra["param"]] if extra.get("param") else [])
            + (["--method", extra["method"]] if extra.get("method") else [])
        )
    }
}

WORDLIST_CANDIDATES = [
    os.path.join("payloads", "directory.txt"),
    os.path.join("payloads", "diretory.txt"),
    os.path.join("payloads", "diretory.tx"),
    os.path.join("payloads", "diretory.txt"),
]

def guess_wordlist():
    for p in WORDLIST_CANDIDATES:
        if os.path.isfile(p):
            return p
    return os.path.join("payloads", "directory.txt")

def run_command(command, timeout=60):
    try:
        proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "(no output)"
    except subprocess.TimeoutExpired as e:
        return -1, f"[TIMEOUT after {timeout}s] command: {' '.join(command)}\n{str(e)}"
    except Exception as e:
        return -2, f"[ERROR] command: {' '.join(command)}\n{str(e)}"

# Heuristic classifier: returns code 'VULNERABLE'|'NO_VULN'|'UNKNOWN'
def classify_output(output):
    o = (output or "").lower()
    positives = [
        "possible command injection", "possible sql", "possible xss", "injection_ok",
        "payload reflected", "uid=", "root@", "vulnerable",
        ">>> possible command injection", "time delay", "marker_found", "found:", "sqli", "xss",
        "command injection", "injection", "possible sql injection", "p o s s i b l e"
    ]
    negatives = [
        "no definite", "no strong evidence", "not vulnerable", "no vulnerability",
        "no evidence", "no html injection found", "not found", "no vulnerabilities found", "not vulnerable"
    ]
    for p in positives:
        if p in o:
            return "VULNERABLE"
    for n in negatives:
        if n in o:
            return "NO_VULN"
    if "[timeout" in o or "traceback" in o or "error" in o:
        return "UNKNOWN"
    # default: if output exists but no matches, mark as NO_VULN (less noisy)
    return "NO_VULN" if o.strip() else "UNKNOWN"

# Map code -> Korean label
LABEL_KO = {
    "VULNERABLE": "취약",
    "NO_VULN": "안전",
    "UNKNOWN": "알 수 없음"
}

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", modules=MODULES, selected=[], results=None, target="", wordlist="", summary_vuln=False)

@app.route("/scan", methods=["POST"])
def run_scan():
    target = request.form.get("target", "").strip()
    selected = request.form.getlist("modules")
    wordlist = request.form.get("wordlist", "").strip()
    param = request.form.get("param", "").strip()
    method = request.form.get("method", "").strip().upper() or None
    chromedriver = request.form.get("chromedriver", "").strip()

    if not target:
        return redirect(url_for("index"))

    results = []
    any_vuln = False

    for key in selected:
        if key not in MODULES:
            continue
        extra = {"wordlist": wordlist, "param": param, "method": method, "chromedriver": chromedriver}
        try:
            cmd = MODULES[key]["cmd"](target, extra)
        except Exception as e:
            results.append({"name": MODULES[key]["label"], "code": -3, "output": f"[BUILD_CMD_ERROR] {str(e)}", "vuln_code":"UNKNOWN", "vuln":LABEL_KO["UNKNOWN"]})
            continue

        timeout = 180 if key == "xss" else 90
        code, out = run_command(cmd, timeout=timeout)
        vulnst = classify_output(out)
        if vulnst == "VULNERABLE":
            any_vuln = True
        results.append({
            "name": MODULES[key]["label"],
            "code": code,
            "output": out,
            "vuln_code": vulnst,
            "vuln": LABEL_KO.get(vulnst, "알 수 없음")
        })

    return render_template("index.html",
                           modules=MODULES,
                           selected=selected,
                           results=results,
                           target=target,
                           wordlist=wordlist,
                           param=param,
                           method=method,
                           chromedriver=chromedriver,
                           summary_vuln=any_vuln)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)