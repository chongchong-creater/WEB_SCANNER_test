#!/usr/bin/env python3
# modules/command_injection.py (patched)
# Usage example (project root):
# python3 modules/command_injection.py --url "https://bwapp.hakhub.net/login.php?username=admin&password=123" 

import os
import argparse
import requests
import time
from urllib.parse import urlsplit, parse_qsl, urlencode
requests.packages.urllib3.disable_warnings()  # 테스트 환경에서는 HTTPS 경고 무시

def payloads_from_file():
    base_dir = os.path.dirname(__file__)            # modules/
    project_root = os.path.abspath(os.path.join(base_dir, ".."))
    pfile = os.path.join(project_root, "payloads", "command_injection.txt")
    if not os.path.isfile(pfile):
        raise FileNotFoundError(f"Payload file not found: {pfile}")
    with open(pfile, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip()]

def send_request(method, url, params=None, data=None, timeout=15):
    t0 = time.time()
    if method.upper() == "GET":
        r = requests.get(url, params=params, verify=False, timeout=timeout)
    else:
        r = requests.post(url, params=None, data=data, verify=False, timeout=timeout)
    return r, time.time() - t0

def main():
    parser = argparse.ArgumentParser(description="Simple command injection tester (GET param based).")
    parser.add_argument("--url", required=True, help="Target URL (include query string if testing GET params).")
    parser.add_argument("--method", choices=["GET","POST"], default="GET", help="HTTP method to use for injection payloads.")
    parser.add_argument("--param", help="If URL has no query params, specify a single parameter name to test.")
    parser.add_argument("--marker", help="Optional marker expected in response (e.g., INJECTION_OK).")
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()

    url = args.url
    method = args.method.upper()
    timeout = args.timeout
    marker = args.marker

    # load payloads
    payloads = payloads_from_file()

    # parse params from url
    qs = dict(parse_qsl(urlsplit(url).query))
    base_url = urlsplit(url)._replace(query="").geturl()

    if not qs and not args.param and method == "GET":
        print("No query parameters found in URL and no --param specified. Provide a URL with ?param=... or --param name.")
        return

    # baseline request for comparison
    print("[*] Sending baseline request for comparison...")
    if qs:
        base_resp, base_time = send_request("GET", base_url, params=qs, timeout=timeout)
    else:
        # if no qs and param provided, send with empty value
        base_resp, base_time = send_request("GET", base_url, params={args.param:""}, timeout=timeout)
    base_len = len(base_resp.text)
    print(f"    baseline status={base_resp.status_code} len={base_len} time={base_time:.2f}s")

    targets = list(qs.keys()) if qs else [args.param]

    found_any = False

    for target_param in targets:
        print(f"\n[*] Testing parameter: {target_param}")
        for p in payloads:
            # prepare params copy
            new_params = qs.copy() if qs else {}
            new_params[target_param] = p

            # If user requests POST method, we send payload in body instead
            if method == "GET":
                r, elapsed = send_request("GET", base_url, params=new_params, timeout=timeout)
            else:
                r, elapsed = send_request("POST", base_url, data={target_param: p}, timeout=timeout)

            status = r.status_code
            length = len(r.text)

            # checks
            marker_found = False
            if marker:
                marker_found = marker in r.text

            payload_reflected = (p in r.text) or marker_found
            length_changed = (abs(length - base_len) > max(20, base_len*0.05))  # arbitrary threshold
            time_delay = elapsed - base_time

            # special case: if payload contains sleep or time-based function, consider time delay
            is_sleep_payload = any(x in p.lower() for x in ("sleep", "wait", "ping", "timeout"))

            # Decide result
            vulnerable = False
            reasons = []
            if payload_reflected:
                vulnerable = True
                reasons.append("payload reflected")
            if is_sleep_payload and time_delay > 3.0:
                vulnerable = True
                reasons.append(f"time delay {time_delay:.1f}s (sleep payload)")
            if not payload_reflected and length_changed:
                reasons.append(f"length changed ({base_len} -> {length})")

            print(f"  payload: {p!r}")
            print(f"    status={status} len={length} time={elapsed:.2f}s delta_time={time_delay:.2f}s")
            if reasons:
                print(f"    signs: {', '.join(reasons)}")
            if vulnerable:
                print(f"  >>> POSSIBLE COMMAND INJECTION at param '{target_param}' with payload: {p!r}")
                found_any = True
                # optionally stop on first discovery for this param
                break

        if not found_any:
            print(f"[*] No strong evidence for parameter '{target_param}' (checked {len(payloads)} payloads).")

    if not found_any:
        print("\n[*] No definite command injection found. Consider trying POST method, different parameters, or blind/time-based payloads.")

if __name__ == "__main__":
    main()
