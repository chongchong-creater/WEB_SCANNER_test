import requests
import argparse
from urllib.parse import urlparse

def webscan(target_url):
    try:
        print(f"\n[*] Scanning URL: {target_url}")
        response = requests.get(target_url, verify=False, timeout=10)

        print("\n=== HTTP Response Information ===")
        print(f"[+] Status Code: {response.status_code}")
        print(f"[+] Server Header: {response.headers.get('Server', 'N/A')}")
        print(f"[+] Content-Type: {response.headers.get('Content-Type', 'N/A')}")
        print(f"[+] Content-Length: {response.headers.get('Content-Length', 'N/A')}")

        print("\n=== Cookies ===")
        if response.cookies:
            for cookie in response.cookies:
                print(f"[+] {cookie.name} = {cookie.value}")
        else:
            print("[-] No cookies set")

        print("\n=== Raw Headers ===")
        for key, value in response.headers.items():
            print(f"{key}: {value}")

    except requests.exceptions.RequestException as e:
        print(f"[!] Error: {e}")

def main():
    parser = argparse.ArgumentParser(description="🛡️ WebScanner - Basic HTTP Info Collector")
    parser.add_argument("--url", required=True, help="Target URL (e.g. https://example.com)")
    args = parser.parse_args()

    # URL 보정 (http 추가)
    if not args.url.startswith("http"):
        args.url = "http://" + args.url

    webscan(args.url)

if __name__ == "__main__":
    # SSL 경고 끄기
    requests.packages.urllib3.disable_warnings()
    main()
