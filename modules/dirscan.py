import requests
import argparse
from urllib.parse import urljoin

def dirscan(base_url, wordlist_path):
    try:
        with open(wordlist_path, "r", encoding="utf-8") as f:
            paths = [line.strip() for line in f if line.strip()]
    except Exception as e:
        print(f"[!] Failed to read wordlist: {e}")
        return

    print(f"\n[*] Scanning {len(paths)} paths on: {base_url}\n")

    for path in paths:
        full_url = urljoin(base_url + "/", path + "/")
        try:
            res = requests.get(full_url, timeout=5, allow_redirects=False, verify=False)
            if res.status_code in [200, 301, 302, 403]:
                print(f"[+] Found: {full_url} (Status: {res.status_code})")
        except requests.RequestException:
            continue

def main():
    parser = argparse.ArgumentParser(description="📂 DirScan - Directory Discovery Tool")
    parser.add_argument("--url", required=True, help="Target base URL (e.g. https://example.com)")
    parser.add_argument("--wordlist", default="payloads/diretory.txt", help="Path to wordlist file")
    args = parser.parse_args()

    if not args.url.startswith("http"):
        args.url = "http://" + args.url

    dirscan(args.url, args.wordlist)

if __name__ == "__main__":
    requests.packages.urllib3.disable_warnings()
    main()
