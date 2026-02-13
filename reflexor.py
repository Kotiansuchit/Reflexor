#!/usr/bin/env python3
import requests, argparse, re, os, threading, sys
from urllib.parse import urlparse, parse_qs, urlencode, quote
from concurrent.futures import ThreadPoolExecutor

# --- CONFIG ---
PROBE = "zXSS"
TIMEOUT = 7

def banner():
    print(r"""
    ██████╗ ███████╗███████╗██╗     ███████╗██╗  ██╗ ██████╗ ██████╗ 
    ██╔══██╗██╔════╝██╔════╝██║     ██╔════╝╚██╗██╔╝██╔═══██╗██╔══██╗
    ██████╔╝█████╗  █████╗  ██║     █████╗   ╚███╔╝ ██║   ██║██████╔╝
    ██╔══██╗██╔══╝  ██╔══╝  ██║     ██╔══╝   ██╔██╗ ██║   ██║██╔══██╗
    ██║  ██║███████╗██║     ███████╗███████╗██╔╝ ██╗╚██████╔╝██║  ██║
    ╚═╝  ╚═╝╚══════╝╚═╝     ╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝
              -- Context-Aware XSS Discovery Engine --
    """)

class ReflexorPro:
    def __init__(self, threads, output_dir="results"):
        self.threads = threads
        self.output_dir = output_dir
        self.processed_count = 0
        
        # Ensure directory exists but DO NOT delete contents
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
            
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"})
        self.lock = threading.Lock()
        requests.packages.urllib3.disable_warnings()

    def get_context(self, html):
        if re.search(r"<script[^>]*>.*" + PROBE, html, re.I | re.S): return "JS"
        if re.search(r'=["\'][^"\']*' + PROBE, html): return "ATTR"
        return "HTML"

    def clean_params(self, params):
        cleaned = {}
        for k, v in params.items():
            val = v[0]
            cleaned[k] = "1" if val == "FUZZ" else val
        return cleaned

    def scan_target(self, url, payloads, total_urls):
        parsed = urlparse(url)
        base_path = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        raw_params = parse_qs(parsed.query)
        domain = parsed.netloc

        # Counter Update
        with self.lock:
            self.processed_count += 1
            sys.stdout.write(f"\r[*] Progress: {self.processed_count}/{total_urls} URLs scanned...")
            sys.stdout.flush()

        for param in raw_params:
            test_params = self.clean_params(raw_params)
            test_params[param] = PROBE
            
            try:
                # Probe request
                r = self.session.get(base_path, params=test_params, timeout=TIMEOUT, verify=False)
                if PROBE not in r.text: continue
                
                context = self.get_context(r.text)
                print(f"\n[+] Reflection in {param} ({context}) on {domain}")

                for payload in payloads:
                    final_params = self.clean_params(raw_params)
                    final_params[param] = payload 
                    
                    target_url = f"{base_path}?{urlencode(final_params)}"
                    res = self.session.get(target_url, timeout=TIMEOUT, verify=False)
                    
                    if payload in res.text and not any(enc in res.text for enc in ["&lt;", "&quot;", "&#34;"]):
                        with self.lock:
                            print(f"\n[🔥] XSS CONFIRMED!")
                            print(f"URL: {target_url}\n")
                            
                            # 'a' means append. It will NOT delete old results.
                            with open(f"{self.output_dir}/{domain}.txt", "a") as f:
                                f.write(f"{target_url}\n")
                        break 
            except Exception:
                continue

def main():
    banner()
    parser = argparse.ArgumentParser()
    parser.add_argument("-l", "--list", required=True)
    parser.add_argument("-p", "--payloads", required=True)
    parser.add_argument("-t", "--threads", type=int, default=20)
    args = parser.parse_args()

    try:
        with open(args.list) as f: urls = [l.strip() for l in f if "?" in l]
        with open(args.payloads) as f: payloads = [l.strip() for l in f if l.strip()]
    except Exception as e:
        print(f"[-] Error: {e}")
        return

    engine = ReflexorPro(args.threads)
    total_urls = len(urls)
    print(f"[+] Total URLs: {total_urls} | Total Payloads: {len(payloads)}")
    print(f"--- Scanning Started ---\n")

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        for url in urls:
            executor.submit(engine.scan_target, url, payloads, total_urls)

    print(f"\n\n[✓] Scan Complete. Check the 'results' folder.")

if __name__ == "__main__":
    main()
