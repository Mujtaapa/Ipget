#!/usr/bin/env python3
"""
Advanced Reverse IP Lookup Tool - Multi-Source
Author: Custom Script
Supports: YouGetSignal, VirusTotal, SecurityTrails
"""

import requests
import sys
import argparse
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import init, Fore, Style

init(autoreset=True)

BANNER = f"""
{Fore.CYAN}╔══════════════════════════════════════════════════════════════╗
║     Advanced Reverse IP Lookup v3.0 - Multi-Source Engine      ║
║              Find ALL domains hosted on an IP                  ║
╚══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""

def banner():
    print(BANNER)

def query_yougetsignal(ip):
    """Source 1: YouGetSignal (free, limited ~100 domains)"""
    domains = []
    try:
        url = "https://domains.yougetsignal.com/domains.php"
        payload = {"remoteAddress": ip, "key": "", "_": ""}
        headers = {"User-Agent": "Mozilla/5.0", "Content-Type": "application/x-www-form-urlencoded"}
        
        response = requests.post(url, data=payload, headers=headers, timeout=15)
        data = response.json()
        
        if data.get("status") == "Success":
            domains = [d[0] for d in data.get("domainArray", [])]
        print(f"{Fore.GREEN}[+] YouGetSignal:{Fore.WHITE} Found {len(domains)} domains")
    except Exception as e:
        print(f"{Fore.RED}[-] YouGetSignal Error: {str(e)}")
    return domains

def query_virustotal(ip, api_key=None):
    """Source 2: VirusTotal API (requires free API key - 500 requests/day)"""
    domains = []
    if not api_key:
        return domains
    
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}/resolutions"
        headers = {"x-apikey": api_key, "User-Agent": "Mozilla/5.0"}
        
        response = requests.get(url, headers=headers, timeout=15)
        data = response.json()
        
        if "data" in data:
            for item in data["data"]:
                if "host_name" in item.get("attributes", {}):
                    domains.append(item["attributes"]["host_name"])
        domains = list(set(domains))
        print(f"{Fore.GREEN}[+] VirusTotal:{Fore.WHITE} Found {len(domains)} domains")
    except Exception as e:
        print(f"{Fore.RED}[-] VirusTotal Error: {str(e)}")
    return domains

def query_criminalip(ip):
    """Source 3: CriminalIP API (free tier)"""
    domains = []
    try:
        url = f"https://api.criminalip.com/v1/ip/domain?ip={ip}"
        headers = {"User-Agent": "Mozilla/5.0"}
        # Note: CriminalIP requires registration
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            domains = data.get("data", {}).get("domains", [])
        print(f"{Fore.GREEN}[+] CriminalIP:{Fore.WHITE} Found {len(domains)} domains")
    except:
        pass
    return domains

def query_hackertarget(ip):
    """Source 4: HackerTarget (free, no API key needed)"""
    domains = []
    try:
        url = f"https://api.hackertarget.com/reverseiplookup/?q={ip}"
        response = requests.get(url, timeout=15)
        if response.status_code == 200:
            domains = [d.strip() for d in response.text.split('\n') if d.strip() and 'error' not in d.lower()]
        print(f"{Fore.GREEN}[+] HackerTarget:{Fore.WHITE} Found {len(domains)} domains")
    except Exception as e:
        print(f"{Fore.RED}[-] HackerTarget Error: {str(e)}")
    return domains

def query_viewdns(ip):
    """Source 5: ViewDNS.info (scraping, may get 500+ domains)"""
    domains = []
    try:
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0"})
        
        # First get the form
        resp = session.get(f"https://viewdns.info/reverseip/?host={ip}&t=1")
        
        # Extract CSRF token if exists
        token = ""
        if 'name="token"' in resp.text:
            import re
            token_match = re.search(r'name="token"\s+value="([^"]+)"', resp.text)
            if token_match:
                token = token_match.group(1)
        
        # Submit query
        data = {"host": ip, "t": "1", "submit": "Submit"}
        if token:
            data["token"] = token
            
        resp = session.post("https://viewdns.info/reverseip/", data=data)
        
        # Parse HTML table
        if 'Reverse IP Lookup Results' in resp.text:
            lines = resp.text.split('\n')
            for line in lines:
                if '.com' in line or '.net' in line or '.org' in line or '.io' in line or '.xyz' in line:
                    if 'target="_blank">' in line:
                        domain = line.split('target="_blank">')[1].split('<')[0]
                        if domain and '.' in domain and len(domain) < 100:
                            domains.append(domain)
        domains = list(set(domains))[:1000]  # Limit to 1000
        print(f"{Fore.GREEN}[+] ViewDNS.info:{Fore.WHITE} Found {len(domains)} domains")
    except Exception as e:
        print(f"{Fore.RED}[-] ViewDNS Error: {str(e)}")
    return domains

def save_results(domains, output_file):
    """Save domains to file"""
    if output_file:
        with open(output_file, 'w', encoding='utf-8') as f:
            for domain in domains:
                f.write(f"{domain}\n")
        print(f"\n{Fore.GREEN}[✓] Results saved to: {Fore.CYAN}{output_file}{Style.RESET_ALL}")

def print_results(domains, ip):
    """Print domains in a beautiful formatted table"""
    if not domains:
        print(f"\n{Fore.RED}[!] No domains found for {ip}{Style.RESET_ALL}")
        return
    
    print(f"\n{Fore.CYAN}╔══════════════════════════════════════════════════════════════╗")
    print(f"║  Total Domains Found: {len(domains):,} on {ip:<30}║")
    print(f"╚══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}")
    
    print(f"\n{Fore.MAGENTA}┌──────┬────────────────────────────────────────────────────┐")
    print(f"│{Fore.YELLOW}  #   │ Domain Name                                        {Fore.MAGENTA}│")
    print(f"├──────┼────────────────────────────────────────────────────┤")
    
    for idx, domain in enumerate(domains[:100], 1):  # Show first 100 in terminal
        # Color by TLD
        if domain.endswith(('.com', '.net', '.org')):
            color = Fore.CYAN
        elif domain.endswith(('.icu', '.cfd', '.buzz', '.xyz', '.top', '.cf', '.ga', '.tk', '.ml')):
            color = Fore.RED
        elif domain.endswith(('.io', '.dev', '.app')):
            color = Fore.GREEN
        else:
            color = Fore.CYAN
            
        print(f"{Fore.MAGENTA}│ {color}{idx:<4} │ {domain:<50}{Fore.MAGENTA}│")
    
    if len(domains) > 100:
        print(f"{Fore.MAGENTA}├──────┴────────────────────────────────────────────────────┤")
        print(f"│{Fore.YELLOW}  ... and {len(domains)-100:,} more domains (see output file)      {Fore.MAGENTA}│")
    
    print(f"{Fore.MAGENTA}└────────────────────────────────────────────────────────────┘{Style.RESET_ALL}")

def main():
    parser = argparse.ArgumentParser(description='Advanced Reverse IP Lookup - Find ALL domains on an IP')
    parser.add_argument('-i', '--ip', required=True, help='Target IP address')
    parser.add_argument('-o', '--output', help='Save results to file')
    parser.add_argument('-t', '--threads', type=int, default=3, help='Number of threads (default: 3)')
    parser.add_argument('--virustotal-key', help='VirusTotal API key (optional but recommended)')
    
    args = parser.parse_args()
    
    banner()
    print(f"{Fore.YELLOW}[*] Target IP: {Fore.CYAN}{args.ip}")
    print(f"{Fore.YELLOW}[*] Starting multi-source scan...\n{Style.RESET_ALL}")
    
    all_domains = set()
    
    # List of query functions
    queries = [
        (query_yougetsignal, (args.ip,)),
        (query_hackertarget, (args.ip,)),
        (query_viewdns, (args.ip,)),
        (query_criminalip, (args.ip,)),
    ]
    
    if args.virustotal_key:
        queries.append((query_virustotal, (args.ip, args.virustotal_key)))
    
    # Run queries in parallel
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        future_to_source = {executor.submit(func, *args): func.__name__ for func, args in queries}
        
        for future in as_completed(future_to_source):
            try:
                domains = future.result()
                all_domains.update(domains)
                time.sleep(0.5)  # Rate limiting
            except Exception as e:
                print(f"{Fore.RED}[-] Error: {str(e)}")
    
    all_domains = sorted(list(all_domains))
    
    print(f"\n{Fore.CYAN}╔══════════════════════════════════════════════════════════════╗")
    print(f"║  {Fore.GREEN}✓ SCAN COMPLETE{Fore.CYAN}                                                ║")
    print(f"╚══════════════════════════════════════════════════════════════╝")
    
    print_results(all_domains, args.ip)
    
    if args.output:
        save_results(all_domains, args.output)
    
    print(f"\n{Fore.CYAN}[*] Total unique domains gathered: {Fore.GREEN}{len(all_domains):,}{Style.RESET_ALL}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}[!] Interrupted by user{Style.RESET_ALL}")
        sys.exit(0)