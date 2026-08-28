#!/usr/bin/env python3

import argparse
import sys
from datetime import datetime

from modules.nmap_scan import run_nmap
from modules.smb_enum import run_smb
from modules.snmp_enum import run_snmp
from modules.dns_enum import run_dns
from modules.smtp_enum import run_smtp
from modules.ldap_enum import run_ldap
from modules.nfs_enum import run_nfs
from modules.vuln_flags import check_vulnerabilities
from report.generator import generate_report

BANNER = """
 █████╗ ██╗   ██╗████████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███╗   ███╗ █████╗ ██████╗ 
██╔══██╗██║   ██║╚══██╔══╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║████╗ ████║██╔══██╗██╔══██╗
███████║██║   ██║   ██║   ██║   ██║██████╔╝█████╗  ██╔██╗ ██║██╔████╔██║███████║██████╔╝
██╔══██║██║   ██║   ██║   ██║   ██║██╔═══╝ ██╔══╝  ██║╚██╗██║██║╚██╔╝██║██╔══██║██╔═══╝ 
██║  ██║╚██████╔╝   ██║   ╚██████╔╝██║     ███████╗██║ ╚████║██║ ╚═╝ ██║██║  ██║██║     
╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ╚═╝     ╚══════╝╚═╝  ╚═══╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝     
         Automated Pentest Enumeration & Reporting Tool  |  CEH Project by Waasay
"""

def main():
    print(BANNER)

    parser = argparse.ArgumentParser(description="AutoPenMap - Automated Pentest Enumeration Tool")
    parser.add_argument("--target", required=True, help="Target IP address (e.g. 192.168.1.100)")
    parser.add_argument("--skip", nargs="*", default=[],
                        help="Modules to skip: nmap smb snmp dns smtp ldap nfs")
    args = parser.parse_args()

    target = args.target
    skip = args.skip
    start_time = datetime.now()

    print(f"[*] Target     : {target}")
    print(f"[*] Start Time : {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[*] Skipping   : {skip if skip else 'None'}")
    print("-" * 80)

    results = {}

    # --- Run all modules ---
    if "nmap" not in skip:
        results["nmap"] = run_nmap(target)

    if "smb" not in skip:
        results["smb"] = run_smb(target)

    if "snmp" not in skip:
        results["snmp"] = run_snmp(target)

    if "dns" not in skip:
        results["dns"] = run_dns(target)

    if "smtp" not in skip:
        results["smtp"] = run_smtp(target)

    if "ldap" not in skip:
        results["ldap"] = run_ldap(target)

    if "nfs" not in skip:
        results["nfs"] = run_nfs(target)

    # --- Vulnerability flagging ---
    print("\n[*] Analysing results for vulnerabilities...")
    vulns = check_vulnerabilities(results)

    # --- Report generation ---
    print("[*] Generating report...")
    report_path = generate_report(target, results, vulns, start_time)

    print("-" * 80)
    print(f"[+] Scan complete. Report saved: {report_path}")
    print(f"[+] Total vulnerabilities flagged: {len(vulns)}")


if __name__ == "__main__":
    main()
