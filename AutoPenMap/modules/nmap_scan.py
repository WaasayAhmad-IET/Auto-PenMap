from modules.utils import run_command

def run_nmap(target):
    print(f"[*] Running Nmap scan on {target}...")
    
    # Full port scan with service/version + default scripts
    output = run_command([
        "nmap", "-sV", "-sC", "-p-", "--open",
        "-T4", "-oN", f"output/nmap_{target}.txt",
        target
    ], timeout=300)

    # Quick scan as fallback / summary
    quick = run_command([
        "nmap", "-sV", "--top-ports", "1000",
        "-T4", target
    ], timeout=120)

    print(f"[+] Nmap done.")
    return {
        "full": output,
        "quick": quick
    }
