from modules.utils import run_command

def run_nfs(target):
    print(f"[*] Running NFS enumeration on {target}...")

    # List exported shares
    showmount = run_command(["showmount", "-e", target], timeout=30)

    # Nmap NFS scripts
    nmap_nfs = run_command([
        "nmap", "-p", "111,2049", "--script",
        "nfs-ls,nfs-showmount,nfs-statfs",
        target
    ], timeout=60)

    print(f"[+] NFS done.")
    return {
        "showmount": showmount,
        "nmap_scripts": nmap_nfs
    }
