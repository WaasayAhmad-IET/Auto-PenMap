from modules.utils import run_command

def run_smb(target):
    print(f"[*] Running SMB/NetBIOS enumeration on {target}...")

    # Full enum4linux scan
    enum4 = run_command(["enum4linux", "-a", target], timeout=120)

    # Null session check via smbclient
    null_session = run_command([
        "smbclient", "-L", f"//{target}/", "-N"
    ], timeout=30)

    print(f"[+] SMB done.")
    return {
        "enum4linux": enum4,
        "null_session": null_session
    }
