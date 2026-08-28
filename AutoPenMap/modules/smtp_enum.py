import socket
from modules.utils import run_command

def run_smtp(target, port=25):
    print(f"[*] Running SMTP enumeration on {target}:{port}...")

    result = {}

    # Banner grab via socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect((target, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        result["banner"] = banner

        # VRFY common users to check user enumeration
        users = ["root", "admin", "administrator", "test", "user"]
        vrfy_results = {}
        for user in users:
            s.send(f"VRFY {user}\r\n".encode())
            resp = s.recv(1024).decode(errors="ignore").strip()
            vrfy_results[user] = resp

        result["vrfy"] = vrfy_results

        # Check for open relay
        s.send(b"EHLO test\r\n")
        ehlo = s.recv(1024).decode(errors="ignore").strip()
        result["ehlo"] = ehlo

        s.close()
    except Exception as e:
        result["banner"] = f"[!] Could not connect to SMTP on port {port}: {str(e)}"

    # Also use nmap SMTP scripts
    nmap_smtp = run_command([
        "nmap", "-p", str(port), "--script",
        "smtp-open-relay,smtp-enum-users,smtp-commands",
        target
    ], timeout=60)
    result["nmap_scripts"] = nmap_smtp

    print(f"[+] SMTP done.")
    return result
