from modules.utils import run_command

def run_ldap(target):
    print(f"[*] Running LDAP enumeration on {target}...")

    # Anonymous bind attempt
    anon_bind = run_command([
        "ldapsearch", "-x", "-H", f"ldap://{target}",
        "-b", "", "-s", "base"
    ], timeout=30)

    # Try to dump base DN
    base_dump = run_command([
        "ldapsearch", "-x", "-H", f"ldap://{target}",
        "-b", "dc=example,dc=com"
    ], timeout=30)

    # Nmap LDAP scripts
    nmap_ldap = run_command([
        "nmap", "-p", "389,636", "--script",
        "ldap-rootdse,ldap-search",
        target
    ], timeout=60)

    print(f"[+] LDAP done.")
    return {
        "anon_bind": anon_bind,
        "base_dump": base_dump,
        "nmap_scripts": nmap_ldap
    }
