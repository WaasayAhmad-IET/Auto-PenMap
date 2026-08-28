from modules.utils import run_command

def run_snmp(target):
    print(f"[*] Running SNMP enumeration on {target}...")

    # Walk with default community string 'public'
    snmpwalk = run_command([
        "snmpwalk", "-v2c", "-c", "public", target
    ], timeout=60)

    # Try 'private' community string too
    snmpwalk_private = run_command([
        "snmpwalk", "-v2c", "-c", "private", target
    ], timeout=30)

    print(f"[+] SNMP done.")
    return {
        "public": snmpwalk,
        "private": snmpwalk_private
    }
