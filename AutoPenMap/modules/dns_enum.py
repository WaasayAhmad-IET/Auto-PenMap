from modules.utils import run_command

def run_dns(target):
    print(f"[*] Running DNS enumeration on {target}...")

    # Basic records
    dig_any = run_command(["dig", f"@{target}", "any"], timeout=30)

    # Zone transfer attempt
    zone_transfer = run_command(["dig", f"@{target}", "axfr"], timeout=30)

    # Reverse lookup
    reverse = run_command(["dig", "-x", target], timeout=30)

    # dnsenum if available
    dnsenum = run_command(["dnsenum", target], timeout=60)

    print(f"[+] DNS done.")
    return {
        "dig_any": dig_any,
        "zone_transfer": zone_transfer,
        "reverse": reverse,
        "dnsenum": dnsenum
    }
