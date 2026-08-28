def check_vulnerabilities(results):
    """
    Parse all module outputs and return a list of flagged vulnerabilities.
    Each vuln is a dict: { title, description, severity, recommendation }
    Severity levels: Critical / High / Medium / Low
    """
    vulns = []

    def flag(title, description, severity, recommendation):
        vulns.append({
            "title": title,
            "description": description,
            "severity": severity,
            "recommendation": recommendation
        })
        print(f"  [!] {severity.upper()}: {title}")

    # ── SNMP ─────────────────────────────────────────────────────────
    snmp = results.get("snmp", {})
    if snmp.get("public") and "[!]" not in snmp["public"] and len(snmp["public"]) > 50:
        flag(
            "Default SNMP Community String 'public' In Use",
            "SNMP responded to the default community string 'public', exposing system OID data.",
            "High",
            "Change the SNMP community string to a strong, non-default value. Consider disabling SNMPv1/v2c and using SNMPv3 with authentication."
        )
    if snmp.get("private") and "[!]" not in snmp["private"] and len(snmp["private"]) > 50:
        flag(
            "Default SNMP Community String 'private' In Use",
            "SNMP responded to the default community string 'private', which may allow write access.",
            "Critical",
            "Immediately change the SNMP community string. The 'private' string typically grants write access to device configuration."
        )

    # ── SMB ──────────────────────────────────────────────────────────
    smb = results.get("smb", {})
    null = smb.get("null_session", "")
    if null and "Sharename" in null and "[!]" not in null:
        flag(
            "SMB Null Session Allowed",
            "The target allows unauthenticated SMB connections (null session), exposing share listings.",
            "High",
            "Disable null sessions via Group Policy or registry: RestrictAnonymous = 2."
        )
    enum4 = smb.get("enum4linux", "")
    if enum4 and "445/tcp open" in enum4:
        flag(
            "SMB Port 445 Open",
            "Port 445 (SMB) is open. If unpatched, may be vulnerable to MS17-010 (EternalBlue).",
            "Critical",
            "Ensure MS17-010 patch is applied. Run: nmap --script smb-vuln-ms17-010 to confirm. Block port 445 at the firewall if SMB is not required."
        )

    # ── LDAP ─────────────────────────────────────────────────────────
    ldap = results.get("ldap", {})
    anon = ldap.get("anon_bind", "")
    if anon and "numEntries" in anon:
        flag(
            "Anonymous LDAP Bind Successful",
            "LDAP allows anonymous (unauthenticated) binds, exposing directory structure.",
            "High",
            "Disable anonymous LDAP binds in the directory service configuration."
        )

    # ── NFS ──────────────────────────────────────────────────────────
    nfs = results.get("nfs", {})
    showmount = nfs.get("showmount", "")
    if showmount and "Export list" in showmount:
        if "*" in showmount or "0.0.0.0" in showmount:
            flag(
                "NFS Share Exported to Everyone (*)",
                "An NFS share is exported with no access restrictions — any host can mount it.",
                "Critical",
                "Restrict NFS exports to specific trusted IP addresses in /etc/exports. Never use wildcard (*) in production."
            )
        else:
            flag(
                "NFS Shares Detected",
                "NFS exports were found. Verify that only authorised hosts have access.",
                "Medium",
                "Review /etc/exports and confirm all listed hosts are trusted."
            )

    # ── DNS ──────────────────────────────────────────────────────────
    dns = results.get("dns", {})
    zt = dns.get("zone_transfer", "")
    if zt and "Transfer failed" not in zt and "connection refused" not in zt.lower() and len(zt) > 100:
        flag(
            "DNS Zone Transfer Successful",
            "The DNS server allowed a full zone transfer (AXFR), exposing all DNS records.",
            "High",
            "Restrict zone transfers to authorised secondary DNS servers only using BIND ACLs or equivalent."
        )

    # ── SMTP ─────────────────────────────────────────────────────────
    smtp = results.get("smtp", {})
    nmap_smtp = smtp.get("nmap_scripts", "")
    if nmap_smtp and "Server is an open relay" in nmap_smtp:
        flag(
            "SMTP Open Relay Detected",
            "The SMTP server is configured as an open relay and will forward mail for any sender.",
            "Critical",
            "Configure the SMTP server to only relay mail for authorised domains/IP addresses."
        )
    vrfy = smtp.get("vrfy", {})
    confirmed_users = [u for u, r in vrfy.items() if r.startswith("250") or r.startswith("252")]
    if confirmed_users:
        flag(
            f"SMTP User Enumeration Possible (VRFY)",
            f"SMTP VRFY command confirmed existence of users: {', '.join(confirmed_users)}",
            "Medium",
            "Disable the VRFY command on your SMTP server to prevent user enumeration."
        )

    return vulns
