import os
from datetime import datetime

SEVERITY_COLORS = {
    "Critical": "#c0392b",
    "High":     "#e67e22",
    "Medium":   "#f1c40f",
    "Low":      "#27ae60"
}

def severity_badge(level):
    color = SEVERITY_COLORS.get(level, "#888")
    return f'<span style="background:{color};color:#fff;padding:3px 10px;border-radius:4px;font-weight:bold;font-size:12px;">{level}</span>'

def section(title, content_html):
    return f"""
    <div class="section">
      <h2>{title}</h2>
      {content_html}
    </div>
    """

def pre(text):
    safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f'<pre>{safe}</pre>'

def generate_report(target, results, vulns, start_time):
    end_time = datetime.now()
    duration = str(end_time - start_time).split(".")[0]

    critical = sum(1 for v in vulns if v["severity"] == "Critical")
    high     = sum(1 for v in vulns if v["severity"] == "High")
    medium   = sum(1 for v in vulns if v["severity"] == "Medium")
    low      = sum(1 for v in vulns if v["severity"] == "Low")

    # ── Vuln table ───────────────────────────────────────────────
    vuln_rows = ""
    for v in vulns:
        vuln_rows += f"""
        <tr>
          <td>{severity_badge(v['severity'])}</td>
          <td><strong>{v['title']}</strong><br><small>{v['description']}</small></td>
          <td>{v['recommendation']}</td>
        </tr>"""

    vuln_table = f"""
    <table>
      <tr><th>Severity</th><th>Finding</th><th>Recommendation</th></tr>
      {vuln_rows if vuln_rows else '<tr><td colspan="3">No vulnerabilities flagged.</td></tr>'}
    </table>"""

    # ── Module sections ──────────────────────────────────────────
    nmap    = results.get("nmap", {})
    smb     = results.get("smb", {})
    snmp    = results.get("snmp", {})
    dns     = results.get("dns", {})
    smtp    = results.get("smtp", {})
    ldap    = results.get("ldap", {})
    nfs     = results.get("nfs", {})

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <title>AutoPenMap Report — {target}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f0f2f5; color: #222; }}
    header {{ background: #1a253c; color: #fff; padding: 30px 40px; }}
    header h1 {{ font-size: 28px; letter-spacing: 1px; }}
    header p  {{ color: #a0b0c8; margin-top: 6px; font-size: 14px; }}
    .summary {{ display: flex; gap: 16px; padding: 24px 40px; flex-wrap: wrap; }}
    .card {{ background: #fff; border-radius: 8px; padding: 18px 28px; flex: 1; min-width: 160px;
             box-shadow: 0 2px 6px rgba(0,0,0,.08); text-align: center; }}
    .card .num {{ font-size: 36px; font-weight: bold; }}
    .card .lbl {{ font-size: 13px; color: #666; margin-top: 4px; }}
    .critical {{ color: #c0392b; }} .high {{ color: #e67e22; }}
    .medium   {{ color: #d4ac0d; }} .low  {{ color: #27ae60; }}
    .content  {{ padding: 0 40px 40px; }}
    .section  {{ background: #fff; border-radius: 8px; margin-bottom: 20px;
                 padding: 24px 28px; box-shadow: 0 2px 6px rgba(0,0,0,.08); }}
    .section h2 {{ font-size: 18px; color: #1a253c; border-bottom: 2px solid #e8ecf0;
                   padding-bottom: 10px; margin-bottom: 16px; }}
    pre {{ background: #1e2738; color: #a8d8a8; padding: 16px; border-radius: 6px;
           font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-all;
           max-height: 400px; overflow-y: auto; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th {{ background: #1a253c; color: #fff; padding: 10px 14px; text-align: left; font-size: 13px; }}
    td {{ padding: 10px 14px; border-bottom: 1px solid #eee; font-size: 13px; vertical-align: top; }}
    tr:hover td {{ background: #f8f9ff; }}
    h3 {{ color: #2c3e50; margin: 16px 0 8px; font-size: 15px; }}
    footer {{ text-align: center; padding: 20px; color: #999; font-size: 12px; }}
  </style>
</head>
<body>

<header>
  <h1>&#x1F6E1; AutoPenMap — Pentest Enumeration Report</h1>
  <p>Target: <strong>{target}</strong> &nbsp;|&nbsp;
     Scan started: {start_time.strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp;
     Duration: {duration} &nbsp;|&nbsp;
     Generated: {end_time.strftime('%Y-%m-%d %H:%M:%S')}
  </p>
</header>

<div class="summary">
  <div class="card"><div class="num critical">{critical}</div><div class="lbl">Critical</div></div>
  <div class="card"><div class="num high">{high}</div><div class="lbl">High</div></div>
  <div class="card"><div class="num medium">{medium}</div><div class="lbl">Medium</div></div>
  <div class="card"><div class="num low">{low}</div><div class="lbl">Low</div></div>
  <div class="card"><div class="num">{len(vulns)}</div><div class="lbl">Total Findings</div></div>
</div>

<div class="content">

  {section("&#x26A0; Flagged Vulnerabilities", vuln_table)}

  {section("1. Nmap — Port Scan Results",
    "<h3>Quick Scan (Top 1000 Ports)</h3>" + pre(nmap.get("quick","N/A")) +
    "<h3>Full Port Scan</h3>" + pre(nmap.get("full","N/A"))
  )}

  {section("2. SMB / NetBIOS Enumeration",
    "<h3>enum4linux Output</h3>" + pre(smb.get("enum4linux","N/A")) +
    "<h3>Null Session Test</h3>" + pre(smb.get("null_session","N/A"))
  )}

  {section("3. SNMP Enumeration",
    "<h3>Community String: public</h3>" + pre(snmp.get("public","N/A")) +
    "<h3>Community String: private</h3>" + pre(snmp.get("private","N/A"))
  )}

  {section("4. DNS Enumeration",
    "<h3>dig ANY</h3>" + pre(dns.get("dig_any","N/A")) +
    "<h3>Zone Transfer (AXFR)</h3>" + pre(dns.get("zone_transfer","N/A")) +
    "<h3>Reverse Lookup</h3>" + pre(dns.get("reverse","N/A")) +
    "<h3>dnsenum</h3>" + pre(dns.get("dnsenum","N/A"))
  )}

  {section("5. SMTP Enumeration",
    "<h3>Banner</h3>" + pre(smtp.get("banner","N/A")) +
    "<h3>VRFY User Enumeration</h3>" + pre(str(smtp.get("vrfy",{}))) +
    "<h3>Nmap SMTP Scripts</h3>" + pre(smtp.get("nmap_scripts","N/A"))
  )}

  {section("6. LDAP Enumeration",
    "<h3>Anonymous Bind Attempt</h3>" + pre(ldap.get("anon_bind","N/A")) +
    "<h3>Base DN Dump</h3>" + pre(ldap.get("base_dump","N/A")) +
    "<h3>Nmap LDAP Scripts</h3>" + pre(ldap.get("nmap_scripts","N/A"))
  )}

  {section("7. NFS Enumeration",
    "<h3>showmount -e</h3>" + pre(nfs.get("showmount","N/A")) +
    "<h3>Nmap NFS Scripts</h3>" + pre(nfs.get("nmap_scripts","N/A"))
  )}

</div>

<footer>AutoPenMap &mdash; CEH Course Project by Waasay &mdash; For educational use only</footer>
</body>
</html>"""

    os.makedirs("output", exist_ok=True)
    path = f"output/report_{target}.html"
    with open(path, "w") as f:
        f.write(html)

    return path
