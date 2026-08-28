# AutoPenMap
**Automated Pentest Enumeration & Reporting Tool**
CEH Course Project | By Waasay | Submitted to Sir Nasir

---

## Requirements
- Kali Linux
- Python 3.x
- Tools: `nmap`, `enum4linux`, `snmpwalk`, `dig`, `dnsenum`, `ldapsearch`, `showmount`, `smbclient`

## How to Run

```bash
# Basic scan
python tool.py --target 192.168.1.100

# Skip specific modules
python tool.py --target 192.168.1.100 --skip snmp ldap
```

## Output
- Live terminal output with findings flagged in real time
- HTML report saved to: `output/report_<target_ip>.html`

## Project Structure
```
AutoPenMap/
├── tool.py                  # Main entry point
├── modules/
│   ├── utils.py             # Shared subprocess helper
│   ├── nmap_scan.py         # Nmap port/service scan
│   ├── smb_enum.py          # SMB / NetBIOS enumeration
│   ├── snmp_enum.py         # SNMP enumeration
│   ├── dns_enum.py          # DNS enumeration + zone transfer
│   ├── smtp_enum.py         # SMTP banner grab + relay check
│   ├── ldap_enum.py         # LDAP anonymous bind check
│   ├── nfs_enum.py          # NFS export enumeration
│   └── vuln_flags.py        # Vulnerability flagging logic
├── report/
│   └── generator.py         # HTML report generator
└── output/                  # Reports saved here
```

## CEH Modules Covered
| Module | Topic | Coverage |
|--------|-------|----------|
| Module 4 | Enumeration | Nmap, SMB, SNMP, DNS, SMTP, LDAP, NFS |
| Module 5 | Vulnerability Assessment | Automated flagging of misconfigurations |
| Module 6 | System Hacking | Identifies open attack vectors |
