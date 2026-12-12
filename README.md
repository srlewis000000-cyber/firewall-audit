# Firewall Audit Tool

A PowerShell script that reads every Windows Firewall rule and writes a color-coded HTML report, so risky rules stand out.

## What it does

The script gets every rule with `Get-NetFirewallRule`, then pulls each rule's port filter (`Get-NetFirewallPortFilter`) and address filter (`Get-NetFirewallAddressFilter`). Each rule is checked against basic criteria and flagged:

- **Red (Concern):** inbound allow rules from any source on all ports. Look at these first.
- **Yellow (Review):** disabled rules, inbound rules that allow all protocols, and inbound allow rules from any source on specific ports.
- **Green (OK):** outbound rules, rules limited to specific remote addresses, and other rules that look properly scoped.

The HTML report has summary counts at the top and a full table of every rule.

## How to run it

Run PowerShell as Administrator so the script can read all rules:

1. Right-click PowerShell and choose **Run as Administrator**
2. Go to the folder with the script
3. Run:

```powershell
.\audit-firewall.ps1
```

4. Open `firewall_report.html`, written to the current folder, in a browser

Without admin rights, some rules may not be readable. The script prints a message if that happens.

## Sample output

`sample_report.html` shows the report format without running the script. Each row lists the rule name, direction, action, protocol, ports, remote address and whether it's enabled.

## Notes

- A default Windows install has hundreds of firewall rules, and some built-in ones (network discovery, file sharing) are broad.
- Port and address filters need a separate cmdlet call per rule, so the script takes a few seconds.

## Requirements

- Windows 10/11
- PowerShell 5.1 or later
- Administrator privileges (recommended)
