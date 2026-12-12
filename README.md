# Firewall Audit Tool

A PowerShell script that pulls all Windows Firewall rules and spits out a color-coded HTML report so you can see what's going on with your firewall at a glance.

## Why I Built This

I was taking CIS 350 (Operating Systems and Networks) and we were talking about how Windows Firewall works under the hood. I realized I had no idea what rules were actually running on my own machine. Turns out there are like 300+ rules on a default Windows install and some of them are pretty wide open. So I wrote this to audit them automatically and flag anything that looks sketchy.

## What It Does

The script grabs every firewall rule using PowerShell's `Get-NetFirewallRule` cmdlet, then for each one it also pulls the port filter and address filter info. It checks each rule against some basic security criteria and flags them:

- **Red (Concern)**: Inbound rules that allow traffic from any source, especially on all ports. These are the ones you want to look at first.
- **Yellow (Review)**: Disabled rules (why are they off?), rules allowing all protocols inbound, or inbound allow rules from any source on specific ports.
- **Green (OK)**: Rules that look properly configured, outbound rules, rules with specific remote addresses, etc.

Then it generates an HTML file you can open in any browser with a summary dashboard at the top and a full color-coded table of every rule.

## How to Run It

You need PowerShell (comes with Windows) and ideally admin privileges to see all the rules.

1. Open PowerShell as Administrator (right-click, Run as Administrator)
2. Navigate to wherever you saved the script
3. Run it:

```powershell
.\audit-firewall.ps1
```

4. It outputs `firewall_report.html` in the current directory
5. Open that file in your browser

If you don't run as admin, it might not be able to read all the rules or might error out. The script will tell you if that happens.

## Sample Output

Check out `sample_report.html` in this repo to see what the report looks like. I included it so you don't have to run the script just to see the output format.

The report has:
- Summary boxes at the top showing total rules and how many are flagged in each category
- A big table with every rule, color coded by risk level
- Each row shows the rule name, direction, action, protocol, ports, remote address, and whether it's enabled

## What I Learned

- Windows has WAY more firewall rules than I expected, even on a fresh install
- A lot of the default rules are pretty permissive, especially for things like network discovery and file sharing
- PowerShell's firewall cmdlets are actually pretty powerful but the documentation is kind of scattered
- Getting port and address filters requires separate cmdlet calls for each rule, which is why the script takes a few seconds to run
- Color coding makes security audit data so much easier to read than just raw text output

## Requirements

- Windows 10/11
- PowerShell 5.1 or later
- Administrator privileges (recommended)
