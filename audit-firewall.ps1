# audit-firewall.ps1
# Pulls all Windows Firewall rules and generates an HTML report
# with color coding based on how risky each rule looks

$outputFile = "firewall_report.html"

Write-Host "Getting firewall rules... this might take a sec"

# grab all the rules
try {
    $rules = Get-NetFirewallRule -ErrorAction Stop
} catch {
    Write-Host "ERROR: Couldn't get firewall rules. Are you running as admin?" -ForegroundColor Red
    Write-Host "Try right-clicking PowerShell and selecting 'Run as Administrator'"
    exit 1
}

Write-Host "Found $($rules.Count) rules, analyzing..."

# counters for the summary
$totalRules = $rules.Count
$inboundCount = 0
$outboundCount = 0
$redCount = 0
$yellowCount = 0
$greenCount = 0

# build up the table rows
$tableRows = ""

foreach ($rule in $rules) {
    # get the port and address filters for this rule
    # some rules don't have these so we wrap in try/catch
    $protocol = "Any"
    $localPort = "Any"
    $remoteAddr = "Any"

    try {
        $portFilter = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
        if ($portFilter) {
            $protocol = $portFilter.Protocol
            $localPort = $portFilter.LocalPort
            if ($localPort -eq $null -or $localPort -eq "") { $localPort = "Any" }
        }
    } catch {
        # just leave as defaults
    }

    try {
        $addrFilter = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        if ($addrFilter) {
            $remoteAddr = $addrFilter.RemoteAddress
            if ($remoteAddr -eq $null -or $remoteAddr -eq "") { $remoteAddr = "Any" }
        }
    } catch {
        # leave as default
    }

    # figure out direction
    $direction = $rule.Direction.ToString()
    if ($direction -eq "Inbound") { $inboundCount++ }
    else { $outboundCount++ }

    $action = $rule.Action.ToString()
    $enabled = $rule.Enabled.ToString()
    $ruleName = $rule.DisplayName

    # make localPort and remoteAddr into strings if they're arrays
    if ($localPort -is [array]) { $localPort = $localPort -join ", " }
    if ($remoteAddr -is [array]) { $remoteAddr = $remoteAddr -join ", " }

    # decide the risk level
    $riskLevel = "green"
    $statusMsg = "OK"

    # RED flags: inbound allow from anywhere with broad ports
    if ($direction -eq "Inbound" -and $action -eq "Allow") {
        $remoteStr = $remoteAddr.ToString()
        if ($remoteStr -eq "Any" -or $remoteStr -contains "*" -or $remoteStr -eq "0.0.0.0/0") {
            $portStr = $localPort.ToString()
            if ($portStr -eq "Any" -or $portStr -contains "0-65535" -or $portStr -contains "*") {
                $riskLevel = "red"
                $statusMsg = "CONCERN: Inbound allow from any on all ports"
            } else {
                # still kinda sketchy, inbound allow from anywhere even on specific port
                $riskLevel = "yellow"
                $statusMsg = "REVIEW: Inbound allow from any source"
            }
        }
    }

    # YELLOW: disabled rules could mean someone turned off protection
    if ($enabled -eq "False") {
        if ($riskLevel -ne "red") {
            $riskLevel = "yellow"
            $statusMsg = "REVIEW: Rule is disabled"
        }
    }

    # YELLOW: protocol set to Any is pretty broad
    if ($protocol -eq "Any" -and $direction -eq "Inbound" -and $action -eq "Allow") {
        if ($riskLevel -eq "green") {
            $riskLevel = "yellow"
            $statusMsg = "REVIEW: Allows all protocols inbound"
        }
    }

    # count em up
    switch ($riskLevel) {
        "red" { $redCount++ }
        "yellow" { $yellowCount++ }
        "green" { $greenCount++ }
    }

    # pick the row color
    $rowColor = switch ($riskLevel) {
        "red" { "#ffcccc" }
        "yellow" { "#fff3cd" }
        "green" { "#d4edda" }
    }

    # html encode the rule name in case it has weird chars
    $safeName = [System.Net.WebUtility]::HtmlEncode($ruleName)

    $tableRows += @"
        <tr style="background-color: $rowColor;">
            <td>$safeName</td>
            <td>$direction</td>
            <td>$action</td>
            <td>$protocol</td>
            <td>$localPort</td>
            <td>$remoteAddr</td>
            <td>$enabled</td>
            <td><strong>$statusMsg</strong></td>
        </tr>
"@
}

# now build the full HTML
$html = @"
<!DOCTYPE html>
<html>
<head>
    <title>Firewall Audit Report</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }
        h1 {
            color: #333;
        }
        .summary {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .summary-grid {
            display: flex;
            gap: 20px;
            flex-wrap: wrap;
        }
        .stat-box {
            padding: 15px 25px;
            border-radius: 6px;
            color: white;
            font-size: 18px;
            min-width: 150px;
            text-align: center;
        }
        .stat-box .number {
            font-size: 36px;
            font-weight: bold;
            display: block;
        }
        .bg-blue { background-color: #007bff; }
        .bg-red { background-color: #dc3545; }
        .bg-yellow { background-color: #ffc107; color: #333; }
        .bg-green { background-color: #28a745; }
        table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        th {
            background-color: #343a40;
            color: white;
            padding: 12px 8px;
            text-align: left;
        }
        td {
            padding: 8px;
            border-bottom: 1px solid #ddd;
            font-size: 14px;
        }
        .legend {
            margin: 15px 0;
            font-size: 14px;
        }
        .legend span {
            display: inline-block;
            width: 20px;
            height: 14px;
            margin-right: 5px;
            vertical-align: middle;
            border: 1px solid #ccc;
        }
        .timestamp {
            color: #666;
            font-size: 13px;
        }
    </style>
</head>
<body>
    <h1>Windows Firewall Audit Report</h1>
    <p class="timestamp">Generated: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") on $($env:COMPUTERNAME)</p>

    <div class="summary">
        <h2>Summary</h2>
        <div class="summary-grid">
            <div class="stat-box bg-blue">
                <span class="number">$totalRules</span>
                Total Rules
            </div>
            <div class="stat-box bg-blue">
                <span class="number">$inboundCount</span>
                Inbound
            </div>
            <div class="stat-box bg-blue">
                <span class="number">$outboundCount</span>
                Outbound
            </div>
            <div class="stat-box bg-red">
                <span class="number">$redCount</span>
                Concerns
            </div>
            <div class="stat-box bg-yellow">
                <span class="number">$yellowCount</span>
                Review
            </div>
            <div class="stat-box bg-green">
                <span class="number">$greenCount</span>
                OK
            </div>
        </div>
    </div>

    <div class="legend">
        <strong>Color Key:</strong>
        <span style="background-color: #ffcccc;"></span> Concern (investigate these)
        <span style="background-color: #fff3cd;"></span> Review (might be fine, worth checking)
        <span style="background-color: #d4edda;"></span> OK (looks good)
    </div>

    <table>
        <thead>
            <tr>
                <th>Rule Name</th>
                <th>Direction</th>
                <th>Action</th>
                <th>Protocol</th>
                <th>Local Port</th>
                <th>Remote Address</th>
                <th>Enabled</th>
                <th>Status</th>
            </tr>
        </thead>
        <tbody>
$tableRows
        </tbody>
    </table>

    <p class="timestamp">Report generated by audit-firewall.ps1</p>
</body>
</html>
"@

# write it out
$html | Out-File -FilePath $outputFile -Encoding utf8

Write-Host ""
Write-Host "Done! Report saved to $outputFile" -ForegroundColor Green
Write-Host ""
Write-Host "Quick stats:"
Write-Host "  Total rules: $totalRules"
Write-Host "  Concerns (red): $redCount" -ForegroundColor Red
Write-Host "  Needs review (yellow): $yellowCount" -ForegroundColor Yellow
Write-Host "  OK (green): $greenCount" -ForegroundColor Green
Write-Host ""
Write-Host "Open $outputFile in your browser to see the full report"
