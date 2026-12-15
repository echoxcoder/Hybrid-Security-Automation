$win01 = [PSCustomObject]@{
    hostname = "WIN01"
    os = "Windows"
    firewall_enabled = $false
    disk_free_percent = 18
}

$win02 = [PSCustomObject]@{
    hostname = "WIN02"
    os = "Windows"
    firewall_enabled = $true
    disk_free_percent = 35
}

@($win01, $win02) | ConvertTo-Json -Depth 5
