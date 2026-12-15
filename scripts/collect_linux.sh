#!/usr/bin/env bash

# Två simulerade Linux-system enligt uppgiftens testdata
linux01='{"hostname":"LINUX01","os":"Linux","firewall_enabled":true,"disk_free_percent":28}'
linux02='{"hostname":"LINUX02","os":"Linux","firewall_enabled":false,"disk_free_percent":12}'

# Skriv en giltig JSON-array till stdout
echo "[$linux01,$linux02]"