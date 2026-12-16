$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new()

# Normalize provider objects before JSON serialization so rollback gets strings.
$rules = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'Hypha MagicDNS' } | ForEach-Object {
    @{
        namespaces = [string[]]@($_.Namespace)
        servers = [string[]]@($_.NameServers)
    }
})
[Console]::Out.WriteLine((ConvertTo-Json -InputObject $rules -Compress))
