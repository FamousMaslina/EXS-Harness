param([Parameter(Mandatory=$true)][string]$Job)
$ErrorActionPreference = 'Stop'
$taskJob = Get-Content -LiteralPath $Job -Raw | ConvertFrom-Json
foreach ($taskProperty in $taskJob.environment.PSObject.Properties) {
    [Environment]::SetEnvironmentVariable($taskProperty.Name, [string]$taskProperty.Value, 'Process')
}
$taskArguments = [string[]]$taskJob.arguments
& $taskJob.launcher @taskArguments
exit $LASTEXITCODE
