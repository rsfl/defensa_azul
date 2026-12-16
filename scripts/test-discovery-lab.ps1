param([switch]$IncludeLocalWindows)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 12)
$network = "defensa-discovery-$suffix"
$gateway = "defensa-discovery-gateway-$suffix"
$labDir = Join-Path $repo ".secrets\discovery-lab-$suffix"
New-Item -ItemType Directory -Path $labDir -Force | Out-Null

function New-LabToken {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [System.BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Assert-Docker {
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed with exit code $LASTEXITCODE" }
}

$operatorToken = New-LabToken
$ubuntuAToken = New-LabToken
$ubuntuBToken = New-LabToken
$windowsToken = New-LabToken
$runId = "discovery-lab-$suffix"
$tokenFile = Join-Path $labDir 'endpoint-tokens.json'
$gatewayEnv = Join-Path $labDir 'gateway.env'
$ubuntuAEnv = Join-Path $labDir 'ubuntu-a.env'
$ubuntuBEnv = Join-Path $labDir 'ubuntu-b.env'
$windowsTokenFile = Join-Path $labDir 'windows-token.txt'
$dataDir = Join-Path $labDir 'data'
New-Item -ItemType Directory -Path $dataDir | Out-Null
@{ 'ubuntu-lab01' = $ubuntuAToken; 'ubuntu-lab02' = $ubuntuBToken; 'windows-lab01' = $windowsToken } |
    ConvertTo-Json -Compress | Set-Content -LiteralPath $tokenFile -NoNewline
@("DEFENSA_GATEWAY_TOKEN=$operatorToken", 'DEFENSA_ENDPOINT_TOKENS_FILE=/lab/endpoint-tokens.json',
  'DEFENSA_GATEWAY_HOST=0.0.0.0', 'DEFENSA_EVENT_STORE=/data/events.jsonl', 'PYTHONPATH=/work/src') |
    Set-Content -LiteralPath $gatewayEnv
@("DEFENSA_ENDPOINT_TOKEN=$ubuntuAToken", 'DEFENSA_GATEWAY_URL=http://gateway:8080',
  "DEFENSA_RUN_ID=$runId", 'DEFENSA_TARGET_ID=ubuntu-lab01', 'DEFENSA_OTHER_TARGET_ID=ubuntu-lab02') |
    Set-Content -LiteralPath $ubuntuAEnv
@("DEFENSA_ENDPOINT_TOKEN=$ubuntuBToken", 'DEFENSA_GATEWAY_URL=http://gateway:8080',
  "DEFENSA_RUN_ID=$runId", 'DEFENSA_TARGET_ID=ubuntu-lab02', 'DEFENSA_OTHER_TARGET_ID=ubuntu-lab01') |
    Set-Content -LiteralPath $ubuntuBEnv
Set-Content -LiteralPath $windowsTokenFile -Value $windowsToken -NoNewline

try {
    docker network create $network | Out-Null
    Assert-Docker
    docker run -d --name $gateway --network $network --network-alias gateway `
        -p '127.0.0.1::8080' --env-file $gatewayEnv `
        -v "${repo}:/work:ro" -v "${tokenFile}:/lab/endpoint-tokens.json:ro" `
        -v "${dataDir}:/data" --entrypoint python defensa_azul-gateway:latest `
        -m defensa_azul.gateway | Out-Null
    Assert-Docker
    $portLine = docker port $gateway '8080/tcp'
    Assert-Docker
    $hostPort = [int]($portLine -replace '^.*:', '')
    $gatewayUrl = "http://127.0.0.1:$hostPort"
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $health = Invoke-RestMethod -Uri "$gatewayUrl/health" -TimeoutSec 2
            if ($health.healthy) { $ready = $true; break }
        } catch { Start-Sleep -Milliseconds 300 }
    }
    if (-not $ready) { throw 'Gateway did not become healthy' }

    foreach ($envFile in @($ubuntuAEnv, $ubuntuBEnv)) {
        docker run --rm --network $network --env-file $envFile `
            -v "${repo}:/work:ro" --entrypoint sh agentic-swarm/linux-server:local `
            /work/scripts/discovery-lab-ubuntu.sh
        Assert-Docker
    }
    foreach ($target in @('ubuntu-lab01', 'ubuntu-lab02')) {
        $draft = docker exec $gateway python -m defensa_azul.cli --event-store /data/events.jsonl `
            suggest-policy --run-id $runId --target-id $target | ConvertFrom-Json
        Assert-Docker
        if ($draft.status -ne 'review_required' -or $draft.policy_draft.mode -ne 'observe' -or
            $draft.policy_draft.allowed_actions.Count -ne 0) {
            throw "Unsafe policy draft for $target"
        }
        Write-Host "$target policy draft: observe, no allowed actions"
    }

    if ($IncludeLocalWindows) {
        try {
            & (Join-Path $repo 'deploy/windows-agent/defensa-windows-agent.ps1') `
                -GatewayUrl $gatewayUrl -TokenFile $windowsTokenFile -RunId $runId `
                -TargetId 'windows-lab01' -StatePath (Join-Path $labDir 'windows-state.json') `
                -BootstrapLookbackMinutes 0 -Once
            if (-not $?) { throw 'Windows agent failed' }
        } finally {
            try { Stop-Transcript | Out-Null } catch { }
        }
        $draft = docker exec $gateway python -m defensa_azul.cli --event-store /data/events.jsonl `
            suggest-policy --run-id $runId --target-id windows-lab01 | ConvertFrom-Json
        Assert-Docker
        if ($draft.policy_draft.mode -ne 'observe') { throw 'Unsafe Windows policy draft' }
        Write-Host 'Local Windows discovery accepted; policy draft remains observe-only'
    }
    Write-Host 'Discovery lab passed.'
} finally {
    docker rm -f $gateway 2>$null | Out-Null
    docker network rm $network 2>$null | Out-Null
    # Only remove the unique directory created under this repository's ignored .secrets folder.
    $resolvedRepo = [System.IO.Path]::GetFullPath($repo).TrimEnd('\')
    $resolvedLab = [System.IO.Path]::GetFullPath($labDir)
    if (-not $resolvedLab.StartsWith("$resolvedRepo\", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing to remove a lab directory outside the repository'
    }
    Remove-Item -LiteralPath $resolvedLab -Recurse -Force
}
