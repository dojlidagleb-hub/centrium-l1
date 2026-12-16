param(
    [switch]$Share,
    [ValidateSet('pinggy', 'localhostrun', 'cloudflare')]
    [string]$Provider = 'pinggy'
)

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Desktop is not running. Start Docker Desktop and try again."
    exit 1
}

docker image inspect centrium-dev *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Building centrium-dev from Dockerfile.dev (once)..."
    docker build -f (Join-Path $RepoRoot 'Dockerfile.dev') -t centrium-dev $RepoRoot
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

docker rm -f centrium-tunnel centrium-testnet *> $null

$DockerMountArgs = @(
    '-p', '127.0.0.1:8080:8080',
    '-v', "${RepoRoot}:/workspace",
    '-v', 'centrium_cargo_registry:/usr/local/cargo/registry',
    '-v', 'centrium_cargo_git:/usr/local/cargo/git',
    '-v', 'centrium_cargo_advisories:/usr/local/cargo/advisory-dbs',
    '-v', 'centrium_cargo_target:/target',
    '-e', 'CARGO_TARGET_DIR=/target',
    '-w', '/workspace',
    'centrium-dev',
    'bash', './scripts/testnet_with_explorer.sh'
)

if (-not $Share) {
    Write-Host ""
    Write-Host "Starting the local Centrium L1 testnet (4 hybrid validators + Web Explorer)..."
    Write-Host "Open http://127.0.0.1:8080  (Ctrl+C to stop the testnet)"
    Write-Host ""

    $RunArgs = @('run', '--rm', '-it', '--name', 'centrium-testnet') + $DockerMountArgs
    & docker @RunArgs
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "Starting the Centrium L1 testnet in public demo mode ($Provider)..."
$DetachArgs = @('run', '-d', '--rm', '--name', 'centrium-testnet') + $DockerMountArgs
$cid = & docker @DetachArgs
if ($LASTEXITCODE -ne 0 -or -not $cid) {
    Write-Error "Could not start container centrium-testnet"
    exit 1
}

try {
    Write-Host "Waiting for four validators and the explorer (up to 60 s)..."
    $ready = $false
    for ($i = 0; $i -lt 120; $i++) {
        try {
            $ov = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/overview' -TimeoutSec 2
            if ($ov.online_count -eq 4 -and $ov.in_sync -eq $true) {
                $ready = $true
                break
            }
        } catch {
            # still booting
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) {
        Write-Error "Explorer did not respond in 60 seconds. Container logs:"
        docker logs centrium-testnet | Select-Object -Last 40
        exit 1
    }

    Write-Host ""
    Write-Host "Local address: http://127.0.0.1:8080"
    Write-Host "Opening a public HTTPS tunnel ($Provider)..."
    Write-Host "Only share the https://... link below with trusted testers."
    Write-Host "To stop the tunnel and testnet, press Ctrl+C."
    Write-Host ""

    if ($Provider -eq 'pinggy') {
        Write-Host "Anonymous Pinggy sessions can expire. Restart the tunnel when needed."
        & docker run --rm --name centrium-tunnel --network container:centrium-testnet `
            centrium-dev bash -c 'ssh -tt -p 443 -o StrictHostKeyChecking=no -o ServerAliveInterval=15 -R 0:127.0.0.1:8080 a.pinggy.io'
    } elseif ($Provider -eq 'cloudflare') {
        & docker run --rm --name centrium-tunnel --network container:centrium-testnet `
            cloudflare/cloudflared:latest tunnel --no-autoupdate --protocol http2 --url http://127.0.0.1:8080
    } else {
        if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
            Write-Error "ssh was not found in PATH"
            exit 1
        }
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -R 80:127.0.0.1:8080 nokey@localhost.run
    }
} finally {
    Write-Host ""
    Write-Host "Stopping the tunnel and four testnet nodes..."
    docker rm -f centrium-tunnel centrium-testnet *> $null
}
