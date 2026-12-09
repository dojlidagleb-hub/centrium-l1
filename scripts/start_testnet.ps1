param(
    [switch]$Share,
    [ValidateSet('pinggy', 'localhostrun', 'cloudflare')]
    [string]$Provider = 'pinggy'
)

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Desktop не запущен. Запустите Docker Desktop и повторите попытку."
    exit 1
}

docker image inspect centrium-dev *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Образ centrium-dev не найден — собираю Dockerfile.dev (один раз)..."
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
    Write-Host "Запуск локального тестнета Centrium L1 (4 PQ-валидатора + Web Explorer)..."
    Write-Host "Откройте в браузере: http://127.0.0.1:8080  (Ctrl+C — остановить тестнет)"
    Write-Host ""

    $RunArgs = @('run', '--rm', '-it', '--name', 'centrium-testnet') + $DockerMountArgs
    & docker @RunArgs
    exit $LASTEXITCODE
}

Write-Host ""
Write-Host "Запуск тестнета Centrium L1 в публичном режиме ($Provider, 0 руб.)..."
$DetachArgs = @('run', '-d', '--rm', '--name', 'centrium-testnet') + $DockerMountArgs
$cid = & docker @DetachArgs
if ($LASTEXITCODE -ne 0 -or -not $cid) {
    Write-Error "Не удалось запустить контейнер centrium-testnet"
    exit 1
}

try {
    Write-Host "Ожидаю готовности 4 валидаторов и обозревателя (до 60 с)..."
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
        Write-Error "Обозреватель не ответил за 60 с. Лог контейнера:"
        docker logs centrium-testnet | Select-Object -Last 40
        exit 1
    }

    Write-Host ""
    Write-Host "Локальный адрес: http://127.0.0.1:8080"
    Write-Host "Поднимаю бесплатный публичный HTTPS-туннель ($Provider)..."
    Write-Host "Скопируйте ссылку https://... ниже и отправьте тестировщикам."
    Write-Host "Для остановки тестнета и туннеля нажмите Ctrl+C."
    Write-Host ""

    if ($Provider -eq 'pinggy') {
        Write-Host "Примечание: бесплатная сессия Pinggy без регистрации работает 60 минут, затем можно перезапустить."
        & docker run --rm --name centrium-tunnel --network container:centrium-testnet `
            centrium-dev bash -c 'ssh -tt -p 443 -o StrictHostKeyChecking=no -o ServerAliveInterval=15 -R 0:127.0.0.1:8080 a.pinggy.io'
    } elseif ($Provider -eq 'cloudflare') {
        & docker run --rm --name centrium-tunnel --network container:centrium-testnet `
            cloudflare/cloudflared:latest tunnel --no-autoupdate --protocol http2 --url http://127.0.0.1:8080
    } else {
        if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
            Write-Error "ssh не найден в PATH"
            exit 1
        }
        & ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -R 80:127.0.0.1:8080 nokey@localhost.run
    }
} finally {
    Write-Host ""
    Write-Host "Останавливаю туннель и 4 ноды тестнета..."
    docker rm -f centrium-tunnel centrium-testnet *> $null
}
