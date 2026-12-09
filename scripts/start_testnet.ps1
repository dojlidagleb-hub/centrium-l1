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

docker rm -f centrium-testnet *> $null

Write-Host ""
Write-Host "Запуск локального тестнета Centrium L1 (4 PQ-валидатора + Web Explorer)..."
Write-Host "Откройте в браузере: http://127.0.0.1:8080  (Ctrl+C — остановить тестнет)"
Write-Host ""

$DockerArgs = @(
    'run', '--rm', '-it',
    '--name', 'centrium-testnet',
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

& docker @DockerArgs
exit $LASTEXITCODE
