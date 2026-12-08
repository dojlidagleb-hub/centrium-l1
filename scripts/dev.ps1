$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if (-not $args -or $args.Count -eq 0) {
    Write-Host "Usage: .\scripts\dev.ps1 <command...>"
    Write-Host "Example: .\scripts\dev.ps1 cargo test --workspace"
    exit 1
}

$DockerArgs = @(
    'run', '--rm',
    '-v', "${RepoRoot}:/workspace",
    '-v', 'centrium_cargo_registry:/usr/local/cargo/registry',
    '-v', 'centrium_cargo_git:/usr/local/cargo/git',
    '-v', 'centrium_cargo_advisories:/usr/local/cargo/advisory-dbs',
    '-v', 'centrium_cargo_target:/target',
    '-e', 'CARGO_TARGET_DIR=/target',
    '-w', '/workspace',
    'centrium-dev'
) + $args

& docker @DockerArgs
exit $LASTEXITCODE
