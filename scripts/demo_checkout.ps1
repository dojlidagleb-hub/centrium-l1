# Run only the included testnet checkout in a container with no network.
$ErrorActionPreference = 'Stop'
$Base = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$Binary = 'artifacts/Frontier-0.3.0/bin/centrium-node'
if (Test-Path -LiteralPath (Join-Path $Base $Binary) -PathType Leaf) {
    $Node = "/workspace/$Binary"
    $Volumes = @()
} else {
    $Node = '/target/debug/centrium-node'
    $Volumes = @('-v', 'centrium_cargo_target:/target:ro')
}
docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m -e PYTHONDONTWRITEBYTECODE=1 -v "${Base}:/workspace:ro" @Volumes -w /workspace centrium-dev python3 scripts/merchant_demo.py $Node
exit $LASTEXITCODE
