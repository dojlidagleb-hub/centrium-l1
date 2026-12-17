# Disposable testnet with no host ports. Replay the resulting receipt without networking.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$artifacts = Join-Path $root 'artifacts'
[System.IO.Directory]::CreateDirectory($artifacts) | Out-Null
$name = 'relay-' + [guid]::NewGuid().ToString('N')
$folder = Join-Path $artifacts $name
$command = "CENTRIUM_RELAY_DEMO_DIR=/workspace/artifacts/$name cargo test --locked -p centrium-node --test relay -- --include-ignored"
& (Join-Path $PSScriptRoot 'dev.ps1') bash -c $command
if ($LASTEXITCODE -ne 0) { throw 'Local courier test failed.' }

$demo = Get-Content -LiteralPath (Join-Path $folder 'demo.json') -Raw | ConvertFrom-Json
$result = docker run --rm --network none --read-only -v "${folder}:/proof:ro" -v centrium_cargo_target:/target:ro centrium-dev /target/debug/centrium-node verify-receipt --proof /proof/paid.cfw --pin $demo.pin --plan $demo.preview.plan --recipient $demo.preview.recipient --amount 4000000000 --min-height $demo.preview.height
if ($LASTEXITCODE -ne 0) { throw 'Offline receipt verification failed.' }
$receipt = $result | ConvertFrom-Json
if (!$receipt.matched_credit_id -or $receipt.matched_credit_id -ne $demo.repeat.credit_id) {
    throw 'Repeated delivery and offline verification disagree.'
}
[pscustomobject]@{
    Network = 'Disposable local testnet'
    FinalizedBlock = $receipt.height
    Votes = "$($receipt.signers)/$($receipt.committee)"
    PaidCRX = $receipt.credits[0].amount / 1000000000
    RefundedCRX = $receipt.refunded / 1000000000
    LockedCRX = $receipt.locked / 1000000000
    FeeBaseUnits = $demo.submission.signed_fee
    Repeat = $demo.repeat.status
    VerifiedCredit = $receipt.matched_credit_id
    Evidence = $folder
}
