# Build the Rust centrium workspace and run Android MobileClusterTest against the local 4-node cluster.
param([switch]$Full)
$ErrorActionPreference = 'Stop'
$Base = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$SdkImage = 'ghcr.io/cirruslabs/android-sdk@sha256:54e4ef10f19c211052851736dfb783ee26935a089b06bb1f9019a311cdc38af0'

Write-Host 'Building Rust centrium workspace (centrium-node, crx-wallet)...'
& (Join-Path $PSScriptRoot 'dev.ps1') cargo build --workspace --locked
if ($LASTEXITCODE -ne 0) {
    throw "Rust workspace build failed with exit code $LASTEXITCODE"
}

$gradleTasks = if ($Full) {
    'testDebugUnitTest lintDebug lintRelease assembleDebug assembleDebugAndroidTest assembleRelease --continue'
} else {
    'testDebugUnitTest --tests org.centrium.frontier.MobileClusterTest'
}
Write-Host 'Running MobileClusterTest against local 4-node cluster...'
docker run --rm `
    -v "${Base}:/workspace" `
    -v 'centrium_frontier_gradle:/root/.gradle' `
    -v 'centrium_frontier_m2:/root/.m2' `
    -v 'centrium_cargo_target:/target:ro' `
    $SdkImage `
    bash -c "test -x /target/debug/centrium-node && test -x /target/debug/crx-wallet && cd /workspace/android && ./gradlew --no-daemon -PcentriumBin=/target/debug $gradleTasks"
exit $LASTEXITCODE
