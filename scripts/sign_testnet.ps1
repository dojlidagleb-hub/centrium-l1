#requires -Version 7.4
# Run against a reviewed build. A new signer is a new update identity.
[CmdletBinding()]
param([switch]$Initialize)
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'This local signing method requires Windows DPAPI.' }
$repo = Split-Path $PSScriptRoot -Parent
$inputDir = Join-Path $repo 'android/app/build/outputs/apk/release'
$meta = Get-Content -LiteralPath (Join-Path $inputDir 'output-metadata.json') -Raw | ConvertFrom-Json
$version = $meta.elements[0].versionName
if ($meta.applicationId -cne 'org.centrium.frontier.testnet' -or
    $meta.variantName -cne 'release' -or $meta.elements.Count -ne 1 -or
    $version -cnotmatch '^\d+\.\d+\.\d+-testnet$' -or
    $meta.elements[0].outputFile -cne 'app-release-unsigned.apk') {
    throw 'Expected a single Centrium Frontier testnet release.'
}
$out = Join-Path $repo "artifacts/$version"
[IO.Directory]::CreateDirectory($out) | Out-Null
$keyDir = Join-Path $env:LOCALAPPDATA 'Centrium/Signing'
$keyFile = Join-Path $keyDir 'frontier-testnet.dpapi'
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
if ($Initialize) {
    [IO.Directory]::CreateDirectory($keyDir) | Out-Null
    $rsa = [Security.Cryptography.RSA]::Create(3072)
    try {
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=Centrium Frontier Testnet', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $now = [DateTimeOffset]::UtcNow
        $cert = $req.CreateSelfSigned($now.AddDays(-1), $now.AddYears(30))
        $pass = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
        $bytes = $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12, $pass)
        $body = [Text.Encoding]::ASCII.GetBytes($pass + "`n" + [Convert]::ToBase64String($bytes))
        $sealed = [Security.Cryptography.ProtectedData]::Protect($body, $null, $scope)
        $stream = [IO.File]::Open($keyFile, 'CreateNew', 'Write', 'None')
        try { $stream.Write($sealed, 0, $sealed.Length); $stream.Flush($true) }
        finally { $stream.Dispose() }
    } finally {
        if ($cert) { $cert.Dispose() }
        $rsa.Dispose()
        if ($body) { [Array]::Clear($body) }
        if ($bytes) { [Array]::Clear($bytes) }
        $pass = $null
    }
}
if (!(Test-Path -LiteralPath $keyFile -PathType Leaf)) {
    throw 'Signer unavailable. Restore the original Windows profile. Use -Initialize only for a new identity.'
}
# Only the APK input and output directories are mounted. No Gradle code runs
# with key access. The signing payload goes over stdin into tmpfs.
$image = 'ghcr.io/cirruslabs/android-sdk@sha256:54e4ef10f19c211052851736dfb783ee26935a089b06bb1f9019a311cdc38af0'
$program = @'
set -eu -o pipefail
umask 077
B="$ANDROID_HOME/build-tools/35.0.0"
in=/in/app-release-unsigned.apk
out="/out/Centrium-Frontier-v$1.apk"
"$B/aapt" dump badging "$in" > /tmp/manifest
grep -F "package: name='org.centrium.frontier.testnet'" /tmp/manifest | grep -F "versionName='$1'"
if grep -q 'application-debuggable' /tmp/manifest; then exit 2; fi
"$B/zipalign" -c -P 16 4 "$in"
IFS= read -r pass
printf '%s' "$pass" > /tmp/password
unset pass
tr -d '\r' | base64 -d > /tmp/key.p12
"$B/apksigner" sign --ks /tmp/key.p12 --ks-type PKCS12 --ks-pass file:/tmp/password \
    --v4-signing-enabled false --out "$out" "$in"
"$B/apksigner" verify --verbose --print-certs "$out"
"$B/zipalign" -c -P 16 4 "$out"
'@.Replace("`r", '')
$body = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($keyFile), $null, $scope)
try {
    [Text.Encoding]::ASCII.GetString($body) | docker run --rm -i --pull never --network none `
        --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,size=64m `
        -v "${inputDir}:/in:ro" -v "${out}:/out" $image bash -c $program sign $version
    if ($LASTEXITCODE -ne 0) { throw 'Signing or verification failed.' }
} finally { [Array]::Clear($body) }
Get-FileHash -LiteralPath (Join-Path $out "Centrium-Frontier-v$version.apk") -Algorithm SHA256
