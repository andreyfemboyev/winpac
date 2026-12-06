param(
    [string] $Toolchain = 'stable-x86_64-pc-windows-msvc',
    [string] $OutputDirectory,
    [switch] $Offline,
    [switch] $SkipTests,
    [switch] $ValidateUserPath
)

$ErrorActionPreference = 'Stop'
$target = 'x86_64-pc-windows-msvc'
$rustVersion = '1.99.1'
$repo = Split-Path -Parent $PSScriptRoot
if (!$OutputDirectory) {
    $OutputDirectory = Join-Path $repo 'target\windows-release'
}
$OutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)

$compiler = & rustup.exe run $Toolchain rustc -vV
if ($LASTEXITCODE -ne 0) { throw "The requested Rust toolchain is unavailable: $Toolchain" }
if ($compiler -cnotcontains "release: $rustVersion" -or $compiler -cnotcontains "host: $target") {
    throw "WINPAC requires native Rust $rustVersion ($target) for this release. Select it with -Toolchain."
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) "winpac-release-$([guid]::NewGuid().ToString('N'))"
$previousFlags = $env:CARGO_ENCODED_RUSTFLAGS
$previousTarget = $env:CARGO_TARGET_DIR
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    foreach ($item in @('Cargo.toml', 'Cargo.lock', 'README.md', 'LICENSE', 'src', 'tests')) {
        Copy-Item -LiteralPath (Join-Path $repo $item) -Destination $scratch -Recurse
    }

    $cargoHome = $env:CARGO_HOME
    if (!$cargoHome) { $cargoHome = Join-Path $env:USERPROFILE '.cargo' }
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        '-Clink-arg=/Brepro'
        '-Ctarget-feature=+crt-static'
        "--remap-path-prefix=$scratch=/winpac"
        "--remap-path-prefix=$cargoHome=/cargo"
    ) -join [char]31
    $env:CARGO_TARGET_DIR = Join-Path $scratch 'target'
    $cargoArgs = @('--locked', '--release', '--target', $target)
    if ($Offline) { $cargoArgs += '--offline' }

    Push-Location $scratch
    try {
        # Verify the linker and SDK before Cargo can fetch dependencies.
        Set-Content -LiteralPath 'link_probe.rs' -Value 'fn main() {}' -Encoding ascii
        & rustup.exe run $Toolchain rustc --target $target 'link_probe.rs'
        if ($LASTEXITCODE -ne 0) { throw 'MSVC linker and Windows SDK probe failed.' }

        & rustup.exe run $Toolchain cargo build @cargoArgs
        if ($LASTEXITCODE -ne 0) { throw 'Native Windows release build failed.' }
        if (!$SkipTests) {
            & rustup.exe run $Toolchain cargo test @cargoArgs
            if ($LASTEXITCODE -ne 0) { throw 'Native Windows release tests failed.' }
            if ($ValidateUserPath) {
                & rustup.exe run $Toolchain cargo test @cargoArgs --test windows_native -- --ignored
                if ($LASTEXITCODE -ne 0) { throw 'Native user PATH tests failed.' }
            }
        }
        $binary = Join-Path $env:CARGO_TARGET_DIR "$target\release\winpac.exe"
        & $binary --version
        if ($LASTEXITCODE -ne 0) { throw 'Native executable smoke check failed.' }
        New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
        $artifact = Join-Path $OutputDirectory 'winpac.exe'
        Copy-Item -LiteralPath $binary -Destination $artifact -Force
        $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
        Set-Content -LiteralPath (Join-Path $OutputDirectory 'winpac.exe.sha256') -Value "$hash  winpac.exe" -Encoding ascii
        Write-Output "winpac.exe: $((Get-Item -LiteralPath $artifact).Length) bytes, SHA-256 $hash"
    } finally {
        Pop-Location
    }
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $previousFlags
    $env:CARGO_TARGET_DIR = $previousTarget
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
