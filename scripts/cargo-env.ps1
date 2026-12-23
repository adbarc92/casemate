$ErrorActionPreference = 'Stop'

# Auto-detect MSVC + Windows SDK on Windows when not already on PATH (e.g., sandboxed shells)
if (($env:OS -eq 'Windows_NT') -and -not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
    $msvcCandidates = @(
        "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Tools\MSVC",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Tools\MSVC",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC",
        "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Tools\MSVC"
    )
    $msvcRoot = $msvcCandidates |
        Where-Object { Test-Path $_ } |
        ForEach-Object { Get-ChildItem $_ -Directory -ErrorAction SilentlyContinue } |
        Sort-Object Name -Descending |
        Select-Object -First 1

    $sdkRoot = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\Lib" -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Select-Object -First 1

    if ($msvcRoot -and $sdkRoot) {
        $vcBin = Join-Path $msvcRoot.FullName "bin\Hostx64\x64"
        $vcLib = Join-Path $msvcRoot.FullName "lib\x64"
        $vcInc = Join-Path $msvcRoot.FullName "include"
        $sdkVer = $sdkRoot.Name
        $sdkLibBase = $sdkRoot.FullName
        $sdkIncBase = "C:\Program Files (x86)\Windows Kits\10\Include\$sdkVer"
        $env:PATH = "$vcBin;$env:PATH"
        $env:LIB = "$vcLib;$sdkLibBase\ucrt\x64;$sdkLibBase\um\x64;$env:LIB"
        $env:INCLUDE = "$vcInc;$sdkIncBase\ucrt;$sdkIncBase\um;$sdkIncBase\shared;$env:INCLUDE"
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = Join-Path $vcBin "link.exe"
        $env:CC_x86_64_pc_windows_msvc = Join-Path $vcBin "cl.exe"
    }
}

& cargo @args
exit $LASTEXITCODE
