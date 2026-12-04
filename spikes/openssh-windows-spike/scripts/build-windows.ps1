# Construit, sous Windows (MSVC), OpenSSL 3.5 LTS statique puis le CLIENT ssh.exe
# de Win32-OpenSSH (fork Microsoft d'OpenSSH portable) lié à cette libcrypto,
# avec les patches Mayer :
#   ../openssh-spike/patches/0001-mayer-openssl-crypto.patch  (X25519, ML-KEM, Poly1305, aléa -> OpenSSL)
#   ../openssh-spike/patches/0002-mayer-transport-fd.patch     (connexion héritée sur fd 3)
#   patches/0003-mayer-win32-build-openssl35.patch              (config.h.vs : OpenSSL 3.5, pas de PKCS#11 ni zlib)
#   patches/0004-mayer-win32-winsize.patch                      (taille du terminal sans console)
#   patches/0005-mayer-win32-appcontainer.patch                 (pas d'ouverture de NUL, refusée en AppContainer)
#
# Sources tierces, vérifiées :
#   - OpenSSL : archive de release GitHub, SHA-256 comparé à la valeur publiée
#     (.sha256) ET à la valeur épinglée ici ;
#   - Win32-OpenSSH : tag git, commit épinglé ici ; la signature du commit est
#     vérifiée par l'API GitHub (commit signé, "verified") dans le workflow.
#
# Étapes (-Step) : openssl | openssh | all.  Sorties : build\openssl (prefix),
# build\ssh-mayer\ssh.exe, evidence\ci\build-*.txt.
param(
    [ValidateSet('openssl', 'openssh', 'all')][string]$Step = 'all'
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$OsslVer = '3.5.10'
$OsslSha = '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03'
$W32Tag = 'v10.4.0.0'
$W32Commit = '274893f8d1fe86c4d128b514c3af4bc10cdc0c99'
$T = Join-Path $Root 'third_party'
$B = Join-Path $Root 'build'
$Ev = Join-Path $Root 'evidence\ci'
New-Item -ItemType Directory -Force $T, $B, $Ev | Out-Null

function Log($file, $msg) { Write-Host $msg; Add-Content -Path (Join-Path $Ev $file) -Value $msg }

# Environnement MSVC x64 (vcvars64.bat importé dans ce processus).
function Import-VcVars {
    if ($env:VCINSTALLDIR) { return }
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $bat = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    cmd /c "`"$bat`" >nul && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2]) }
    }
}

function Build-OpenSSL {
    $prefix = Join-Path $B 'openssl'
    if (Test-Path (Join-Path $prefix 'lib\libcrypto.lib')) {
        Log build-openssl.txt "OpenSSL déjà construit (cache) : $prefix"
        return
    }
    Push-Location $T
    foreach ($f in "openssl-$OsslVer.tar.gz", "openssl-$OsslVer.tar.gz.sha256") {
        if (-not (Test-Path $f)) {
            Invoke-WebRequest -UseBasicParsing -OutFile $f "https://github.com/openssl/openssl/releases/download/openssl-$OsslVer/$f"
        }
    }
    $published = ((Get-Content "openssl-$OsslVer.tar.gz.sha256" -Raw).Trim() -split '\s+')[0].ToLower()
    $actual = (Get-FileHash -Algorithm SHA256 "openssl-$OsslVer.tar.gz").Hash.ToLower()
    Log build-openssl.txt "openssl-$OsslVer.tar.gz SHA-256 calculé=$actual publié=$published épinglé=$OsslSha"
    if ($actual -ne $published -or $actual -ne $OsslSha) { throw "SHA-256 OpenSSL incorrect" }
    if (-not (Test-Path "openssl-$OsslVer")) { tar -xzf "openssl-$OsslVer.tar.gz" }
    Pop-Location

    Import-VcVars
    $src = Join-Path $T "openssl-$OsslVer"
    Push-Location $src
    $perl = 'C:\Strawberry\perl\bin\perl.exe'
    # no-asm : pas de NASM sur le runner (pas d'AES-NI ; à revoir pour une livraison).
    # no-shared no-module no-legacy no-engine no-dso : une libcrypto statique,
    # aucun chargement dynamique.
    & $perl Configure VC-WIN64A --prefix="$prefix" --openssldir="$prefix\ssl" `
        no-shared no-module no-legacy no-engine no-dso no-tests no-docs no-asm
    if ($LASTEXITCODE -ne 0) { throw "Configure OpenSSL" }
    $t0 = Get-Date
    nmake /nologo build_sw | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "nmake OpenSSL" }
    nmake /nologo install_sw | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "install OpenSSL" }
    Log build-openssl.txt ("OpenSSL construit en {0:N1} min (nmake, un seul processus)" -f ((Get-Date) - $t0).TotalMinutes)
    Pop-Location
    & (Join-Path $prefix 'bin\openssl.exe') version -a | Select-Object -First 3 | ForEach-Object { Log build-openssl.txt $_ }
}

function Build-OpenSSH {
    $prefix = Join-Path $B 'openssl'
    $src = Join-Path $T 'openssh-portable'
    if (Test-Path $src) { Remove-Item -Recurse -Force $src }
    git -c core.autocrlf=false clone -q --depth 1 --branch $W32Tag https://github.com/PowerShell/openssh-portable.git $src
    if ($LASTEXITCODE -ne 0) { throw "git clone" }
    $head = (git -C $src rev-parse HEAD).Trim()
    Log build-openssh.txt "Win32-OpenSSH $W32Tag : commit $head (épinglé $W32Commit)"
    if ($head -ne $W32Commit) { throw "commit Win32-OpenSSH inattendu" }

    $patches = @(
        (Join-Path $Root '..\openssh-spike\patches\0001-mayer-openssl-crypto.patch'),
        (Join-Path $Root '..\openssh-spike\patches\0002-mayer-transport-fd.patch'),
        (Join-Path $Root 'patches\0003-mayer-win32-build-openssl35.patch'),
        (Join-Path $Root 'patches\0004-mayer-win32-winsize.patch'),
        (Join-Path $Root 'patches\0005-mayer-win32-appcontainer.patch')
    )
    foreach ($p0 in $patches) {
        # Les patches du spike Linux (texte) ont pu être mis en CRLF par le
        # checkout Windows (core.autocrlf) : on les remet en LF. Ceux de ce
        # spike sont stockés octet pour octet (.gitattributes : -text), car
        # certains fichiers de Win32-OpenSSH sont eux-mêmes en CRLF.
        $p = $p0
        if ($p0 -like '*openssh-spike*') {
            $p = Join-Path $B ("lf-" + (Split-Path -Leaf $p0))
            [IO.File]::WriteAllText($p, ([IO.File]::ReadAllText($p0) -replace "`r`n", "`n"))
        }
        git -C $src apply --check -v $p 2>&1 | ForEach-Object { Log build-openssh.txt "  $_" }
        if ($LASTEXITCODE -ne 0) { throw "patch $p ne s'applique pas" }
        git -C $src apply $p
        if ($LASTEXITCODE -ne 0) { throw "patch $p" }
        Log build-openssh.txt "patch appliqué : $(Split-Path -Leaf $p)"
    }

    # OpenSSL 3.5 à l'emplacement où le projet attend LibreSSL (vcpkg désactivé).
    $sol = Join-Path $src 'contrib\win32\openssh'
    $vi = Join-Path $sol 'vcpkg_installed\x64-custom\x64-custom'
    New-Item -ItemType Directory -Force "$vi\include", "$vi\lib" | Out-Null
    Copy-Item -Recurse -Force "$prefix\include\openssl" "$vi\include\"
    Copy-Item -Force "$prefix\lib\libcrypto.lib" "$vi\lib\"

    Import-VcVars
    # Le projet vise le SDK 10.0.22621.0 et l'outillage v143 (VS 2022) ; le
    # runner peut porter une autre version : on prend celles installées.
    $sdk = (Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\Include" -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName 'um\windows.h') } | Sort-Object Name | Select-Object -Last 1).Name
    $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath
    $toolsets = Get-ChildItem "$vs\MSBuild\Microsoft\VC\*\Platforms\x64\PlatformToolsets\*" -Directory | Select-Object -ExpandProperty Name | Sort-Object -Unique
    $ts = if ($toolsets -contains 'v143') { 'v143' } else { ($toolsets | Where-Object { $_ -match '^v\d+$' } | Sort-Object | Select-Object -Last 1) }
    Log build-openssh.txt "Visual Studio : $vs ; SDK Windows : $sdk ; outillages : $($toolsets -join ',') -> $ts"
    # Certains projets (openbsd_compat…) n'ont pas le dossier vcpkg dans leurs
    # chemins d'inclusion : ils comptent sur l'intégration vcpkg. cl.exe et
    # link.exe lisent aussi les variables CL et LINK.
    # OPENSSL_SUPPRESS_DEPRECATED : les API EC_KEY/RSA dépréciées en 3.0 sont
    # encore utilisées par OpenSSH (sous Linux : simples avertissements) ;
    # SDLCheck fait de C4996 une erreur.
    $env:CL = "/I`"$vi\include`" /DOPENSSL_SUPPRESS_DEPRECATED"
    $env:LINK = "/LIBPATH:`"$vi\lib`""
    $t0 = Get-Date
    $log = Join-Path $B 'msbuild-ssh.log'
    msbuild (Join-Path $sol 'Win32-OpenSSH.sln') /t:core\ssh /m /nologo /v:minimal `
        /p:Configuration=Release /p:Platform=x64 `
        /p:VcpkgEnabled=false /p:VcpkgEnableManifest=false /p:ZLibName= `
        /p:WindowsSDKVersion=$sdk /p:WindowsTargetPlatformVersion=$sdk /p:PlatformToolset=$ts /p:SpectreMitigation=false /p:WholeProgramOptimization=false `
        "/flp:LogFile=$log;Verbosity=normal" | Tee-Object -Variable out | Select-Object -Last 40
    $rc = $LASTEXITCODE
    Select-String -Path $log -Pattern ' error | warning C4013| warning LNK' | Select-Object -First 60 | ForEach-Object { Log build-openssh.txt $_.Line.Trim() }
    if ($rc -ne 0) { throw "msbuild ssh : code $rc" }
    Log build-openssh.txt ("ssh.exe construit en {0:N1} min" -f ((Get-Date) - $t0).TotalMinutes)

    $exe = Join-Path $src 'bin\x64\Release\ssh.exe'
    $out = Join-Path $B 'ssh-mayer'
    New-Item -ItemType Directory -Force $out | Out-Null
    Copy-Item -Force $exe $out
    $exe = Join-Path $out 'ssh.exe'
    Log build-openssh.txt ("ssh.exe : {0:N1} Mo, SHA-256 {1}" -f ((Get-Item $exe).Length / 1MB), (Get-FileHash -Algorithm SHA256 $exe).Hash)
    Log build-openssh.txt "ssh -V : $((& $exe -V 2>&1) -join ' ')"

    # Audit : dépendances (aucune DLL crypto) et symboles de libssh.lib.
    Log build-openssh.txt '--- dumpbin /dependents ssh.exe ---'
    dumpbin /nologo /dependents $exe | Where-Object { $_ -match '\.dll' } | ForEach-Object { Log build-openssh.txt "  $($_.Trim())" }
    $lib = Join-Path $sol 'lib\x64\Release\libssh.lib'
    $syms = dumpbin /nologo /symbols $lib
    foreach ($pat in 'libcrux_ml_kem', 'crypto_kem_mlkem768_keypair', 'crypto_scalarmult_curve25519', 'poly1305_auth', 'arc4random_buf', 'EVP_PKEY_encapsulate', 'EVP_PKEY_X25519|EVP_PKEY_new_raw_private_key', 'EVP_MAC_fetch', 'RAND_bytes', 'EVP_chacha20', 'chacha_encrypt_bytes', 'ge25519_|sc25519_|fe25519_', 'EVP_DigestSign') {
        $def = ($syms | Where-Object { $_ -match $pat -and $_ -match 'SECT' -and $_ -notmatch 'UNDEF' }).Count
        $und = ($syms | Where-Object { $_ -match $pat -and $_ -match 'UNDEF' }).Count
        Log build-openssh.txt ("  libssh.lib {0,-55} définis={1,3} importés={2,3}" -f $pat, $def, $und)
    }
}

if ($Step -in 'openssl', 'all') { Build-OpenSSL }
if ($Step -in 'openssh', 'all') { Build-OpenSSH }
