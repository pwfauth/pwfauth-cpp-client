param([switch]$Screenshots)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $finder = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vs = & $finder -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (!$vs) { throw 'Install the Visual Studio desktop C++ workload.' }
    $version = [int](& $finder -path $vs -property installationVersion).Split('.')[0]
    $toolset = if ($version -ge 18) { 'v145' } else { 'v143' }
    & "$vs\Common7\Tools\Launch-VsDevShell.ps1" -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
    foreach ($config in 'Debug','Release') {
        & "$vs\MSBuild\Current\Bin\MSBuild.exe" PWFAuthCpp.vcxproj /t:Build "/p:Configuration=$config" /p:Platform=x64 "/p:PlatformToolset=$toolset" /m /nologo /v:minimal
        if ($LASTEXITCODE) { throw "Build failed in $config" }
        $app = Get-Item "bin\$config\PWFAuthCpp.exe"
        if ($app.VersionInfo.ProductVersion -ne '1.8.0') { throw 'Unexpected product version' }
        foreach ($arg in '--self-test','--ui-smoke') {
            $proc = Start-Process -FilePath $app.FullName -ArgumentList $arg -PassThru -WindowStyle Hidden
            if (!$proc.WaitForExit(20000)) { $proc.Kill(); throw "Timeout in $arg" }
            if ($proc.ExitCode -ne 0) { throw "$config $arg failed" }
            Write-Host "$config $arg passed"
        }
    }
    & cl.exe /nologo /std:c++17 /EHsc /utf-8 /W4 /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN /I.vcpkg_installed\x64-windows\include tests\DesktopTests.cpp /Fo:obj\DesktopTests.obj /Fe:bin\DesktopTests.exe /link /subsystem:console user32.lib gdi32.lib winhttp.lib bcrypt.lib crypt32.lib advapi32.lib comctl32.lib
    if ($LASTEXITCODE) { throw 'Test compilation failed' }
    if ($Screenshots) { & .\bin\DesktopTests.exe --screenshots } else { & .\bin\DesktopTests.exe }
    if ($LASTEXITCODE) { throw 'Desktop checks failed' }
} finally {
    Pop-Location
}
