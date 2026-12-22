<#
.SYNOPSIS
Builds skeleton-cpp.exe with the Visual C++ compiler into poc\target\skeleton-cpp.

.DESCRIPTION
Finds the newest Visual Studio with the C++ tools through vswhere and compiles with settings that match
the Rust release profile: optimized for size, link-time code generation, static C runtime. Warnings are
errors (/W4 /WX), and the code analysis of the compiler runs in the same build (/analyze).

.EXAMPLE
.\poc\skeleton-cpp\Build.ps1

.NOTES
Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
SPDX-License-Identifier: GPL-3.0-only
#>

#Requires -Version 5.1

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) { throw 'vswhere.exe not found: Visual Studio with the C++ tools is required.' }
$studio = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $studio) { throw 'No Visual Studio with the C++ tools found.' }
$environment = Join-Path $studio 'VC\Auxiliary\Build\vcvars64.bat'

$output = Join-Path $PSScriptRoot '..\target\skeleton-cpp'
New-Item -ItemType Directory -Path $output -Force | Out-Null
$output = (Resolve-Path -LiteralPath $output).Path

$compile = '/nologo /std:c++20 /utf-8 /W4 /WX /analyze /analyze:external- /external:anglebrackets /external:W0 ' +
'/permissive- /EHsc /O1 /GL /Gy /MT /DNDEBUG /guard:cf-'
$link = '/SUBSYSTEM:WINDOWS /LTCG /OPT:REF /OPT:ICF /INCREMENTAL:NO /MANIFEST:EMBED /MANIFESTINPUT:"..\skeleton.manifest"'
$libraries = 'user32.lib gdi32.lib shell32.lib comctl32.lib advapi32.lib fwpuclnt.lib rpcrt4.lib'
$command = 'call "{0}" >nul && cd /d "{1}" && cl {2} /Fo"{3}\\" /Fe"{3}\skeleton-cpp.exe" main.cpp engine.cpp ui.cpp /link {4} {5}' -f `
    $environment, $PSScriptRoot, $compile, $output, $link, $libraries
$script = Join-Path $output 'build.cmd'
Set-Content -LiteralPath $script -Value "@echo off`r`n$command" -Encoding Default
& cmd.exe /c $script
if ($LASTEXITCODE -ne 0) { throw "The build failed with exit code $LASTEXITCODE." }
Get-Item -LiteralPath (Join-Path $output 'skeleton-cpp.exe') | Select-Object -Property FullName, Length
