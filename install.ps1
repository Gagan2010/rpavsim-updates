# RPAVSIM installer for Windows. Everything comes from GitHub (Gagan2010/rpavsim-updates) and python.org.
# Usage (PowerShell):  .\install.ps1 <key>      Installs to C:\RPAVSIM, makes a Desktop icon, opens RPAVSIM.
# Running it again repairs or updates the install; pilot records (in %LOCALAPPDATA%\RPAVSIM) are never touched.
param([Parameter(Mandatory = $true)][string]$Key)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = 'C:\RPAVSIM'
$py = Join-Path $root 'python'
$raw = 'https://raw.githubusercontent.com/Gagan2010/rpavsim-updates/main/'
New-Item -ItemType Directory -Force $root | Out-Null

if (-not (Test-Path (Join-Path $py 'pythonw.exe'))) {
  Write-Host 'Getting Python (python.org)...'
  $z = Join-Path $env:TEMP 'rpavsim-python.zip'
  Invoke-WebRequest 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip' -OutFile $z -UseBasicParsing
  Expand-Archive $z $py -Force
  Remove-Item $z
}

Write-Host 'Getting RPAVSIM (GitHub)...'
$inst = Join-Path $env:TEMP 'rpavsim-install.py'
Invoke-WebRequest ($raw + 'install.py') -OutFile $inst -UseBasicParsing
& (Join-Path $py 'python.exe') -I $inst $Key (Join-Path $root 'app')
if ($LASTEXITCODE -ne 0) { Remove-Item $inst; throw 'Install did not finish. Run the same command again.' }
Remove-Item $inst

$vbs = @'
' RPAVSIM: double-click to fly. First run also puts an RPAVSIM icon on the Desktop.
Set sh = CreateObject("WScript.Shell")
Set fs = CreateObject("Scripting.FileSystemObject")
here = fs.GetParentFolderName(WScript.ScriptFullName)
lnk = sh.SpecialFolders("Desktop") & "\RPAVSIM.lnk"
If Not fs.FileExists(lnk) Then
  Set s = sh.CreateShortcut(lnk)
  s.TargetPath = here & "\python\pythonw.exe"
  s.Arguments = """" & here & "\app\windows\rpavsim.pyw"""
  s.WorkingDirectory = here
  s.IconLocation = here & "\app\windows\rpavsim.ico"
  s.Save
End If
sh.Run """" & here & "\python\pythonw.exe"" """ & here & "\app\windows\rpavsim.pyw""", 0, False
'@
Set-Content (Join-Path $root 'Start RPAVSIM.vbs') $vbs -Encoding ASCII
# Desktop icon: always (re)made, so an old icon from an earlier copy never points to the wrong place
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop') + '\RPAVSIM.lnk')
$lnk.TargetPath = Join-Path $py 'pythonw.exe'
$lnk.Arguments = '"' + (Join-Path $root 'app\windows\rpavsim.pyw') + '"'
$lnk.WorkingDirectory = $root
$lnk.IconLocation = Join-Path $root 'app\windows\rpavsim.ico'
$lnk.Save()
Get-ChildItem $root -Recurse | Unblock-File
Start-Process 'wscript.exe' ('"' + (Join-Path $root 'Start RPAVSIM.vbs') + '"')
Write-Host 'Done. RPAVSIM is opening; next time use the RPAVSIM icon on the Desktop. It updates itself from GitHub.' -ForegroundColor Green
