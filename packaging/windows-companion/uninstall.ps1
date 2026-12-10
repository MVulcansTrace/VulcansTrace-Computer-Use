[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact="High")]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA "VulcansTrace\VTCU\companion")
)

$ErrorActionPreference = "Stop"
$Target = [IO.Path]::GetFullPath($InstallRoot)
$LocalRoot = [IO.Path]::GetFullPath($env:LOCALAPPDATA)
$AllowedRoot = [IO.Path]::GetFullPath((Join-Path $LocalRoot "VulcansTrace\VTCU"))
if (-not $Target.StartsWith($AllowedRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to uninstall outside the per-user VulcansTrace root"
}
$Cursor = $Target
while ($Cursor.StartsWith($LocalRoot, [StringComparison]::OrdinalIgnoreCase)) {
    if (Test-Path -LiteralPath $Cursor) {
        $CursorItem = Get-Item -LiteralPath $Cursor -Force
        if (($CursorItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to uninstall through a reparse point: $Cursor"
        }
    }
    if ($Cursor.Equals($LocalRoot, [StringComparison]::OrdinalIgnoreCase)) { break }
    $Cursor = Split-Path -Parent $Cursor
}
$ReceiptPath = Join-Path $Target "install-receipt.json"
if (-not (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) {
    throw "Refusing to remove an installation without its receipt"
}
$Receipt = Get-Content -LiteralPath $ReceiptPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($Receipt.package -ne "vulcanstrace-windows-companion" -or $Receipt.install_root -ne $Target) {
    throw "Installation receipt does not authorize this removal"
}
if ($PSCmdlet.ShouldProcess($Target, "Remove VulcansTrace Windows companion")) {
    Remove-Item -LiteralPath $Target -Recurse -Force
    [ordered]@{status="removed"; install_root=$Target; service_removed=$false} |
        ConvertTo-Json -Compress
}
