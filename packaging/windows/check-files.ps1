# Embedded in the installer and uninstaller. Checks whether existing ManualBox
# files in the current user's install directory are locked by a running process.
$ErrorActionPreference = 'Stop'
$dir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\ManualBox'

foreach ($name in 'manualbox.exe', 'manualbox-prompt.exe', 'LICENSE', 'uninstall.exe') {
    $file = Join-Path $dir $name
    if (Test-Path -LiteralPath $file) {
        try {
            $stream = [IO.File]::Open($file, 'Open', 'ReadWrite', 'None')
        } catch [IO.IOException] {
            if (($_.Exception.HResult -band 0xffff) -ne 32) { throw }
            Write-Output "File in use: $file"
            exit 32
        }
        $stream.Dispose()
    }
}
exit 0
