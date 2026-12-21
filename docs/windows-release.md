# Releasing ManualBox for Windows from Fedora

GitHub Actions builds unsigned native Windows MSVC executables for both
`x86_64` (`windows-latest`) and `aarch64` (`windows-11-arm`) with the WinFsp
Developer SDK for delay-load linking, and generates Sigstore build provenance
attestations for both ZIPs.

The maintainer signs the executables and builds the Windows NSIS installers
on a Fedora x86_64 machine. Unsigned Windows artifacts are never attached to
GitHub Releases automatically.

## Prerequisites on Windows End-User Machines

ManualBox uses delay-loaded [WinFsp](https://winfsp.dev/rel/) (`winfsp-x64.dll`
on x64, `winfsp-a64.dll` on ARM64). Both the NSIS installer and the ManualBox UI
detect whether WinFsp is installed and provide a direct download link if it is
missing.

## Prepare the Fedora x86_64 Signing Machine

```bash
sudo dnf install mingw-nsis-base mingw32-nsis mingw64-nsis osslsigncode
mkdir -p src-tauri/target/windows-tools
export JSIGN_JAR="$PWD/src-tauri/target/windows-tools/jsign.jar"
curl -fLSs https://github.com/ebourg/jsign/releases/download/7.6/jsign-7.6.jar -o "$JSIGN_JAR"
echo "6cf58aa080e7ff82656f320cff8d4a3bff30408df8766806dcba3740dd839fa5  $JSIGN_JAR" | sha256sum --check
```

Export the signing environment variables (`HARICA_ALIAS`, `HARICA_SHA256`,
`TSA_URL`, and optionally `HARICA_PKCS11`, `HARICA_CHAIN`, `AUTHENTICODE_CA`,
`TSA_CA`). Never export the token PIN.

## Build Installers from Manually Downloaded Artifacts

```bash
just windows-installer ~/Downloads/manualbox-win
# Or rehearse unsigned NSIS packaging without a signing token:
just windows-installer-unsigned ~/Downloads/manualbox-win
```

Outputs are written to `src-tauri/target/windows-release/local-<version>/`:

- `ManualBox-<version>-x64-Setup.exe`
- `manualbox-<version>-windows-x86_64.zip`
- `ManualBox-<version>-arm64-Setup.exe`
- `manualbox-<version>-windows-aarch64.zip`
- `SHA256SUMS`

## Build an Attested Tag Release

```bash
just windows-release v0.3.0 <RUN_ID>
just windows-verify v0.3.0
gpg --armor --detach-sign src-tauri/target/windows-release/v0.3.0/SHA256SUMS
just windows-upload v0.3.0
```

## Offline Tests

```bash
python3 -B tests/test_windows_release.py -v
```
