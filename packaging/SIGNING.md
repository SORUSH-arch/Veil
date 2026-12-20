# Veil v2 Code Signing Guide

To avoid Windows SmartScreen warnings and ensure verifiable releases for `VeilTray.exe`, `VeilService.exe`, and `Veil-Setup-2.0.0.exe`, sign binaries after `python scripts/build_release.py` and before publishing `dist/SHA256SUMS.txt`.

## 1. Local Testing (Self-Signed Dev Certificate)

```powershell
# Create a local code-signing cert in CurrentUser\My
$cert = New-SelfSignedCertificate `
  -Type CodeSigningCert `
  -Subject "CN=Veil Local Dev" `
  -CertStoreLocation Cert:\CurrentUser\My

# Sign both executables with RFC 3161 timestamp
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
  /sha1 $cert.Thumbprint `
  dist\Veil\VeilTray.exe dist\Veil\VeilService.exe
```

## 2. Production / Open-Source Release Signing

Recommended options for Windows 11 SmartScreen reputation:

- **SignPath Foundation** (free for qualifying open-source projects): integrates directly with GitHub Actions using an audited signing policy and HSM-backed EV/OV certificates.
- **Azure Trusted Signing** (formerly Microsoft Trusted Signing): low-cost cloud HSM signing via `TrustedSigning` / `signtool` without managing physical USB tokens.

### Verification

After signing, verify both signatures and regenerate `SHA256SUMS.txt`:

```powershell
signtool verify /pa /v dist\Veil\VeilTray.exe
signtool verify /pa /v dist\Veil\VeilService.exe
```

> **Security invariant:** Never enable UPX (`upx=False` in `Veil.spec`) and never auto-download or auto-execute unsigned binaries in `core/updater.py`.
