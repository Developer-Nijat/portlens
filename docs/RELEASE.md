# Release process

## Building the installers

```powershell
npm ci
npm run release
```

`npm run release` runs `scripts/prepare-helper.mjs` and then
`tauri build --config src-tauri/tauri.release.conf.json`:

1. The firewall helper is built in release mode and copied to
   `src-tauri/binaries/portlens-fw-helper-<target triple>.exe` (ignored by git).
2. `tauri.release.conf.json` adds it as a sidecar (`bundle.externalBin`), so both
   installers put `portlens-fw-helper.exe` next to `portlens.exe`, where the app looks for
   it. The sidecar is only part of the release config because `tauri-build` requires the
   file to exist; plain `cargo build`/`clippy`/`test` use `tauri.conf.json` and do not
   need it.
3. Output:
   - `target/release/bundle/nsis/PortLens_<version>_x64-setup.exe`
   - `target/release/bundle/msi/PortLens_<version>_x64_en-US.msi`

The first build downloads NSIS and the WiX toolset into the Tauri cache.

Both installers are per-machine (`Program Files`, administrator approval at install
time). The firewall helper is started elevated after the user approves Windows' prompt; in
a per-user folder any program running as that user could replace it and inherit the next
approval, so the install location must be writable by administrators only.

The WebView2 runtime is installed by the downloaded bootstrapper if it is missing
(`webviewInstallMode: downloadBootstrapper`).

## Code signing (prepared, not configured)

Unsigned binaries work, but Windows SmartScreen warns about them and the elevation prompt
for `portlens-fw-helper.exe` shows "Unknown publisher". Sign before distributing:

1. Get an Authenticode code-signing certificate (OV or EV) and install it in the
   certificate store of the build machine (or use a cloud signing service).
2. Add to `bundle.windows` in `src-tauri/tauri.release.conf.json` (not committed with real
   values):

   ```json
   "windows": {
     "certificateThumbprint": "<SHA-1 thumbprint>",
     "digestAlgorithm": "sha256",
     "timestampUrl": "<RFC 3161 timestamp URL of your CA>"
   }
   ```

   or, for a cloud or HSM signer, `"signCommand": "<tool> ... %1"`. Tauri then signs the
   application binaries and both installers. Not verified yet (no certificate): whether
   the sidecar is signed too; step 3 checks it, and if not, sign
   `src-tauri/binaries/portlens-fw-helper-*.exe` after `prepare-helper.mjs` and before
   bundling.

3. Check: `Get-AuthenticodeSignature "C:\Program Files\PortLens\portlens-fw-helper.exe"`
   reports `Valid`, and the elevation prompt names the publisher.

Update `bundle.publisher` in `tauri.conf.json` to the certificate's subject name at the
same time.

## CI

- `.github/workflows/ci.yml` (push to `main`, pull requests): `npm run verify` on Windows,
  a check that the generated TypeScript bindings are committed, `npm audit` and
  `cargo audit`.
- `.github/workflows/release.yml` (tags `v*` or manual run): `npm run release` and the two
  installers as workflow artifacts. It publishes nothing and signs nothing.
- Actions are pinned to commit SHAs; the Rust toolchain is pinned in `rust-toolchain.toml`,
  Node in the workflows, every dependency in `Cargo.lock` / `package-lock.json`.

## Checklist

1. Bump the version in `package.json`, `Cargo.toml` (`workspace.package.version`) and
   `src-tauri/tauri.conf.json`; add the release to `CHANGELOG.md`.
2. `npm run verify`, `npm audit`, `cargo audit`.
3. `npm run release`; install the `-setup.exe` on a clean Windows 11 (and Windows 10 22H2)
   machine, then check:
   - the Dashboard shows every module active or with a stated limit,
   - `portlens-fw-helper.exe` is in the install folder and Firewall Manager does not say
     "helper is missing",
   - block a test port, approve the prompt, disable, enable and remove the rule,
   - uninstall removes the program files.
4. Tag `v<version>` and push the tag; download the installers from the release workflow.
