# macos-code-signer

CLI that signs macOS artifacts with a Developer ID certificate whose private key stays in a remote signing service.

It signs Mach-O binaries, `.app` bundles, `.pkg` installers, `.dmg` disk images, and scripts or other standalone files (macOS only). The signature is computed locally with the [`apple-codesign`](https://github.com/indygreg/apple-platform-rs) crate. Only a 32-byte SHA-256 digest is sent to `macos-signing-service`, and only the signature comes back. The artifact and the private key never cross the network.

```
macos-code-signer sign <input>
  │ apple-codesign computes the CodeDirectory/CMS digest locally
  ▼
RemoteKeyInfoSigner
  │ SHA-256 digest --HTTPS + OIDC bearer token--> macos-signing-service
  ▼
signature comes back, it is embedded in <input> or <output>
```

## Install

Released binaries are signed with a Datadog Developer ID Application certificate and notarized by Apple, so they run under Gatekeeper without a warning. Both CI systems sign them with this tool, through the signing service, so no signing key is stored in CI.

Download a prebuilt binary from the [releases page](https://github.com/DataDog/macos-code-signer/releases). Each release has `darwin_arm64`, `darwin_amd64` and `darwin_universal` tarballs, plus a `SHA256SUMS` file to check them against:

```
curl -LO https://github.com/DataDog/macos-code-signer/releases/download/vX.Y.Z/macos-code-signer_X.Y.Z_darwin_universal.tar.gz
curl -LO https://github.com/DataDog/macos-code-signer/releases/download/vX.Y.Z/SHA256SUMS
grep darwin_universal SHA256SUMS | shasum -a 256 -c -
tar xzf macos-code-signer_X.Y.Z_darwin_universal.tar.gz
```

Each tarball holds the binary, this README, `LICENSE`, `NOTICE` and `COPYING`, the licenses of the third-party code linked into that binary.

In a GitHub Actions workflow, use the action instead. It downloads the right binary for the runner's architecture, checks it against `SHA256SUMS`, verifies its code signature, Datadog's Team ID, hardened runtime and notarization, and adds it to `PATH`:

```yaml
- uses: DataDog/macos-code-signer@v0.1.0
```

The action's `version` input defaults to its own ref, so pinning the action to a release tag is enough. Set `version` explicitly when it should differ from the ref, for example when the action is pinned by commit SHA:

```yaml
- uses: DataDog/macos-code-signer@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
  with:
    version: v0.1.0
```

Alternatively, build from source with a Rust toolchain (the version is pinned in `rust-toolchain.toml`):

```
cargo install --locked --git https://github.com/DataDog/macos-code-signer
```

## Usage

```
macos-code-signer --service-url <url> --cert-id <cert_id> sign [options] <input> [output]
```

Global flags, required on every invocation:
- `--service-url`: base URL of `macos-signing-service`. Can also be set with `MACOS_SIGNING_SERVICE_URL`. Must be HTTPS, except for loopback addresses (local testing).
- `--cert-id`: ID of the certificate to sign with, as registered in `macos-signing-service`. It is sent percent-encoded as a single path segment. IDs that are empty, `.` or `..`, or contain `/`, `\` or control characters are rejected.

The OIDC bearer token is read only from the `MACOS_SIGNING_SERVICE_TOKEN` environment variable. It is never a flag, so it can't leak through shell history or `ps`.

### `sign`

Signs `input` and writes the result to `output`, or signs `input` in place if `output` is omitted. The artifact type is inferred from `input`, the same way `rcodesign sign` does it. Any other regular file, except a zip archive, is signed as a standalone file: see [Scripts](#scripts-macos-only).

Options:
- `--identifier`: CodeDirectory identifier for a standalone Mach-O, a script or a `.dmg`. Defaults to the file name without its extension. Bundles take their identifier from `CFBundleIdentifier` in `Info.plist`. `.pkg` files have no identifier.
- `--code-signature-flags <FLAG>`: code signature flag to set, e.g. `runtime` for the hardened runtime. Can be repeated. Valid values: `host`, `hard`, `kill`, `expires`, `library`, `runtime`, `linker-signed`.
- `--entitlements-xml-file <PATH>`: XML plist file with entitlements to embed in the signature. Rejected for scripts, since macOS ignores them there.
- `--preserve-metadata <CATEGORY>`: comma-separated metadata categories to preserve from an existing non-linker-signed Mach-O signature (may be repeated). Supported categories: `identifier`, `entitlements`, `flags`, `runtime`, `launch-constraints`, `library-constraints`, and `all`. Only supported for Mach-O binaries and bundles; ignored on linker-signed inputs.
- `--timestamp-url <URL>`: RFC 3161 time-stamp server, or `none` to sign without a secure timestamp. Defaults to `http://timestamp.apple.com/ts01`.

By default, re-signing a Mach-O binary or bundle (including nested Mach-O binaries) embeds only caller-supplied settings and drops prior flags, entitlements, constraints, runtime overrides, and standalone identifiers, matching Apple `codesign` without `--preserve-metadata`. Pass `--preserve-metadata` to keep selected categories from a previous non-linker-signed signature. `all` preserves all six categories on standalone Mach-O binaries and all categories except `identifier` on bundles (so nested standalone Mach-O binaries derive their identifier from their file name, while bundle main executables always use `CFBundleIdentifier` from `Info.plist`; pass `--preserve-metadata=all,identifier` to also keep nested identifiers). Explicit `--code-signature-flags` and `--entitlements-xml-file` options take precedence over preserved values for standalone Mach-O binaries and a bundle's main executable, and `--identifier` takes precedence for standalone Mach-O binaries; nested Mach-O binaries in bundles keep their preserved categories.

Translating metadata and timestamp options from Apple `codesign` or `rcodesign`:
- `codesign -f -s <id> <target>` (no `--preserve-metadata`): for metadata handling, equivalent to `macos-code-signer sign <target>` (drops prior metadata by default). Note that `macos-code-signer` requests a secure timestamp from Apple's RFC 3161 server by default (`--timestamp=none` in `codesign` corresponds to `--timestamp-url none`).
- `codesign -f -s <id> --preserve-metadata=entitlements,flags <target>`: for metadata handling, equivalent to `macos-code-signer sign --preserve-metadata=entitlements,flags <target>` (supported categories: `identifier`, `entitlements`, `flags`, `runtime`, `launch-constraints`, `library-constraints`, `all`). Two differences from Apple `codesign`: bundle main executables still use `CFBundleIdentifier` from `Info.plist` under `--preserve-metadata=identifier` (whereas Apple `codesign` preserves the main executable's prior identifier), and `requirements` is not supported.
- `rcodesign sign <target>` (which preserves prior Mach-O metadata by default): pass `--preserve-metadata=all` to keep that behavior.

Bundle directories are validated before signing: any symlink resolving outside the bundle root is rejected before any output is written. Internal links such as framework `Versions/Current` layouts are accepted.

The certificate type must match the artifact. The CLI checks this before signing:
- `.pkg` installers need an `installer` certificate.
- Mach-O binaries, `.app` bundles, `.dmg` disk images and scripts need an `application` certificate.

Example:

```
export MACOS_SIGNING_SERVICE_TOKEN="$(<fetch an OIDC token for the macos-signing-service audience>)"
macos-code-signer \
  --service-url https://macos-signing-service.example \
  --cert-id my-application-cert \
  sign --code-signature-flags runtime --identifier com.example.tool ./tool
```

### Scripts (macOS only)

Shell, Python and other scripts, or any regular file that isn't a Mach-O, `.dmg`, `.pkg` or zip, are signed like Apple `codesign` does: the signature is stored in the file's `com.apple.cs.*` extended attributes, and `codesign -dv` reports `Format=generic`. Only macOS supports these attributes, so signing a script on another OS fails with an error. Re-signing replaces any existing signature.

Extended attributes are easy to lose: `git`, `scp`, most zip and tar tools, and some copy tools drop them. Sign scripts last, then package them with tools that keep them, such as a `.pkg`, a `.dmg` or `ditto -c -k --sequesterRsrc`. Check the result with `codesign --verify --strict`.

Files inside an `.app` bundle are not signed this way: only standalone files are.

Signing does not notarize. Submit the signed artifact to Apple's notary service separately, e.g. with `rcodesign notary-submit` or `xcrun notarytool`.

## Signing service API

`macos-signing-service` is a private Datadog service. It is not part of this repository. Its API, as used by the CLI, is documented below.

The CLI uses two endpoints. Both take an `Authorization: Bearer <token>` header and return JSON:API envelopes.

- `GET /signer/macos/certificates/{cert_id}` returns the leaf certificate (`certificate_pem`), its type (`cert_type`) and the key version it matches (`key_version`).
- `POST /signer/macos/certificates/{cert_id}/sign` takes `{"digest": "<base64 SHA-256>", "key_version": N}` and returns a base64 RSASSA-PKCS1-v1_5 signature. It returns `409 Conflict` if the certificate was rotated after it was fetched.

Only RSA certificates are supported.

## Development

```
cargo build
cargo test
cargo clippy --all-targets -- -Dwarnings
cargo fmt --check
```

Unit tests mock the signing service with [`wiremock`](https://crates.io/crates/wiremock).

End-to-end tests (`cargo test --test e2e`) run the built binary against a mock of the signing service that signs with a local test key. On macOS they build a Mach-O, an `.app`, a `.dmg`, a `.pkg` and a shell script with the scripts in `scripts/gen-test-artifacts/`, sign them, then verify each signature with `codesign`, or with `apple-xar` for the `.pkg`. The Mach-O and the `.app` executable are ad-hoc signed by the linker on arm64, like any freshly built binary, so the tests also check that the CLI replaces an ad-hoc signature. They sign fully unsigned variants too. Signed scripts are also compared with Apple `codesign`'s SHA-256 layout. Elsewhere, only the error cases run, including the macOS-only error for scripts.

To test against a deployed signing service, build test artifacts with the same scripts (macOS only), then sign them with the CLI:

```
scripts/gen-test-artifacts/generate-test-macho.sh --output hello
scripts/gen-test-artifacts/generate-test-bundle.sh --output TestApp.app
scripts/gen-test-artifacts/generate-test-dmg.sh --output test.dmg
scripts/gen-test-artifacts/generate-test-pkg.sh --output test.pkg
scripts/gen-test-artifacts/generate-test-script.sh --output hello.sh
```

Sign the `.pkg` with an `installer` certificate and the others with an `application` certificate. Pass `--unsigned` to the Mach-O and `.app` scripts to skip the ad-hoc signature. Run a script with `--help` for its options.

The CI signing scripts (`scripts/sign.sh`, `scripts/verify-signature.sh`) have their own tests, with throwaway certificates and a local mock of the service (macOS only):

```
python3 -m unittest discover -s tests/staging
```

`tests/fixtures/` holds the throwaway self-signed key pairs used by the tests. See [`tests/fixtures/README.md`](tests/fixtures/README.md).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
See [`NOTICE`](NOTICE) for attribution.
