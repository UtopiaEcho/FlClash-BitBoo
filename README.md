# FlClash-BitBoo (`bpsk-v2` / `x-bt-sig` XHTTP Adapter)

Automated multi-platform build repository that patches [FlClash](https://github.com/chen08209/FlClash) (`Clash.Meta` / Mihomo core) to support `bpsk-v2` dynamic authentication headers (`x-bt-sig`) over `VLESS + XHTTP + TLS`.

## How it works
When an `xhttp` proxy node specifies `auth-psk` (or `x-bitboo-psk`) under `xhttp-opts.headers`, the patched `transport/xhttp` layer:
1. Strips the raw `auth-psk` header so plaintext PSK is never sent on the wire.
2. Generates a fresh per-request 80-character `x-bt-sig` header:
   - `salt = random(32 bytes)`
   - `subkey = blake3.derive_key("bpsk-v2 auth subkey", psk || salt)`
   - `plaintext = 0x02 || be64(unix_seconds) || 0x0000` (11 bytes)
   - `sealed = AES-256-GCM(key=subkey, nonce=0x00*12, aad="", plaintext)` (27 bytes)
   - `x-bt-sig = Base64(salt || sealed)` (59 bytes -> 80 chars)
3. Preserves full compatibility with standard XHTTP, AnyTLS, Shadowsocks-2022, VLESS, etc.

## Usage
- **Windows (Portable)**: Download `FlClash-<ver>-bitboo-windows-amd64-portable.zip` from Releases, extract and run `FlClash.exe`.
- **Windows (Installer)**: Download `FlClash-<ver>-bitboo-windows-amd64-setup.exe` from Releases and install.
- **Windows (Drop-in Core Replacement)**: Replace both `FlClashCore.exe` and `manifest.json` in your existing `FlClash` directory (same release version).
- **Android (`arm64-v8a`)**: Install `FlClash-<ver>-bitboo-arm64.apk` from Releases.

## Trigger a New Build
Go to **Actions -> Build FlClash-BitBoo -> Run workflow**, optionally specify `flclash_tag` (e.g. `v0.9.5`) and `build_targets` (`all` / `windows` / `android`).
