# auth-extra

Pure-Lin authentication helpers combining two compact, legacy-compatible modules in one package:

1. **RFC 4226 HOTP & RFC 6238 TOTP** (`OtpAlg.Sha1` / `Sha256` / `Sha512`), strict **RFC 4648 Base32**, `otpauth://totp/...` Key URI formatting/parsing, and CSPRNG recovery codes (`XXXXX-XXXXX`).
2. **Legacy OpenBSD BCrypt (`$2a$`, `$2b$`, `$2y$`)** password hashing and constant-time verification for migrating existing hashes.

> **Security Disclaimer**
> - This is an **unaudited** pure-Lin cryptographic implementation.
> - The private built-in SHA-1 / HMAC-SHA1 module (`src/sha1_internal.lin`) exposes **zero `pub` items** and is **strictly limited** to RFC 4226/6238 HOTP/TOTP legacy compatibility. Do not expose or reuse SHA-1 for signatures, certificates, password hashing, or integrity checks.
> - BCrypt (`$2a$`/`$2b$`/`$2y$`) is included **strictly for legacy password hash migration**. Cost is hard-capped at `4..=14` to limit DoS exposure, and inputs are truncated to 72 bytes per the BCrypt specification. **Use `lin-community/argon2` for all new password hashes.**

## Installation

Requires Lin `>=0.21.0` ([github.com/linlang-dev/lin](https://github.com/linlang-dev/lin)).

Because `auth-extra` contains a hyphen, declare it with an underscore alias in `lin.toml`:

```toml
[dependencies]
auth_extra = { pkg = "lin-community/auth-extra", version = ">=0.2.0" }
```

## Quick Start

```lin
import auth_extra

// 1. HOTP / TOTP (prefer .Sha256 or .Sha512 when supported by clients)
let secret = "12345678901234567890"
let hotp = try auth_extra.Hotp(secret.Bytes(), 0u64, 6, .Sha1)
let totp = try auth_extra.TotpAt(secret.Bytes(), 1234567890, 30, 8, .Sha256)
let ok = auth_extra.VerifyTotpAt(secret.Bytes(), totp, 1234567890, 1, 30, 8, .Sha256)

// 2. Base32 & otpauth:// URI round-trip
let secretB32 = auth_extra.Base32EncodeUnpadded(secret.Bytes())
let secretBytes = try auth_extra.Base32Decode(secretB32)
let uri = try auth_extra.FormatOtpAuthUri(auth_extra.OtpAuthParams{
	issuer: "Acme Corp"
	account: "alice@example.com"
	secret: secretBytes
	alg: .Sha256
	digits: 8
	period: 30
})
let parsed = try auth_extra.ParseOtpAuthUri(uri)

// 3. Recovery codes (OS CSPRNG, 50 bits entropy each)
let codes = try auth_extra.GenerateRecoveryCodes(8)

// 4. Legacy BCrypt migration check (use argon2 for new password hashes)
let legacyHash = try auth_extra.BcryptHash("old-password", 10)
let matched = try auth_extra.BcryptVerify("old-password", legacyHash)
```

## Public API Summary

### Errors, Limits & Constant-Time Helpers (`src/errors.lin`)
- `AuthExtraErrorKind`: `InvalidSecret` | `InvalidCode` | `InvalidUri` | `InvalidCost` | `InvalidHash` | `LimitExceeded`
- `AuthExtraError { kind: AuthExtraErrorKind; message: String }` (`New`, `ToString`)
- `AuthExtraLimits { maxSecretBytes = 1024; maxUriBytes = 2048; maxRecoveryCodes = 64; maxPasswordBytes = 72 }` (`Default`)
- `ConstantTimeEqualBytes(a: Slice[U8], b: Slice[U8]) -> Bool`
- `ConstantTimeEqualString(a: String, b: String) -> Bool`

### Base32 (`src/base32.lin`)
- `Base32Encode(data: Slice[U8]) -> String`
- `Base32EncodeUnpadded(data: Slice[U8]) -> String`
- `Base32Decode(s: String) -> List[U8] ! AuthExtraError`

### HOTP / TOTP, Key URI & Recovery Codes (`src/totp.lin`)
- `OtpAlg`: `Sha1` | `Sha256` | `Sha512`
- `OtpAuthParams { issuer; account; secret; alg = .Sha1; digits = 6; period = 30 }`
- `Hotp(secret: Slice[U8], counter: U64, digits: I64, alg: OtpAlg) -> String ! AuthExtraError`
- `TotpAt(secret: Slice[U8], unixSec: I64, period: I64, digits: I64, alg: OtpAlg) -> String ! AuthExtraError`
- `VerifyTotpAt(secret: Slice[U8], code: String, unixSec: I64, window: I64, period: I64, digits: I64, alg: OtpAlg) -> Bool`
- `Totp(secret: Slice[U8], period: I64, digits: I64, alg: OtpAlg) -> String ! AuthExtraError` (host OS clock)
- `VerifyTotp(secret: Slice[U8], code: String, window: I64, period: I64, digits: I64, alg: OtpAlg) -> Bool` (host OS clock)
- `FormatOtpAuthUri(params: OtpAuthParams) -> String ! AuthExtraError`
- `ParseOtpAuthUri(uri: String) -> OtpAuthParams ! AuthExtraError`
- `GenerateRecoveryCodes(count: I64) -> List[String] ! AuthExtraError`
- `GenerateRecoveryCodesWithRng(count: I64, var rng: rand.Rng) -> List[String] ! AuthExtraError`

### Legacy BCrypt (`src/bcrypt.lin`)
- `BcryptHash(password: String, cost: I64) -> String ! AuthExtraError` (`cost ∈ 4..=14`, outputs `$2b$`)
- `BcryptHashWithSalt(version: String, password: String, cost: I64, salt: Slice[U8]) -> String ! AuthExtraError` (`version` ∈ `{"2a", "2b", "2y"}`, 16-byte salt)
- `BcryptVerify(password: String, hash: String) -> Bool ! AuthExtraError` (constant-time digest compare)

## Performance Baselines

Measured on `Lin 0.20.2` (`aarch64-macos`, `samples=5, warmup=50ms, time=200ms`, under concurrent host load):

```bash
lin bench . --samples 5 --time 200ms
```

| Benchmark | Median | Mean | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: |
| `BenchTotpGenerate` | `26.9 us` | `33.3 us` | `13 B` | `1` |
| `BenchTotpVerify` | `121.7 us` | `124.8 us` | `57 B` | `4` |
| `BenchBcryptCost4` | `30.2 ms` | `43.5 ms` | `0 B` | `0` |
| `BenchBcryptCost10` | `1.27 s` | `1.30 s` | `0 B` | `0` |

`BcryptComputeDigest` and `HmacSha1Internal` are `@NoGC` zero-heap-allocation kernels. `BenchBcryptCost10` scales consistently with `2^(10-4)` rounds over `BenchBcryptCost4` while remaining pure-Lin with zero `unsafe`.

## Verification

```bash
lin fetch .
lin fmt --check .
lin check --deny-warnings .
lin test --no-cache -v .
lin test --no-cache --race -v .
```

## Known Limitations

- **Unaudited cryptography**: not audited by an external security firm.
- **SHA-1 scope**: private `sha1_internal.lin` exists solely because `std.crypto` intentionally omits legacy SHA-1 (HMAC-SHA256 and HMAC-SHA512 delegate to `std.crypto`, along with `ConstantTimeEq` and `Zeroize`); it is strictly limited to RFC 4226/6238 HOTP/TOTP legacy compatibility.
- **BCrypt limits**: legacy migration only; `cost` is capped at `4..=14` and passwords are truncated to 72 bytes. New password hashes should use `lin-community/argon2`.
- **OTP URI scope**: `ParseOtpAuthUri` / `FormatOtpAuthUri` support `otpauth://totp/...` only (no `hotp://` URIs, no OAuth2/JWT/WebAuthn).
- **Zero-`unsafe` pure-Lin speed**: BCrypt cost 10 is ~1.27 s in debug/default bench builds on this host; migrate verified users to `argon2` on login rather than relying on BCrypt for hot paths.

## License

Apache-2.0
