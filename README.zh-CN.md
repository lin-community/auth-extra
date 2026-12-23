# auth-extra

纯 Lin 鉴权辅助库，将两个体量精简的遗留标准兼容模块合并在一个包中：

1. **RFC 4226 HOTP / RFC 6238 TOTP**（支持 `OtpAlg.Sha1` / `Sha256` / `Sha512`）、严格 **RFC 4648 Base32**、`otpauth://totp/...` Key URI 编解码，以及基于 OS CSPRNG 的恢复码（`XXXXX-XXXXX`）。
2. **遗留 OpenBSD BCrypt（`$2a$`、`$2b$`、`$2y$`）** 密码哈希与恒定时间校验，仅用于旧系统哈希迁移。

> **安全声明（Security Disclaimer）**
> - 本库是**未经第三方安全审计**的纯 Lin 密码学实现。
> - 私有内置 SHA-1 / HMAC-SHA1 模块（`src/sha1_internal.lin`）**不暴露任何 `pub` 符号**，**严格仅用于** RFC 4226/6238 HOTP/TOTP 遗留标准兼容，严禁对外暴露或用于签名、证书、密码哈希或完整性校验。
> - BCrypt（`$2a$`/`$2b$`/`$2y$`）**仅用于旧系统密码迁移**；`cost` 硬上限为 `4..=14` 以防 DoS，密码按 BCrypt 规范截断至 72 字节。**所有新密码一律使用 `lin-community/argon2`。**

## 安装

需要 Lin `>=0.21.0`（[github.com/linlang-dev/lin](https://github.com/linlang-dev/lin)）。

由于包名含连字符 `-`，在 `lin.toml` 中需使用下划线别名声明：

```toml
[dependencies]
auth_extra = { pkg = "lin-community/auth-extra", version = ">=0.2.0" }
```

## 快速上手

```lin
import auth_extra

// 1. HOTP / TOTP（客户端支持时优先使用 .Sha256 或 .Sha512）
let secret = "12345678901234567890"
let hotp = try auth_extra.Hotp(secret.Bytes(), 0u64, 6, .Sha1)
let totp = try auth_extra.TotpAt(secret.Bytes(), 1234567890, 30, 8, .Sha256)
let ok = auth_extra.VerifyTotpAt(secret.Bytes(), totp, 1234567890, 1, 30, 8, .Sha256)

// 2. Base32 与 otpauth:// URI 往返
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

// 3. 恢复码（OS CSPRNG，每枚 50 bit 熵）
let codes = try auth_extra.GenerateRecoveryCodes(8)

// 4. 遗留 BCrypt 迁移校验（新密码请使用 argon2）
let legacyHash = try auth_extra.BcryptHash("old-password", 10)
let matched = try auth_extra.BcryptVerify("old-password", legacyHash)
```

## 公开 API 概览

### 错误、预算与恒定时间比较（`src/errors.lin`）
- `AuthExtraErrorKind`：`InvalidSecret` | `InvalidCode` | `InvalidUri` | `InvalidCost` | `InvalidHash` | `LimitExceeded`
- `AuthExtraError { kind: AuthExtraErrorKind; message: String }`（`New`、`ToString`）
- `AuthExtraLimits { maxSecretBytes = 1024; maxUriBytes = 2048; maxRecoveryCodes = 64; maxPasswordBytes = 72 }`（`Default`）
- `ConstantTimeEqualBytes(a: Slice[U8], b: Slice[U8]) -> Bool`
- `ConstantTimeEqualString(a: String, b: String) -> Bool`

### Base32（`src/base32.lin`）
- `Base32Encode(data: Slice[U8]) -> String`
- `Base32EncodeUnpadded(data: Slice[U8]) -> String`
- `Base32Decode(s: String) -> List[U8] ! AuthExtraError`

### HOTP / TOTP、Key URI 与恢复码（`src/totp.lin`）
- `OtpAlg`：`Sha1` | `Sha256` | `Sha512`
- `OtpAuthParams { issuer; account; secret; alg = .Sha1; digits = 6; period = 30 }`
- `Hotp(secret: Slice[U8], counter: U64, digits: I64, alg: OtpAlg) -> String ! AuthExtraError`
- `TotpAt(secret: Slice[U8], unixSec: I64, period: I64, digits: I64, alg: OtpAlg) -> String ! AuthExtraError`
- `VerifyTotpAt(secret: Slice[U8], code: String, unixSec: I64, window: I64, period: I64, digits: I64, alg: OtpAlg) -> Bool`
- `Totp(secret: Slice[U8], period: I64, digits: I64, alg: OtpAlg) -> String ! AuthExtraError`（系统时钟）
- `VerifyTotp(secret: Slice[U8], code: String, window: I64, period: I64, digits: I64, alg: OtpAlg) -> Bool`（系统时钟）
- `FormatOtpAuthUri(params: OtpAuthParams) -> String ! AuthExtraError`
- `ParseOtpAuthUri(uri: String) -> OtpAuthParams ! AuthExtraError`
- `GenerateRecoveryCodes(count: I64) -> List[String] ! AuthExtraError`
- `GenerateRecoveryCodesWithRng(count: I64, var rng: rand.Rng) -> List[String] ! AuthExtraError`

### 遗留 BCrypt（`src/bcrypt.lin`）
- `BcryptHash(password: String, cost: I64) -> String ! AuthExtraError`（`cost ∈ 4..=14`，输出 `$2b$`）
- `BcryptHashWithSalt(version: String, password: String, cost: I64, salt: Slice[U8]) -> String ! AuthExtraError`（`version` ∈ `{"2a", "2b", "2y"}`，16 字节 salt）
- `BcryptVerify(password: String, hash: String) -> Bool ! AuthExtraError`（恒定时间摘要比较）

## Performance Baselines

实测环境：`Lin 0.20.2`（`aarch64-macos`，`samples=5, warmup=50ms, time=200ms`，并发负载下测得）：

```bash
lin bench . --samples 5 --time 200ms
```

| Benchmark | Median | Mean | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: |
| `BenchTotpGenerate` | `26.9 us` | `33.3 us` | `13 B` | `1` |
| `BenchTotpVerify` | `121.7 us` | `124.8 us` | `57 B` | `4` |
| `BenchBcryptCost4` | `30.2 ms` | `43.5 ms` | `0 B` | `0` |
| `BenchBcryptCost10` | `1.27 s` | `1.30 s` | `0 B` | `0` |

`BcryptComputeDigest` 与 `HmacSha1Internal` 均为 `@NoGC` 零堆分配内核；纯 Lin 零 `unsafe` 实现下 `BenchBcryptCost10` 按 `2^(10-4)` 轮次自然缩放。

## 验证门禁

```bash
lin fetch .
lin fmt --check .
lin check --deny-warnings .
lin test --no-cache -v .
lin test --no-cache --race -v .
```

## Known Limitations

- **未经过安全审计**：本库为未经第三方安全审计的纯 Lin 密码实现。
- **SHA-1 使用范围**：由于 `std.crypto` 有意不包含遗留 SHA-1（HMAC-SHA256/SHA512、`ConstantTimeEq` 与 `Zeroize` 已委托给 `std.crypto`），私有模块 `src/sha1_internal.lin` 仅用于 RFC 4226/6238 HOTP/TOTP 遗留标准兼容。
- **BCrypt 限制**：仅用于旧系统密码迁移，`cost` 限制在 `4..=14`，密码截断至 72 字节；新密码一律推荐使用 `lin-community/argon2`。
- **URI 范围**：`FormatOtpAuthUri` / `ParseOtpAuthUri` 仅支持 `otpauth://totp/...`（不含 `hotp`、OAuth2、JWT 或 WebAuthn）。
- **纯 Lin 零 `unsafe` 性能**：默认构建下 BCrypt `cost=10` 约 `1.27 s`，建议在用户登录校验成功后透明升级为 `argon2`。

## License

Apache-2.0
