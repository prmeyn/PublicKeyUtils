# PublicKeyUtils

[![NuGet Version](https://img.shields.io/nuget/v/PublicKeyUtils.svg)](https://www.nuget.org/packages/PublicKeyUtils)
[![NuGet Downloads](https://img.shields.io/nuget/dt/PublicKeyUtils.svg)](https://www.nuget.org/packages/PublicKeyUtils)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Build Status](https://github.com/prmeyn/PublicKeyUtils/actions/workflows/release.yml/badge.svg)](https://github.com/prmeyn/PublicKeyUtils/actions)

PublicKeyUtils is an open-source .NET class library designed to simplify working with public keys for cryptographic operations. It provides utilities for encryption, decryption, signing, and verification using public keys. The library is built with extensibility and ease of use in mind, making it a great choice for developers working with RSA and ECC cryptography.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Usage Examples](#usage-examples)
  - [RSA Encryption](#rsa-encryption)
  - [Hybrid Encryption (any size)](#hybrid-encryption-any-size)
  - [ECC Signature Verification](#ecc-signature-verification)
  - [Loading Keys from JWK JSON](#loading-keys-from-jwk-json)
  - [Behaviour on Invalid Input](#behaviour-on-invalid-input)
- [Supported Algorithms](#supported-algorithms)
- [Contributing](#contributing)
- [CI/CD](#cicd)
- [License](#license)

## Features

- **RSA Public Key Operations**:
  - Encrypt data using RSA public keys with support for various padding schemes (RSA-OAEP with SHA-1, SHA-256, SHA-384, SHA-512)
  - Decode and parse RSA public key components (modulus and exponent) from Base64URL-encoded strings
  - Key operation validation to ensure encryption is only performed when allowed
  - Rejects weak keys: `kty` must be `"RSA"`, the modulus 2048–16384 bits, the exponent 65537
  - Hybrid encryption with no size limit: AES-256-GCM under a fresh key per message, the key wrapped with RSA-OAEP

- **ECC Public Key Operations**:
  - Verify digital signatures using ECC public keys
  - Support for named curves such as P-256, P-384, and P-521
  - Hash algorithm support for SHA-256, SHA-384, and SHA-512 (SHA-1 is rejected)
  - Never throws on malformed input: bad keys, coordinates or signatures simply fail verification

- **JSON Serialization**:
  - Public key properties are annotated with `System.Text.Json.Serialization` attributes for seamless JSON serialization and deserialization
  - Compatible with JWK (JSON Web Key) format

- **Unit Tests**:
  - Comprehensive test coverage using xUnit.net v3 (on Microsoft Testing Platform) to ensure correctness and reliability
  - All cryptographic operations thoroughly tested

## Installation

The library is available as a NuGet package. You can install it using one of the following methods:

### .NET CLI
```bash
dotnet add package PublicKeyUtils
```

### Package Manager Console
```powershell
Install-Package PublicKeyUtils
```

### Package Reference
```xml
<PackageReference Include="PublicKeyUtils" Version="*" />
```

For more details, visit the [NuGet package page](https://www.nuget.org/packages/PublicKeyUtils).

## Usage Examples

### RSA Encryption

Encrypt data using an RSA public key with different padding schemes:

```csharp
using PublicKeyUtils.CryptoKeys;

// Create an RSA public key for encryption
var publicKey = new EncryptDecryptPublicKey
{
    Kty = "RSA",                 // Key type — must be "RSA"
    Algorithm = "RSA-OAEP-256",  // Use RSA-OAEP with SHA-256
    E = "AQAB",  // Public exponent (65537)
    N = "sXch9W6_K8oZn3PfJPZepKvXYTwc_nPIu9JrYfPRzM8zqVnD3edGldHTebAiN4MbcDkN5q1nbRV69BQ1_lwPt6b92_l6dcH0QJebQqovExY16Y7bQO02NGqjc8tkFPAeqC1cgI2VmojzG3FeAWqxtj5Ez5g0PYYJgxIoEXRopv9N2V-DME4mXwMxf3NVZ9d73Sm1Tb9p_U1OwQuWCh0p4kJHDsh44yBdM37KMLWSLM6pEr7jeWyzX0d1sKdfbORaVq0f1uzjZ_3iM_Oey7GMJKkPGYQlQjWbL2iyHv5PeAxJmZLykB0CZ0oUzOGlYfKJhL1x_j1D_zFckvj7o0K9GQ",  // Modulus (Base64URL)
    KeyOps = new[] { "encrypt" }  // Allowed operations
};

// Encrypt plaintext
string plaintext = "Hello, World!";
byte[] ciphertext = publicKey.Encrypt(plaintext);

Console.WriteLine($"Encrypted data: {Convert.ToBase64String(ciphertext)}");
```

**Supported RSA Padding Schemes:**
- `RSA-OAEP` - RSA-OAEP with SHA-1
- `RSA-OAEP-256` - RSA-OAEP with SHA-256
- `RSA-OAEP-384` - RSA-OAEP with SHA-384
- `RSA-OAEP-512` - RSA-OAEP with SHA-512

### Hybrid Encryption (any size)

RSA-OAEP can only encrypt a few hundred bytes (190 for a 2048-bit key with SHA-256). `EncryptHybrid` has no
limit: it encrypts the data with AES-256-GCM under a fresh random key and wraps that key with the RSA key.

```csharp
using System.Security.Cryptography;
using PublicKeyUtils.CryptoKeys;

byte[] envelope = publicKey.EncryptHybrid("A message of any length");

// The receiver opens it with the RSA private key and the same OAEP padding:
byte[] plaintext = HybridEnvelope.Open(rsaPrivateKey, RSAEncryptionPadding.OaepSHA256, envelope);
```

**Envelope format (version 1).** Lengths in bytes; the header is the AES-GCM associated data, so altering any
byte makes decryption fail.

| Field | Size | Content |
|---|---|---|
| version | 1 | `0x01` |
| wrappedKeyLength | 2 | unsigned, big-endian (the RSA modulus size, e.g. 256) |
| wrappedKey | wrappedKeyLength | RSA-OAEP of the 32-byte AES key, padding from the JWK's `alg` |
| nonce | 12 | random AES-GCM IV |
| ciphertext | plaintext length | AES-256-GCM |
| tag | 16 | AES-GCM tag |

A browser opens it with Web Crypto, without the AES key ever reaching JavaScript (the RSA private key needs the
`unwrapKey` usage):

```js
const n = (env[1] << 8) | env[2];
const header = env.subarray(0, 3 + n);
const aesKey = await crypto.subtle.unwrapKey('raw', env.subarray(3, 3 + n), rsaPrivateKey,
  { name: 'RSA-OAEP' }, { name: 'AES-GCM' }, false, ['decrypt']);
const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: env.subarray(3 + n, 15 + n), additionalData: header },
  aesKey, env.subarray(15 + n));
```

### ECC Signature Verification

Verify digital signatures using an ECC public key:

```csharp
using PublicKeyUtils.CryptoKeys;

// Create an ECC public key for signature verification
var publicKey = new SignVerifyPublicKey
{
    Kty = "EC",       // Key type — must be "EC"
    Crv = "P-256",    // Named curve
    X = "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis",  // X coordinate (Base64URL)
    Y = "y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE",  // Y coordinate (Base64URL)
    KeyOps = new[] { "verify" }  // Allowed operations
};

// The message is hashed as UTF-8 bytes; the signature is standard Base64
string message = "Important message";
string signature = "MEUCIQDKZokqnCjrRtw0...";

// Verify the signature — the first argument is the hash algorithm name
bool isValid = publicKey.Verify("SHA-256", message, signature);

Console.WriteLine($"Signature valid: {isValid}");
```

**Hash algorithm names accepted by `Verify`:** `SHA-256`, `SHA-384`, `SHA-512`. `SHA-1` is rejected.

### Loading Keys from JWK JSON

Both key types are plain `System.Text.Json` deserialization targets, so a JWK can be used directly:

```csharp
using System.Text.Json;
using PublicKeyUtils.CryptoKeys;

string jwk = """
{
  "kty": "EC",
  "crv": "P-256",
  "ext": true,
  "key_ops": ["verify"],
  "x": "WKn-ZIGevcwGIyyrzFoZNBdaq9_TsqzGl96oc0CWuis",
  "y": "y77t-RvAHRKTsSGdIYUfweuOvwrvDD-Q3Hv5J0fSKbE"
}
""";

var publicKey = JsonSerializer.Deserialize<SignVerifyPublicKey>(jwk)!;
bool isValid = publicKey.Verify("SHA-256", "Important message", signature);
```

This is the intended way to consume keys exported by other platforms, such as the Web Crypto API's
`crypto.subtle.exportKey("jwk", ...)`.

### Behaviour on Invalid Input

The two key types report problems differently, so check the right thing:

| Situation | Result |
|-----------|--------|
| `key_ops` missing, or does not permit the operation | `Verify` returns `false`; `Encrypt` returns an empty array |
| `kty` is not `"EC"`, unknown curve, unknown hash name (including `SHA-1`), or missing `x`/`y` | `Verify` returns `false` |
| Malformed base64url coordinates, a point not on the curve, or a malformed signature | `Verify` returns `false` |
| `alg` is not a supported RSA-OAEP variant | `Encrypt` throws `NotSupportedException` |
| `n` or `e` missing when reading `Modulus` / `Exponent` | throws `InvalidOperationException` |
| `Encrypt` or `EncryptHybrid` with `kty` not `"RSA"`, a modulus under 2048 or over 16384 bits, an exponent other than 65537, or `n`/`e` not valid base64url | throws `InvalidOperationException` |
| `HybridEnvelope.Open` on a malformed, truncated, altered or other-version envelope, or with the wrong key or padding | throws `CryptographicException` |

All properties are nullable, since a JWK may legitimately omit optional members.

## Supported Algorithms

### RSA Encryption Padding Schemes
| Algorithm | Description | Hash Function |
|-----------|-------------|---------------|
| `RSA-OAEP` | RSA-OAEP padding | SHA-1 |
| `RSA-OAEP-256` | RSA-OAEP padding | SHA-256 |
| `RSA-OAEP-384` | RSA-OAEP padding | SHA-384 |
| `RSA-OAEP-512` | RSA-OAEP padding | SHA-512 |

### ECC Curves
| Curve | Key Size | Description |
|-------|----------|-------------|
| `P-256` | 256-bit | NIST P-256 (secp256r1) |
| `P-384` | 384-bit | NIST P-384 (secp384r1) |
| `P-521` | 521-bit | NIST P-521 (secp521r1) |

### Hash Algorithms
Passed to `Verify` as the first argument, using these exact names:
- `SHA-256` (recommended)
- `SHA-384`
- `SHA-512`

## Contributing

Contributions are welcome! If you have ideas for new features, bug fixes, or improvements, feel free to:

1. **Open an Issue**: Report bugs or suggest features on the [GitHub Issues page](https://github.com/prmeyn/PublicKeyUtils/issues)
2. **Submit a Pull Request**: Fork the repository, make your changes, and submit a PR
3. **Improve Documentation**: Help enhance the documentation and examples

Please ensure all tests pass before submitting a pull request:
```bash
dotnet test
```

The test suite runs on xUnit.net v3 under Microsoft Testing Platform. To run a single test, use the
test project's own runner — `dotnet test --filter` is ignored under this platform:

```bash
dotnet run --project PublicKeyUtils.Tests -- --filter-method "*.Encrypt_ShouldThrow_OnUnsupportedAlgorithm"
dotnet run --project PublicKeyUtils.Tests -- --filter-class "*.SignVerifyPublicKeyTests"
```

## CI/CD

This project uses GitHub Actions for continuous integration and deployment. On every push to a version tag (e.g., `v2.0.0`), the library is automatically:
- Built and tested
- Packaged as a NuGet package
- Published to [NuGet.org](https://www.nuget.org/packages/PublicKeyUtils)

The package version is taken from the tag name, so it is not stored anywhere in the repository. The
workflow also verifies that the tagged commit is contained in `origin/main` before publishing, so
release tags must be created from `main`. Publishing uses
[NuGet trusted publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing)
(OIDC), so no long-lived API key is stored in the repository.

See the [release workflow](.github/workflows/release.yml) for more details.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Acknowledgments

Special thanks to all contributors and the open-source community for their support and feedback.

---

**Links:**
- [NuGet Package](https://www.nuget.org/packages/PublicKeyUtils)
- [GitHub Repository](https://github.com/prmeyn/PublicKeyUtils)
- [Report Issues](https://github.com/prmeyn/PublicKeyUtils/issues)
- [Release Notes](https://github.com/prmeyn/PublicKeyUtils/releases)