using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace PublicKeyUtils.CryptoKeys
{
	public sealed class EncryptDecryptPublicKey
	{
		/// <summary>Smallest RSA modulus <see cref="Encrypt"/> accepts, in bits.</summary>
		public const int MinimumModulusSizeInBits = 2048;

		/// <summary>Largest RSA modulus <see cref="Encrypt"/> accepts, in bits. Caps the cost of a hostile key.</summary>
		public const int MaximumModulusSizeInBits = 16384;

		[JsonPropertyName("alg")]
		public string? Algorithm { get; set; }

		[JsonPropertyName("e")]
		public string? E { get; set; }

		[JsonPropertyName("ext")]
		public bool Ext { get; set; }

		[JsonPropertyName("key_ops")]
		public string[]? KeyOps { get; set; }

		[JsonPropertyName("kty")]
		public string? Kty { get; set; }

		[JsonPropertyName("n")]
		public string? N { get; set; }

		public byte[] Modulus => Convert.FromBase64String(ToBase64Standard(N, "n"));
		public byte[] Exponent => Convert.FromBase64String(ToBase64Standard(E, "e"));
		private static string ToBase64Standard(string? base64, string member)
		{
			if (string.IsNullOrEmpty(base64))
			{
				throw new InvalidOperationException($"The '{member}' value is missing.");
			}
			return base64.Replace('-', '+').Replace('_', '/').PadRight(base64.Length + (4 - base64.Length % 4) % 4, '=');
		}

		public RSAEncryptionPadding RSAEncryptionPadding
		{
			get
			{
				return Algorithm switch
				{
					"RSA-OAEP" => RSAEncryptionPadding.OaepSHA1,
					"RSA-OAEP-256" => RSAEncryptionPadding.OaepSHA256,
					"RSA-OAEP-384" => RSAEncryptionPadding.OaepSHA384,
					"RSA-OAEP-512" => RSAEncryptionPadding.OaepSHA512,
					_ => throw new NotSupportedException($"Unsupported algorithm: {Algorithm}"),// Handle other cases or throw an exception if necessary
				};
			}
		}

		public bool IsEncryptionAllowed => KeyOps?.Contains("encrypt") == true;

		/// <summary>
		/// Encrypts the UTF-8 bytes of <paramref name="plainText"/> with RSA-OAEP.
		/// Returns an empty array when <c>key_ops</c> does not permit encryption.
		/// </summary>
		/// <exception cref="NotSupportedException"><c>alg</c> is not a supported RSA-OAEP variant.</exception>
		/// <exception cref="InvalidOperationException">
		/// The key is unusable: <c>kty</c> is not <c>"RSA"</c>, <c>n</c> or <c>e</c> is missing, the modulus is
		/// outside <see cref="MinimumModulusSizeInBits"/>..<see cref="MaximumModulusSizeInBits"/>, or the
		/// exponent is not 65537.
		/// </exception>
		public byte[] Encrypt(string plainText)
		{
			if (IsEncryptionAllowed)
			{
				using RSA rsa = CreateValidatedRsa(out var padding);
				byte[] messageBytes = Encoding.UTF8.GetBytes(plainText);
				return rsa.Encrypt(messageBytes, padding);
			}
			return [];
		}

		/// <summary>
		/// Encrypts the UTF-8 bytes of <paramref name="plainText"/> as a <see cref="HybridEnvelope"/>:
		/// AES-256-GCM under a fresh key, that key wrapped with this RSA key. No size limit.
		/// Returns an empty array when <c>key_ops</c> does not permit encryption.
		/// </summary>
		/// <exception cref="NotSupportedException"><c>alg</c> is not a supported RSA-OAEP variant.</exception>
		/// <exception cref="InvalidOperationException">The key is unusable, as for <see cref="Encrypt"/>.</exception>
		public byte[] EncryptHybrid(string plainText) => EncryptHybrid(Encoding.UTF8.GetBytes(plainText));

		/// <inheritdoc cref="EncryptHybrid(string)"/>
		/// <param name="plaintext">The bytes to encrypt.</param>
		public byte[] EncryptHybrid(byte[] plaintext)
		{
			ArgumentNullException.ThrowIfNull(plaintext);
			if (IsEncryptionAllowed)
			{
				using RSA rsa = CreateValidatedRsa(out var padding);
				return HybridEnvelope.Seal(rsa, padding, plaintext);
			}
			return [];
		}

		private RSA CreateValidatedRsa(out RSAEncryptionPadding padding)
		{
			// Validate algorithm first (throws NotSupportedException if unsupported)
			padding = RSAEncryptionPadding;
			var (modulus, exponent) = ValidatedKeyComponents();

			RSA rsa = RSA.Create();
			try
			{
				rsa.ImportParameters(new()
				{
					Modulus = modulus,
					Exponent = exponent
				});
				return rsa;
			}
			catch
			{
				rsa.Dispose();
				throw;
			}
		}

		private (byte[] Modulus, byte[] Exponent) ValidatedKeyComponents()
		{
			if (Kty != "RSA")
			{
				throw new InvalidOperationException("The 'kty' value must be \"RSA\".");
			}

			byte[] modulus;
			byte[] exponent;
			try
			{
				modulus = Modulus;
				exponent = Exponent;
			}
			catch (FormatException ex)
			{
				throw new InvalidOperationException("The 'n' or 'e' value is not valid base64url.", ex);
			}

			// RSAParameters wants the minimal big-endian form, so leading zero bytes are dropped.
			modulus = modulus.AsSpan().TrimStart((byte)0).ToArray();
			int modulusBits = BitLength(modulus);
			if (modulusBits < MinimumModulusSizeInBits || modulusBits > MaximumModulusSizeInBits)
			{
				throw new InvalidOperationException(
					$"The RSA modulus is {modulusBits} bits; it must be between {MinimumModulusSizeInBits} and {MaximumModulusSizeInBits}.");
			}

			// 65537 = 0x01 0x00 0x01. Leading zero bytes are tolerated.
			var significantExponent = exponent.AsSpan().TrimStart((byte)0);
			if (!significantExponent.SequenceEqual(new byte[] { 0x01, 0x00, 0x01 }))
			{
				throw new InvalidOperationException("The RSA public exponent must be 65537.");
			}

			return (modulus, significantExponent.ToArray());
		}

		private static int BitLength(byte[] bigEndianUnsigned)
		{
			var significant = bigEndianUnsigned.AsSpan().TrimStart((byte)0);
			if (significant.IsEmpty)
			{
				return 0;
			}
			int leadingZeroBits = System.Numerics.BitOperations.LeadingZeroCount((uint)significant[0]) - 24;
			return significant.Length * 8 - leadingZeroBits;
		}
	}
}
