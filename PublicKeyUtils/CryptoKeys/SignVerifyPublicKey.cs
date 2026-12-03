using System.Security.Cryptography;
using System.Text.Json.Serialization;
using System.Text;

namespace PublicKeyUtils.CryptoKeys
{
	public sealed class SignVerifyPublicKey
	{
		// SHA-1 is deliberately absent: it is collision-broken and no current signer needs it.
		private static readonly Dictionary<string, HashAlgorithmName> HashAlgorithmNames = new()
		{
			{ "SHA-256", HashAlgorithmName.SHA256 },
			{ "SHA-384", HashAlgorithmName.SHA384 },
			{ "SHA-512", HashAlgorithmName.SHA512 }
		};

		private static readonly Dictionary<string, ECCurve> NamedCurves = new()
		{
			{ "P-256", ECCurve.NamedCurves.nistP256 },
			{ "P-384", ECCurve.NamedCurves.nistP384 },
			{ "P-521", ECCurve.NamedCurves.nistP521 }
		};

		[JsonPropertyName("x")]
		public string? X { get; set; }

		[JsonPropertyName("y")]
		public string? Y { get; set; }

		[JsonPropertyName("crv")]
		public string? Crv { get; set; }

		[JsonPropertyName("ext")]
		public bool Ext { get; set; }

		[JsonPropertyName("key_ops")]
		public string[]? KeyOps { get; set; }

		[JsonPropertyName("kty")]
		public string? Kty { get; set; }

		/// <summary>
		/// Verifies an ECDSA signature over the UTF-8 bytes of <paramref name="message"/>.
		/// Never throws on bad input: an unusable key, an unknown hash or curve, or a malformed
		/// coordinate or signature all return <c>false</c>, the same as a signature that does not match.
		/// </summary>
		public bool Verify(string hashAlgorithm, string message, string signatureAsBase64)
		{
			if (KeyOps == null || !KeyOps.Contains("verify"))
			{
				return false;
			}
			if (Kty != "EC")
			{
				return false;
			}
			if (hashAlgorithm == null || !HashAlgorithmNames.TryGetValue(hashAlgorithm, out HashAlgorithmName hashAlgorithmName))
			{
				return false;
			}
			if (Crv == null || !NamedCurves.TryGetValue(Crv, out ECCurve eCCurve))
			{
				return false;
			}
			if (X == null || Y == null || message == null || signatureAsBase64 == null)
			{
				return false;
			}

			try
			{
				var signatureBytes = Convert.FromBase64String(signatureAsBase64);
				// Convert Base64URL-encoded x and y values to standard Base64
				var xBytes = Convert.FromBase64String(Base64UrlToBase64(X));
				var yBytes = Convert.FromBase64String(Base64UrlToBase64(Y));

				using var ecdsa = ECDsa.Create();
				// Rejects coordinates of the wrong length and points that are not on the curve.
				ecdsa.ImportParameters(new ECParameters
				{
					Curve = eCCurve,
					Q = new ECPoint
					{
						X = xBytes,
						Y = yBytes
					}
				});

				var messageBytes = Encoding.UTF8.GetBytes(message);
				return ecdsa.VerifyData(messageBytes, signatureBytes, hashAlgorithmName);
			}
			// Windows (CNG) reports a point that is not on the curve as PlatformNotSupportedException.
			catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException or PlatformNotSupportedException)
			{
				return false;
			}
		}

		// Helper method to convert Base64URL to standard Base64
		private static string Base64UrlToBase64(string base64Url)
		{
			string base64 = base64Url.Replace('-', '+').Replace('_', '/');
			switch (base64.Length % 4)
			{
				case 2: base64 += "=="; break;
				case 3: base64 += "="; break;
				case 0: break;
				default: throw new FormatException("Invalid base64url string");
			}
			return base64;
		}

	}
}
