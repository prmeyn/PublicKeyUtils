using PublicKeyUtils.CryptoKeys;
using System.Security.Cryptography;
using System.Text;

namespace PublicKeyUtils.Tests.CryptoKeys
{
	public class SignVerifyPublicKeyTests
	{
		[Fact]
		public void Verify_ShouldReturnTrue_WithValidSignature()
		{
			// Arrange: Generate a test EC key and message/signature
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			var parameters = ecdsa.ExportParameters(false);
			Assert.NotNull(parameters.Q.X);
			Assert.NotNull(parameters.Q.Y);

			string message = "Hello ECDSA!";
			byte[] messageBytes = Encoding.UTF8.GetBytes(message);
			byte[] signature = ecdsa.SignData(messageBytes, HashAlgorithmName.SHA256);

			var key = new SignVerifyPublicKey
			{
				Kty = "EC",
				Crv = "P-256",
				Ext = true,
				KeyOps = ["verify"],
				X = Convert.ToBase64String(parameters.Q.X).Replace("+", "-").Replace("/", "_").TrimEnd('='),
				Y = Convert.ToBase64String(parameters.Q.Y).Replace("+", "-").Replace("/", "_").TrimEnd('='),
			};

			string signatureB64 = Convert.ToBase64String(signature);

			// Act
			var result = key.Verify("SHA-256", message, signatureB64);

			// Assert
			Assert.True(result);
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenKeyOpsMissing()
		{
			var key = new SignVerifyPublicKey
			{
				Kty = "EC",
				Crv = "P-256",
				Ext = true,
				KeyOps = null,
				X = "fakeX",
				Y = "fakeY"
			};

			var result = key.Verify("SHA-256", "Test message", "invalidSig==");
			Assert.False(result);
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenKtyNotEC()
		{
			var key = new SignVerifyPublicKey
			{
				Kty = "RSA",
				Crv = "P-256",
				Ext = true,
				KeyOps = ["verify"],
				X = "fakeX",
				Y = "fakeY"
			};

			var result = key.Verify("SHA-256", "Test message", "invalidSig==");
			Assert.False(result);
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenCurveIsInvalid()
		{
			var key = new SignVerifyPublicKey
			{
				Kty = "EC",
				Crv = "P-999", // Invalid curve
				Ext = true,
				KeyOps = ["verify"],
				X = "fakeX",
				Y = "fakeY"
			};

			var result = key.Verify("SHA-256", "Test message", "invalidSig==");
			Assert.False(result);
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenHashAlgorithmIsInvalid()
		{
			var key = new SignVerifyPublicKey
			{
				Kty = "EC",
				Crv = "P-256",
				Ext = true,
				KeyOps = ["verify"],
				X = "fakeX",
				Y = "fakeY"
			};

			var result = key.Verify("MD5", "Test message", "invalidSig==");
			Assert.False(result);
		}

		private static string Base64Url(byte[] bytes) =>
			Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');

		private static SignVerifyPublicKey KeyFor(ECDsa ecdsa, string crv)
		{
			var parameters = ecdsa.ExportParameters(false);
			return new SignVerifyPublicKey
			{
				Kty = "EC",
				Crv = crv,
				KeyOps = ["verify"],
				X = Base64Url(parameters.Q.X!),
				Y = Base64Url(parameters.Q.Y!)
			};
		}

		private static string Sign(ECDsa ecdsa, string message, HashAlgorithmName hash) =>
			Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(message), hash));

		[Theory]
		[InlineData("P-256", "SHA-256")]
		[InlineData("P-384", "SHA-384")]
		[InlineData("P-384", "SHA-512")]
		[InlineData("P-521", "SHA-512")]
		public void Verify_ShouldReturnTrue_ForSupportedCurveAndHash(string crv, string hash)
		{
			var curve = crv switch
			{
				"P-256" => ECCurve.NamedCurves.nistP256,
				"P-384" => ECCurve.NamedCurves.nistP384,
				_ => ECCurve.NamedCurves.nistP521
			};
			var hashName = new HashAlgorithmName(hash.Replace("-", ""));
			using var ecdsa = ECDsa.Create(curve);

			Assert.True(KeyFor(ecdsa, crv).Verify(hash, "msg", Sign(ecdsa, "msg", hashName)));
		}

		[Fact]
		public void Verify_ShouldReturnFalse_ForSha1_EvenWhenSignatureIsValid()
		{
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			var signature = Sign(ecdsa, "msg", HashAlgorithmName.SHA1);

			Assert.False(KeyFor(ecdsa, "P-256").Verify("SHA-1", "msg", signature));
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenMessageWasTampered()
		{
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			var signature = Sign(ecdsa, "msg", HashAlgorithmName.SHA256);

			Assert.False(KeyFor(ecdsa, "P-256").Verify("SHA-256", "msg!", signature));
		}

		[Theory]
		[InlineData("not base64!")]
		[InlineData("")]
		[InlineData("AAAA")]
		public void Verify_ShouldReturnFalse_WhenSignatureIsMalformed(string signature)
		{
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

			Assert.False(KeyFor(ecdsa, "P-256").Verify("SHA-256", "msg", signature));
		}

		[Theory]
		[InlineData("A")]          // length 1 mod 4: not base64url at all
		[InlineData("a*b*")]       // illegal characters
		[InlineData("AAAA")]       // decodes, but 3 bytes is the wrong length for P-256
		public void Verify_ShouldReturnFalse_WhenCoordinateIsMalformed(string x)
		{
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			var key = KeyFor(ecdsa, "P-256");
			key.X = x;

			Assert.False(key.Verify("SHA-256", "msg", Sign(ecdsa, "msg", HashAlgorithmName.SHA256)));
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenPointIsNotOnCurve()
		{
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			var key = KeyFor(ecdsa, "P-256");
			var y = ecdsa.ExportParameters(false).Q.Y!;
			y[^1] ^= 0x01;
			key.Y = Base64Url(y);

			Assert.False(key.Verify("SHA-256", "msg", Sign(ecdsa, "msg", HashAlgorithmName.SHA256)));
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenCurveDoesNotMatchCoordinates()
		{
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			var key = KeyFor(ecdsa, "P-256");
			key.Crv = "P-384";

			Assert.False(key.Verify("SHA-256", "msg", Sign(ecdsa, "msg", HashAlgorithmName.SHA256)));
		}

		[Fact]
		public void Verify_ShouldReturnFalse_WhenArgumentsAreNull()
		{
			using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
			var key = KeyFor(ecdsa, "P-256");
			var signature = Sign(ecdsa, "msg", HashAlgorithmName.SHA256);

			Assert.False(key.Verify(null!, "msg", signature));
			Assert.False(key.Verify("SHA-256", null!, signature));
			Assert.False(key.Verify("SHA-256", "msg", null!));
		}
	}
}
