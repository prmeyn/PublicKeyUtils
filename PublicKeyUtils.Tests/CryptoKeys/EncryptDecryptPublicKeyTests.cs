using PublicKeyUtils.CryptoKeys;
using System.Security.Cryptography;
using System.Text;

namespace PublicKeyUtils.Tests.CryptoKeys
{
	public class EncryptDecryptPublicKeyTests
	{
		[Fact]
		public void ModulusAndExponent_ShouldDecodeCorrectly()
		{
			var key = new EncryptDecryptPublicKey
			{
				N = "AQAB", // base64url for 65537
				E = "AQAB"
			};

			var modulus = key.Modulus;
			var exponent = key.Exponent;

			Assert.NotNull(modulus);
			Assert.NotNull(exponent);
			Assert.Equal([1, 0, 1], exponent); // 65537
		}

		[Theory]
		[InlineData("RSA-OAEP")]
		[InlineData("RSA-OAEP-256")]
		[InlineData("RSA-OAEP-384")]
		[InlineData("RSA-OAEP-512")]
		public void Encrypt_ShouldReturnNonEmptyCiphertext_ForValidInput(string algorithm)
		{
			// Public exponent and modulus for 2048-bit key (just a sample — not secure)
			var key = new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = algorithm,
				E = "AQAB", // 65537
				N = "sXch9W6_K8oZn3PfJPZepKvXYTwc_nPIu9JrYfPRzM8zqVnD3edGldHTebAiN4MbcDkN5q1nbRV69BQ1_lwPt6b92_l6dcH0QJebQqovExY16Y7bQO02NGqjc8tkFPAeqC1cgI2VmojzG3FeAWqxtj5Ez5g0PYYJgxIoEXRopv9N2V-DME4mXwMxf3NVZ9d73Sm1Tb9p_U1OwQuWCh0p4kJHDsh44yBdM37KMLWSLM6pEr7jeWyzX0d1sKdfbORaVq0f1uzjZ_3iM_Oey7GMJKkPGYQlQjWbL2iyHv5PeAxJmZLykB0CZ0oUzOGlYfKJhL1x_j1D_zFckvj7o0K9GQ", // fake RSA 2048 modulus
				KeyOps = ["encrypt"]
			};

			var plaintext = "Hello world!";
			var ciphertext = key.Encrypt(plaintext);

			Assert.NotNull(ciphertext);
			Assert.NotEmpty(ciphertext);
		}

		[Fact]
		public void Encrypt_ShouldReturnEmpty_WhenKeyOpsDoesNotAllowEncryption()
		{
			var key = new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = "RSA-OAEP",
				E = "AQAB",
				N = "sXch9W6_K8oZn3PfJPZepKvXYTwc_nPIu9JrYfPRzM8zqVnD3edGldHTebAiN4MbcDkN5q1nbRV69BQ1_lwPt6b92_l6dcH0QJebQqovExY16Y7bQO02NGqjc8tkFPAeqC1cgI2VmojzG3FeAWqxtj5Ez5g0PYYJgxIoEXRopv9N2V-DME4mXwMxf3NVZ9d73Sm1Tb9p_U1OwQuWCh0p4kJHDsh44yBdM37KMLWSLM6pEr7jeWyzX0d1sKdfbORaVq0f1uzjZ_3iM_Oey7GMJKkPGYQlQjWbL2iyHv5PeAxJmZLykB0CZ0oUzOGlYfKJhL1x_j1D_zFckvj7o0K9GQ",
				KeyOps = ["verify"] // encryption not allowed
			};

			var result = key.Encrypt("Secret message");
			Assert.Empty(result);
		}

		[Fact]
		public void Encrypt_ShouldReturnEmpty_WhenKeyOpsMissing()
		{
			var key = new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = "RSA-OAEP",
				E = "AQAB",
				N = "sXch9W6_K8oZn3PfJPZepKvXYTwc_nPIu9JrYfPRzM8zqVnD3edGldHTebAiN4MbcDkN5q1nbRV69BQ1_lwPt6b92_l6dcH0QJebQqovExY16Y7bQO02NGqjc8tkFPAeqC1cgI2VmojzG3FeAWqxtj5Ez5g0PYYJgxIoEXRopv9N2V-DME4mXwMxf3NVZ9d73Sm1Tb9p_U1OwQuWCh0p4kJHDsh44yBdM37KMLWSLM6pEr7jeWyzX0d1sKdfbORaVq0f1uzjZ_3iM_Oey7GMJKkPGYQlQjWbL2iyHv5PeAxJmZLykB0CZ0oUzOGlYfKJhL1x_j1D_zFckvj7o0K9GQ",
				KeyOps = null // e.g. a JWK deserialised without "key_ops"
			};

			var result = key.Encrypt("Secret message");
			Assert.Empty(result);
		}

		[Fact]
		public void Encrypt_ShouldThrow_OnUnsupportedAlgorithm()
		{
			var key = new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = "RSA-PKCS1",
				E = "AQAB",
				N = "AQAB",
				KeyOps = ["encrypt"]
			};

			Assert.Throws<NotSupportedException>(() => key.Encrypt("Test"));
		}

		private static EncryptDecryptPublicKey KeyFor(RSA rsa, string algorithm = "RSA-OAEP-256")
		{
			var parameters = rsa.ExportParameters(false);
			return new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = algorithm,
				E = Base64Url(parameters.Exponent!),
				N = Base64Url(parameters.Modulus!),
				KeyOps = ["encrypt"]
			};
		}

		private static string Base64Url(byte[] bytes) =>
			Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');

		[Theory]
		[InlineData(2048)]
		[InlineData(3072)]
		[InlineData(4096)]
		public void Encrypt_ShouldRoundTrip_WithGeneratedKey(int keySize)
		{
			using var rsa = RSA.Create(keySize);
			var key = KeyFor(rsa);

			var ciphertext = key.Encrypt("Hello world!");

			var plaintext = Encoding.UTF8.GetString(rsa.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256));
			Assert.Equal("Hello world!", plaintext);
		}

		[Theory]
		[InlineData(512)]
		[InlineData(1024)]
		[InlineData(2040)]
		public void Encrypt_ShouldThrow_WhenModulusTooSmall(int keySize)
		{
			// Built from raw bytes: the platform may refuse to generate keys this small.
			var modulus = new byte[keySize / 8];
			modulus[0] = 0x80;
			modulus[^1] = 0x01;
			var key = new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = "RSA-OAEP-256",
				E = "AQAB",
				N = Base64Url(modulus),
				KeyOps = ["encrypt"]
			};

			var ex = Assert.Throws<InvalidOperationException>(() => key.Encrypt("Test"));
			Assert.Contains("modulus", ex.Message);
		}

		[Fact]
		public void Encrypt_ShouldThrow_WhenModulusIsTooSmallAfterLeadingZeros()
		{
			// 256 bytes, but only 2041 significant bits.
			var modulus = new byte[256];
			modulus[1] = 0x01;
			modulus[^1] = 0x01;
			var key = new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = "RSA-OAEP-256",
				E = "AQAB",
				N = Base64Url(modulus),
				KeyOps = ["encrypt"]
			};

			Assert.Throws<InvalidOperationException>(() => key.Encrypt("Test"));
		}

		[Fact]
		public void Encrypt_ShouldThrow_WhenModulusTooLarge()
		{
			var modulus = new byte[EncryptDecryptPublicKey.MaximumModulusSizeInBits / 8 + 1];
			modulus[0] = 0x01;
			modulus[^1] = 0x01;
			var key = new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = "RSA-OAEP-256",
				E = "AQAB",
				N = Base64Url(modulus),
				KeyOps = ["encrypt"]
			};

			Assert.Throws<InvalidOperationException>(() => key.Encrypt("Test"));
		}

		[Theory]
		[InlineData("Aw")]      // 3
		[InlineData("AQ")]      // 1
		[InlineData("EQ")]      // 17
		[InlineData("AQAAAQ")]  // 16777217
		public void Encrypt_ShouldThrow_WhenExponentIsNot65537(string exponent)
		{
			using var rsa = RSA.Create(2048);
			var key = KeyFor(rsa);
			key.E = exponent;

			var ex = Assert.Throws<InvalidOperationException>(() => key.Encrypt("Test"));
			Assert.Contains("exponent", ex.Message);
		}

		[Fact]
		public void Encrypt_ShouldAccept_ExponentWithLeadingZeroByte()
		{
			using var rsa = RSA.Create(2048);
			var key = KeyFor(rsa);
			key.E = Base64Url([0x00, 0x01, 0x00, 0x01]);

			Assert.NotEmpty(key.Encrypt("Test"));
		}

		[Theory]
		[InlineData(null)]
		[InlineData("EC")]
		[InlineData("oct")]
		[InlineData("rsa")]
		public void Encrypt_ShouldThrow_WhenKtyIsNotRSA(string? kty)
		{
			using var rsa = RSA.Create(2048);
			var key = KeyFor(rsa);
			key.Kty = kty;

			var ex = Assert.Throws<InvalidOperationException>(() => key.Encrypt("Test"));
			Assert.Contains("kty", ex.Message);
		}

		[Fact]
		public void Encrypt_ShouldThrowInvalidOperation_WhenModulusIsNotBase64Url()
		{
			using var rsa = RSA.Create(2048);
			var key = KeyFor(rsa);
			key.N = "not*base64";

			Assert.Throws<InvalidOperationException>(() => key.Encrypt("Test"));
		}

		[Fact]
		public void Encrypt_ShouldReturnEmpty_ForWeakKey_WhenKeyOpsDoesNotAllowEncryption()
		{
			// key_ops is checked first, so the falsy result is unchanged for keys that may not encrypt.
			var key = new EncryptDecryptPublicKey
			{
				Kty = "EC",
				Algorithm = "RSA-OAEP-256",
				E = "Aw",
				N = "AQAB",
				KeyOps = ["verify"]
			};

			Assert.Empty(key.Encrypt("Test"));
		}
	}
}
