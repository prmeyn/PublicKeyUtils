using PublicKeyUtils.CryptoKeys;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace PublicKeyUtils.Tests.CryptoKeys
{
	public class HybridEnvelopeTests
	{
		private static string Base64Url(byte[] bytes) =>
			Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');

		private static EncryptDecryptPublicKey KeyFor(RSA rsa, string algorithm = "RSA-OAEP-256", string[]? keyOps = null)
		{
			var parameters = rsa.ExportParameters(false);
			return new EncryptDecryptPublicKey
			{
				Kty = "RSA",
				Algorithm = algorithm,
				E = Base64Url(parameters.Exponent!),
				N = Base64Url(parameters.Modulus!),
				KeyOps = keyOps ?? ["encrypt"]
			};
		}

		[Theory]
		[InlineData(2048, "RSA-OAEP")]
		[InlineData(2048, "RSA-OAEP-256")]
		[InlineData(2048, "RSA-OAEP-384")]
		[InlineData(2048, "RSA-OAEP-512")]
		[InlineData(3072, "RSA-OAEP-256")]
		[InlineData(4096, "RSA-OAEP-512")]
		public void EncryptHybrid_ShouldRoundTrip_ForEachPaddingAndKeySize(int keySize, string algorithm)
		{
			using var rsa = RSA.Create(keySize);
			var key = KeyFor(rsa, algorithm);

			var envelope = key.EncryptHybrid("Hello hybrid!");

			var plaintext = HybridEnvelope.Open(rsa, key.RSAEncryptionPadding, envelope);
			Assert.Equal("Hello hybrid!", Encoding.UTF8.GetString(plaintext));
		}

		[Theory]
		[InlineData(0)]
		[InlineData(1)]
		[InlineData(190)]
		[InlineData(191)]
		[InlineData(10_000)]
		[InlineData(1_000_000)]
		public void EncryptHybrid_ShouldHaveNoSizeLimit(int length)
		{
			using var rsa = RSA.Create(2048);
			var plaintext = RandomNumberGenerator.GetBytes(length);

			var envelope = KeyFor(rsa).EncryptHybrid(plaintext);

			Assert.Equal(plaintext, HybridEnvelope.Open(rsa, RSAEncryptionPadding.OaepSHA256, envelope));
		}

		[Fact]
		public void EncryptHybrid_ShouldWriteTheDocumentedLayout()
		{
			using var rsa = RSA.Create(2048);
			var plaintext = Encoding.UTF8.GetBytes("layout");

			var envelope = KeyFor(rsa).EncryptHybrid(plaintext);

			Assert.Equal(HybridEnvelope.FormatVersion, envelope[0]);
			Assert.Equal(256, BinaryPrimitives.ReadUInt16BigEndian(envelope.AsSpan(1, 2)));
			Assert.Equal(3 + 256 + HybridEnvelope.NonceSizeInBytes + plaintext.Length + HybridEnvelope.TagSizeInBytes, envelope.Length);
		}

		[Fact]
		public void EncryptHybrid_ShouldUseAFreshKeyAndNonceEachTime()
		{
			using var rsa = RSA.Create(2048);
			var key = KeyFor(rsa);

			var first = key.EncryptHybrid("same message");
			var second = key.EncryptHybrid("same message");

			Assert.NotEqual(first, second);
			Assert.NotEqual(first.AsSpan(3, 256).ToArray(), second.AsSpan(3, 256).ToArray());
			Assert.NotEqual(first.AsSpan(259, 12).ToArray(), second.AsSpan(259, 12).ToArray());
		}

		[Theory]
		[InlineData(0)]     // version
		[InlineData(2)]     // wrapped key length
		[InlineData(3)]     // first byte of the wrapped key
		[InlineData(258)]   // last byte of the wrapped key
		[InlineData(259)]   // nonce
		[InlineData(271)]   // ciphertext
		[InlineData(-1)]    // tag (last byte)
		public void Open_ShouldThrow_WhenAnyByteIsAltered(int index)
		{
			using var rsa = RSA.Create(2048);
			var envelope = KeyFor(rsa).EncryptHybrid("tamper with me");
			var position = index < 0 ? envelope.Length + index : index;
			envelope[position] ^= 0x01;

			Assert.ThrowsAny<CryptographicException>(() => HybridEnvelope.Open(rsa, RSAEncryptionPadding.OaepSHA256, envelope));
		}

		[Fact]
		public void Open_ShouldThrow_ForAnotherPrivateKey()
		{
			using var rsa = RSA.Create(2048);
			using var other = RSA.Create(2048);
			var envelope = KeyFor(rsa).EncryptHybrid("not for you");

			Assert.ThrowsAny<CryptographicException>(() => HybridEnvelope.Open(other, RSAEncryptionPadding.OaepSHA256, envelope));
		}

		[Fact]
		public void Open_ShouldThrow_ForTheWrongPadding()
		{
			using var rsa = RSA.Create(2048);
			var envelope = KeyFor(rsa, "RSA-OAEP-256").EncryptHybrid("padding");

			Assert.ThrowsAny<CryptographicException>(() => HybridEnvelope.Open(rsa, RSAEncryptionPadding.OaepSHA512, envelope));
		}

		[Theory]
		[InlineData(0)]
		[InlineData(30)]
		[InlineData(100)]
		[InlineData(286)]
		public void Open_ShouldThrow_WhenTruncated(int length)
		{
			using var rsa = RSA.Create(2048);
			var envelope = KeyFor(rsa).EncryptHybrid("truncate");

			Assert.ThrowsAny<CryptographicException>(() => HybridEnvelope.Open(rsa, RSAEncryptionPadding.OaepSHA256, envelope.AsSpan(0, length)));
		}

		[Fact]
		public void Open_ShouldThrow_WhenTheWrappedKeyIsNotAes256()
		{
			using var rsa = RSA.Create(2048);
			var wrapped = rsa.Encrypt(new byte[16], RSAEncryptionPadding.OaepSHA256);
			var envelope = new byte[3 + wrapped.Length + 12 + 16];
			envelope[0] = HybridEnvelope.FormatVersion;
			BinaryPrimitives.WriteUInt16BigEndian(envelope.AsSpan(1, 2), (ushort)wrapped.Length);
			wrapped.CopyTo(envelope, 3);

			var ex = Assert.ThrowsAny<CryptographicException>(() => HybridEnvelope.Open(rsa, RSAEncryptionPadding.OaepSHA256, envelope));
			Assert.Contains("AES-256", ex.Message);
		}

		[Fact]
		public void EncryptHybrid_ShouldReturnEmpty_WhenKeyOpsDoesNotAllowEncryption()
		{
			using var rsa = RSA.Create(2048);

			Assert.Empty(KeyFor(rsa, keyOps: ["verify"]).EncryptHybrid("nope"));
		}

		[Fact]
		public void EncryptHybrid_ShouldThrow_OnUnsupportedAlgorithm()
		{
			using var rsa = RSA.Create(2048);

			Assert.Throws<NotSupportedException>(() => KeyFor(rsa, "RSA1_5").EncryptHybrid("nope"));
		}

		[Fact]
		public void EncryptHybrid_ShouldRejectWeakKeys_LikeEncrypt()
		{
			using var rsa = RSA.Create(2048);
			var key = KeyFor(rsa);
			key.E = "Aw";

			Assert.Throws<InvalidOperationException>(() => key.EncryptHybrid("nope"));
		}
	}
}
