using System.Buffers.Binary;
using System.Security.Cryptography;

namespace PublicKeyUtils.CryptoKeys
{
	/// <summary>
	/// The hybrid encryption format: a fresh AES-256-GCM key per message, wrapped with RSA-OAEP.
	/// Removes RSA-OAEP's plaintext size limit (190 bytes for a 2048-bit key with SHA-256), and keeps
	/// the wrapping step separate so it can later be swapped for a post-quantum KEM.
	/// <para>
	/// Layout (version 1), all lengths in bytes:
	/// <code>
	/// [0]        version            0x01
	/// [1..2]     wrappedKeyLength   unsigned 16-bit, big-endian (= the RSA modulus size)
	/// [3..]      wrappedKey         RSA-OAEP(aesKey), padding from the JWK's "alg"
	/// next 12    nonce              random AES-GCM IV
	/// next n     ciphertext         AES-256-GCM(plaintext), n = plaintext length
	/// last 16    tag                AES-GCM authentication tag
	/// </code>
	/// The header (version, length and wrapped key) is the AES-GCM associated data, so changing any
	/// byte of the envelope makes decryption fail. WebCrypto can open it directly:
	/// <c>unwrapKey("raw", wrappedKey, rsaPrivateKey, {name:"RSA-OAEP"}, {name:"AES-GCM"}, false, ["decrypt"])</c>,
	/// then <c>decrypt({name:"AES-GCM", iv: nonce, additionalData: header}, aesKey, ciphertext||tag)</c>.
	/// </para>
	/// </summary>
	public static class HybridEnvelope
	{
		/// <summary>The format version this library writes and reads.</summary>
		public const byte FormatVersion = 1;

		/// <summary>AES key size: AES-256.</summary>
		public const int AesKeySizeInBytes = 32;

		/// <summary>AES-GCM nonce (IV) size.</summary>
		public const int NonceSizeInBytes = 12;

		/// <summary>AES-GCM tag size.</summary>
		public const int TagSizeInBytes = 16;

		private const int FixedHeaderSizeInBytes = 3;

		/// <summary>Encrypts <paramref name="plaintext"/> for the holder of <paramref name="rsa"/>'s private key.</summary>
		internal static byte[] Seal(RSA rsa, RSAEncryptionPadding padding, ReadOnlySpan<byte> plaintext)
		{
			byte[] aesKey = RandomNumberGenerator.GetBytes(AesKeySizeInBytes);
			try
			{
				byte[] wrappedKey = rsa.Encrypt(aesKey, padding);
				int headerLength = FixedHeaderSizeInBytes + wrappedKey.Length;
				var envelope = new byte[headerLength + NonceSizeInBytes + plaintext.Length + TagSizeInBytes];

				envelope[0] = FormatVersion;
				BinaryPrimitives.WriteUInt16BigEndian(envelope.AsSpan(1, 2), checked((ushort)wrappedKey.Length));
				wrappedKey.CopyTo(envelope.AsSpan(FixedHeaderSizeInBytes));

				var nonce = envelope.AsSpan(headerLength, NonceSizeInBytes);
				RandomNumberGenerator.Fill(nonce);
				var ciphertext = envelope.AsSpan(headerLength + NonceSizeInBytes, plaintext.Length);
				var tag = envelope.AsSpan(headerLength + NonceSizeInBytes + plaintext.Length, TagSizeInBytes);

				using var aes = new AesGcm(aesKey, TagSizeInBytes);
				aes.Encrypt(nonce, plaintext, ciphertext, tag, envelope.AsSpan(0, headerLength));
				return envelope;
			}
			finally
			{
				CryptographicOperations.ZeroMemory(aesKey);
			}
		}

		/// <summary>
		/// Decrypts an envelope with the RSA private key it was sealed for. For server-to-server and
		/// mobile receivers, and for tests; a browser does the same with WebCrypto.
		/// </summary>
		/// <param name="privateKey">The RSA key pair whose public half sealed the envelope.</param>
		/// <param name="padding">The OAEP padding the sender used, e.g. <see cref="RSAEncryptionPadding.OaepSHA256"/> for "RSA-OAEP-256".</param>
		/// <param name="envelope">The bytes produced by <see cref="EncryptDecryptPublicKey.EncryptHybrid(byte[])"/>.</param>
		/// <exception cref="CryptographicException">
		/// The envelope is malformed, has another version, was sealed for a different key, or was altered.
		/// </exception>
		public static byte[] Open(RSA privateKey, RSAEncryptionPadding padding, ReadOnlySpan<byte> envelope)
		{
			ArgumentNullException.ThrowIfNull(privateKey);
			ArgumentNullException.ThrowIfNull(padding);

			if (envelope.Length < FixedHeaderSizeInBytes + NonceSizeInBytes + TagSizeInBytes)
			{
				throw new CryptographicException("The envelope is too short.");
			}
			if (envelope[0] != FormatVersion)
			{
				throw new CryptographicException($"Unsupported envelope version {envelope[0]}.");
			}

			int wrappedKeyLength = BinaryPrimitives.ReadUInt16BigEndian(envelope.Slice(1, 2));
			int headerLength = FixedHeaderSizeInBytes + wrappedKeyLength;
			if (wrappedKeyLength == 0 || envelope.Length < headerLength + NonceSizeInBytes + TagSizeInBytes)
			{
				throw new CryptographicException("The envelope is truncated.");
			}

			byte[] aesKey = privateKey.Decrypt(envelope.Slice(FixedHeaderSizeInBytes, wrappedKeyLength), padding);
			try
			{
				if (aesKey.Length != AesKeySizeInBytes)
				{
					throw new CryptographicException("The wrapped key is not an AES-256 key.");
				}

				int ciphertextLength = envelope.Length - headerLength - NonceSizeInBytes - TagSizeInBytes;
				var plaintext = new byte[ciphertextLength];
				using var aes = new AesGcm(aesKey, TagSizeInBytes);
				aes.Decrypt(
					envelope.Slice(headerLength, NonceSizeInBytes),
					envelope.Slice(headerLength + NonceSizeInBytes, ciphertextLength),
					envelope.Slice(headerLength + NonceSizeInBytes + ciphertextLength, TagSizeInBytes),
					plaintext,
					envelope[..headerLength]);
				return plaintext;
			}
			finally
			{
				CryptographicOperations.ZeroMemory(aesKey);
			}
		}
	}
}
