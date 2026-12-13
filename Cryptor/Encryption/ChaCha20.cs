using Cryptor.Interfaces;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace Cryptor.Encryption;

/// <summary>
/// Provides an implementation of the <see cref="IEncryption"/> interface using the ChaCha20
/// stream cipher.
/// <para>
/// <b>Overview:</b><br/>
/// ChaCha20 is a fast, software-friendly stream cipher (RFC 8439). It provides confidentiality only —
/// there is no integrity tag — but it is one of the most efficient Span-based ciphers available
/// and complements the authenticated <see cref="ChaCha20Poly1305"/> and <see cref="AESGCM"/>
/// implementations for cases where authentication is not needed. The core is implemented
/// in-place over spans, operating on stack-allocated state only.
/// </para>
/// <para>
/// <b>Buffer Format:</b><br/>
/// Encrypted data uses the format <c>[nonce][ciphertext]</c>, where:
/// <list type="bullet">
/// <item><b>nonce</b>: Randomly generated per operation (12 bytes), required for decryption.</item>
/// <item><b>ciphertext</b>: The encrypted payload (same length as the plaintext).</item>
/// </list>
/// </para>
/// <para>
/// <b>Key Management:</b><br/>
/// The supplied high-entropy key is expanded to 256-bit key material using HKDF-SHA256.
/// Changing the key via <see cref="ChangeKey(string)"/> clears the previous key material before replacing it.
/// </para>
/// <para>
/// <b>Exceptions:</b>
/// <list type="bullet">
/// <item><see cref="ArgumentException"/>: Thrown for invalid or empty keys.</item>
/// <item><see cref="ObjectDisposedException"/>: Thrown if methods are called after disposal.</item>
/// </list>
/// </para>
/// </summary>
internal sealed class ChaCha20 : IEncryption
{
    private const int NonceSize = 12;   // ChaCha20 standard nonce size
    private const int KeySize = 32;     // 256-bit key material

    private byte[] keyBytes = [];

    private string key = string.Empty;

    private bool disposed;

    public ChaCha20(string key)
    {
        ChangeKey(key);
    }

    /// <summary>
    /// Encrypts the specified data buffer using the ChaCha20 stream cipher and writes the result
    /// directly into the provided destination buffer in the format <c>[nonce][ciphertext]</c>.
    /// </summary>
    /// <param name="source">The plaintext data.</param>
    /// <param name="destination">
    /// The destination buffer; must hold at least <c>source.Length + NonceSize</c> bytes.
    /// </param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <remarks>
    /// A fresh random nonce is generated for every call, so identical plaintexts produce different ciphertexts.
    /// Each call uses an independent keystream, so chunks can be transformed separately.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        int encryptedSize = source.Length + NonceSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, encryptedSize, nameof(destination));

        Span<byte> nonce = destination[..NonceSize];
        Span<byte> ciphertext = destination[NonceSize..encryptedSize];

        RandomNumberGenerator.Fill(nonce);

        ProcessKeyStream(keyBytes, nonce, source, ciphertext);

        return encryptedSize;
    }

    /// <summary>
    /// Decrypts the specified encrypted data buffer using the ChaCha20 stream cipher.
    /// </summary>
    /// <param name="source">The encrypted data in the format <c>[nonce][ciphertext]</c>.</param>
    /// <param name="destination">The output buffer; must fit the decrypted plaintext.</param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <exception cref="ArgumentException">Thrown if the input is too short to contain the nonce.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(source.Length, NonceSize, nameof(source));

        int plaintextLength = source.Length - NonceSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, plaintextLength, nameof(destination));

        ReadOnlySpan<byte> nonce = source[..NonceSize];
        ReadOnlySpan<byte> ciphertext = source[NonceSize..];

        ProcessKeyStream(keyBytes, nonce, ciphertext, destination[..plaintextLength]);

        return plaintextLength;
    }

    /// <summary>
    /// Changes the encryption key used by this provider, clearing the previous key material first.
    /// </summary>
    /// <remarks>
    /// The supplied high-entropy key is expanded to 256-bit key material using HKDF-SHA256.
    /// </remarks>
    public void ChangeKey(string key)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);

        CryptographicOperations.ZeroMemory(keyBytes);
        keyBytes = [];

        this.key = key;
        keyBytes = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            Encoding.UTF8.GetBytes(key),
            KeySize);
    }

    public string GetKey() => key;

    public new EncryptionType GetType() => EncryptionType.ChaCha20;

    // ChaCha20 chunks are independent (each carries its own nonce), so no
    // continuous-stream transform is required.
    public ICryptoTransform? CreateTransform(bool forEncryption) => null;

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            CryptographicOperations.ZeroMemory(keyBytes);
            keyBytes = [];
            key = string.Empty;
        }
    }

    public override string ToString() => $"Encryption:{(int)GetType()},EncryptionKey:{key}";

    /// <summary>
    /// Applies the ChaCha20 keystream (RFC 8439) to <paramref name="input"/>, XOR-ing it into
    /// <paramref name="output"/>. Encryption and decryption are identical operations.
    /// </summary>
    private static void ProcessKeyStream(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Span<uint> state = stackalloc uint[16];
        Span<uint> working = stackalloc uint[16];
        Span<byte> keystream = stackalloc byte[64];

        // Sigma constants ("expand 32-byte k").
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;

        for (int i = 0; i < 8; i++)
        {
            state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        }

        state[12] = 0; // 32-bit block counter, starts at 0.

        for (int i = 0; i < 3; i++)
        {
            state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[(i * 4)..]);
        }

        int offset = 0;
        while (offset < input.Length)
        {
            state.CopyTo(working);

            for (int round = 0; round < 10; round++)
            {
                QuarterRound(working, 0, 4, 8, 12);
                QuarterRound(working, 1, 5, 9, 13);
                QuarterRound(working, 2, 6, 10, 14);
                QuarterRound(working, 3, 7, 11, 15);
                QuarterRound(working, 0, 5, 10, 15);
                QuarterRound(working, 1, 6, 11, 12);
                QuarterRound(working, 2, 7, 8, 13);
                QuarterRound(working, 3, 4, 9, 14);
            }

            int blockLength = Math.Min(64, input.Length - offset);
            for (int i = 0; i < 16; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(keystream[(i * 4)..], working[i] + state[i]);
            }

            for (int i = 0; i < blockLength; i++)
            {
                output[offset + i] = (byte)(input[offset + i] ^ keystream[i]);
            }

            offset += blockLength;
            state[12]++;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound(Span<uint> s, int a, int b, int c, int d)
    {
        s[a] += s[b]; s[d] ^= s[a]; s[d] = RotateLeft(s[d], 16);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = RotateLeft(s[b], 12);
        s[a] += s[b]; s[d] ^= s[a]; s[d] = RotateLeft(s[d], 8);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = RotateLeft(s[b], 7);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint RotateLeft(uint value, int count) => (value << count) | (value >> (32 - count));
}