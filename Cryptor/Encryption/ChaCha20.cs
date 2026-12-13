using Cryptor.Interfaces;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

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
/// Single-buffer payloads use the format <c>[salt][nonce][ciphertext]</c>, where:
/// <list type="bullet">
/// <item><b>salt</b>: Random 16-byte PBKDF2 salt, required for key derivation.</item>
/// <item><b>nonce</b>: Randomly generated per operation (12 bytes), required for decryption.</item>
/// <item><b>ciphertext</b>: The encrypted payload (same length as the plaintext).</item>
/// </list>
/// File/stream payloads use the same <c>[salt][nonce]</c> header once, followed by a
/// continuous keystream over the whole payload (see <see cref="ChaCha20StreamTransform"/>).
/// </para>
/// <para>
/// <b>Key Management:</b><br/>
/// The supplied password is expanded to 256-bit key material using PBKDF2-SHA256
/// (see <see cref="PasswordDerivation"/>) with a random per-operation salt stored
/// in front of the payload. Changing the key via <see cref="ChangeKey(string)"/>
/// replaces the stored password.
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
    private const int SaltSize = PasswordDerivation.SaltSize;

    private string key = string.Empty;

    private bool disposed;

    public ChaCha20(string key)
    {
        ChangeKey(key);
    }

    /// <summary>
    /// Encrypts the specified data buffer using the ChaCha20 stream cipher and writes the result
    /// directly into the provided destination buffer in the format <c>[salt][nonce][ciphertext]</c>.
    /// </summary>
    /// <param name="source">The plaintext data.</param>
    /// <param name="destination">
    /// The destination buffer; must hold at least <c>source.Length + SaltSize + NonceSize</c> bytes.
    /// </param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <remarks>
    /// A fresh random salt and nonce are generated for every call, so identical plaintexts
    /// produce different ciphertexts. Each call uses an independent keystream, so chunks
    /// can be transformed separately.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Apply(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        int encryptedSize = source.Length + SaltSize + NonceSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, encryptedSize, nameof(destination));

        Span<byte> salt = destination[..SaltSize];
        Span<byte> nonce = destination[SaltSize..(SaltSize + NonceSize)];
        Span<byte> ciphertext = destination[(SaltSize + NonceSize)..encryptedSize];

        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        byte[] keyBytes = PasswordDerivation.DeriveKey(key, salt);

        ProcessKeyStream(keyBytes, nonce, source, ciphertext);

        return encryptedSize;
    }

    /// <summary>
    /// Decrypts the specified encrypted data buffer using the ChaCha20 stream cipher.
    /// </summary>
    /// <param name="source">The encrypted data in the format <c>[salt][nonce][ciphertext]</c>.</param>
    /// <param name="destination">The output buffer; must fit the decrypted plaintext.</param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <exception cref="ArgumentException">Thrown if the input is too short to contain the salt and nonce.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Remove(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(source.Length, SaltSize + NonceSize, nameof(source));

        int plaintextLength = source.Length - SaltSize - NonceSize;

        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, plaintextLength, nameof(destination));

        ReadOnlySpan<byte> salt = source[..SaltSize];
        ReadOnlySpan<byte> nonce = source[SaltSize..(SaltSize + NonceSize)];
        ReadOnlySpan<byte> ciphertext = source[(SaltSize + NonceSize)..];

        byte[] keyBytes = PasswordDerivation.DeriveKey(key, salt);

        ProcessKeyStream(keyBytes, nonce, ciphertext, destination[..plaintextLength]);

        return plaintextLength;
    }

    /// <summary>
    /// Changes the encryption password used by this provider.
    /// </summary>
    /// <remarks>
    /// The password is not expanded until used; each operation derives 256-bit key
    /// material with PBKDF2-SHA256 (see <see cref="PasswordDerivation"/>) and a fresh
    /// random salt stored in front of the payload.
    /// </remarks>
    public void ChangeKey(string key)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);

        this.key = key;
    }

    public string GetKey() => key;

    public new EncryptionType GetType() => EncryptionType.ChaCha20;

    public ICryptoTransform CreateTransform(bool forEncryption) =>
        new ChaCha20StreamTransform(key, forEncryption);

    public void Dispose()
    {
        if (!disposed)
        {
            disposed = true;
            key = string.Empty;
        }
    }

    public override string ToString() => $"Encryption:{(int)GetType()},EncryptionKey:{key}";

    /// <summary>
    /// Applies a fresh ChaCha20 keystream (RFC 8439) to <paramref name="input"/>, XOR-ing it into
    /// <paramref name="output"/>. Encryption and decryption are identical operations.
    /// </summary>
    private static void ProcessKeyStream(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> input,
        Span<byte> output)
        => new ChaCha20Keystream(key, nonce).Process(input, output);
}

/// <summary>
/// A continuous ChaCha20 keystream (RFC 8439) that carries its block-counter state across calls,
/// so an arbitrary byte stream can be transformed in any chunk sizes while the
/// keystream stays aligned with the payload.
/// </summary>
internal sealed class ChaCha20Keystream
{
    private readonly uint[] _state = new uint[16];
    private int _blockOffset; // position (0-63) within the current keystream block

    public ChaCha20Keystream(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        // Sigma constants ("expand 32-byte k").
        _state[0] = 0x61707865;
        _state[1] = 0x3320646e;
        _state[2] = 0x79622d32;
        _state[3] = 0x6b206574;

        for (int i = 0; i < 8; i++)
        {
            _state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        }

        _state[12] = 0; // 32-bit block counter, starts at 0.

        for (int i = 0; i < 3; i++)
        {
            _state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[(i * 4)..]);
        }
    }

    public void Process(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<uint> working = stackalloc uint[16];
        Span<byte> keystream = stackalloc byte[64];

        int offset = 0;
        bool blockGenerated = false;
        while (offset < input.Length)
        {
            // The keystream buffer is call-local, so the current block must be
            // (re)generated whenever it is not available yet - including when
            // this call starts mid-block, carried over from a previous call.
            if (!blockGenerated)
            {
                _state.AsSpan().CopyTo(working);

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

                for (int i = 0; i < 16; i++)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(keystream[(i * 4)..], working[i] + _state[i]);
                }
            }

            int blockLength = Math.Min(64 - _blockOffset, input.Length - offset);
            for (int i = 0; i < blockLength; i++)
            {
                output[offset + i] = (byte)(input[offset + i] ^ keystream[_blockOffset + i]);
            }

            _blockOffset += blockLength;
            if (_blockOffset == 64)
            {
                _blockOffset = 0;
                IncrementCounter();
                blockGenerated = false;
            }

            offset += blockLength;
        }
    }

    private void IncrementCounter()
    {
        // 128-bit counter: increment the 32-bit block counter with carry.
        for (int i = 12; i < 16; i++)
        {
            _state[i]++;
            if (_state[i] != 0)
            {
                break;
            }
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

/// <summary>
/// A continuous-stream ChaCha20 transform for arbitrary-length payloads. Unlike the
/// per-call chunk format, a stream carries a single <c>[salt][nonce]</c> header and
/// then one uninterrupted keystream whose block counter continues across blocks, so
/// file round-trips do not depend on chunk boundaries. ChaCha20 has no authentication
/// tag, so this transform deliberately does not reuse <see cref="AeadStreamTransform"/>.
/// </summary>
internal sealed class ChaCha20StreamTransform : ICryptoTransform
{
    private const int NonceSize = 12;   // ChaCha20 standard nonce size
    private const int HeaderSize = PasswordDerivation.SaltSize + NonceSize;

    private readonly string _password;
    private readonly bool _forEncryption;
    private readonly byte[]? _header;   // encryption only: salt + nonce

    private ChaCha20Keystream? _keystream;      // encryption: built in ctor; decryption: after header
    private bool _headerWritten;        // encryption only
    private bool _headerRead;           // decryption only
    private bool _finalized;
    private byte[] _pending = [];
    private int _pendingLength;

    public ChaCha20StreamTransform(string password, bool forEncryption)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        _password = password;
        _forEncryption = forEncryption;

        if (forEncryption)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(PasswordDerivation.SaltSize);
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);

            _header = new byte[HeaderSize];
            salt.CopyTo(_header, 0);
            nonce.CopyTo(_header, PasswordDerivation.SaltSize);

            _keystream = new ChaCha20Keystream(PasswordDerivation.DeriveKey(password, salt), nonce);
        }
    }

    public bool CanTransformMultipleBlocks => true;

    public bool CanReuseTransform => false;

    // These values are only hints for CryptoStream buffer sizing; the transform
    // tolerates arbitrary chunk sizes.
    public int InputBlockSize => 65_536;

    public int OutputBlockSize => _forEncryption ? 65_536 + HeaderSize : 65_536;

    public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
    {
        byte[] output = TransformBlock(inputBuffer, inputOffset, inputCount);
        output.CopyTo(outputBuffer.AsSpan(outputOffset));
        return output.Length;
    }

    public byte[] TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        if (inputCount <= 0)
        {
            return [];
        }

        if (_forEncryption)
        {
            byte[] output = new byte[inputCount];
            _keystream!.Process(inputBuffer.AsSpan(inputOffset, inputCount), output);
            return PrependHeader(output);
        }

        Append(inputBuffer, inputOffset, inputCount);
        return ProcessPending();
    }

    public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        if (_finalized)
        {
            return [];
        }

        _finalized = true;

        if (_forEncryption)
        {
            byte[] output = new byte[Math.Max(inputCount, 0)];
            if (inputCount > 0)
            {
                _keystream!.Process(inputBuffer.AsSpan(inputOffset, inputCount), output);
            }

            return PrependHeader(output);
        }

        if (inputCount > 0)
        {
            Append(inputBuffer, inputOffset, inputCount);
        }

        if (!_headerRead)
        {
            if (_pendingLength < HeaderSize)
            {
                throw new CryptographicException("Truncated or corrupted stream: missing ChaCha20 salt/nonce header.");
            }

            ReadHeader();
        }

        byte[] remainder = new byte[_pendingLength];
        if (_pendingLength > 0)
        {
            _keystream!.Process(_pending.AsSpan(0, _pendingLength), remainder);
        }

        _pendingLength = 0;
        return remainder;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_pending);
        _pending = [];
    }

    private byte[] ProcessPending()
    {
        if (!_headerRead)
        {
            if (_pendingLength < HeaderSize)
            {
                return [];
            }

            ReadHeader();
        }

        byte[] output = new byte[_pendingLength];
        if (_pendingLength > 0)
        {
            _keystream!.Process(_pending.AsSpan(0, _pendingLength), output);
        }

        _pendingLength = 0;
        return output;
    }

    private byte[] PrependHeader(byte[] output)
    {
        if (_headerWritten)
        {
            return output;
        }

        _headerWritten = true;

        if (output.Length == 0)
        {
            return (byte[])_header!.Clone();
        }

        byte[] combined = new byte[_header!.Length + output.Length];
        _header.CopyTo(combined, 0);
        output.CopyTo(combined, _header.Length);
        return combined;
    }

    private void ReadHeader()
    {
        ReadOnlySpan<byte> salt = _pending.AsSpan(0, PasswordDerivation.SaltSize);
        ReadOnlySpan<byte> nonce = _pending.AsSpan(PasswordDerivation.SaltSize, NonceSize);

        byte[] keyBytes = PasswordDerivation.DeriveKey(_password, salt);
        _keystream = new ChaCha20Keystream(keyBytes, nonce);

        int remaining = _pendingLength - HeaderSize;
        Array.Copy(_pending, HeaderSize, _pending, 0, remaining);
        _pendingLength = remaining;

        _headerRead = true;
    }

    private void Append(byte[] input, int offset, int count)
    {
        if (_pendingLength + count > _pending.Length)
        {
            Array.Resize(ref _pending, Math.Max(_pending.Length * 2, _pendingLength + count));
        }

        Array.Copy(input, offset, _pending, _pendingLength, count);
        _pendingLength += count;
    }
}