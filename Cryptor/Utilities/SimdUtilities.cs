using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Cryptor.Utilities;

/// <summary>
/// Provides SIMD-accelerated utilities for high-performance memory operations.
/// </summary>
/// <remarks>
/// These methods use AVX2 or SSE2 instructions when available for fast memory operations.
/// Fallback logic ensures compatibility on systems without SIMD support.
///
/// <para>
/// <b>Performance notes:</b> the vectorized XOR path requires a key of at least one vector
/// width (32 bytes for AVX2, 16 for SSE2); shorter keys use the optimized scalar path, which
/// stays fast because it replaces the per-byte modulo with a simple phase counter.
/// </para>
/// </remarks>
internal static unsafe class SimdUtilities
{
    /// <summary>
    /// Threshold in bytes below which the scalar path is preferred over SIMD setup costs.
    /// </summary>
    private const long SmallSimdThreshold = 256;

    /// <summary>
    /// XORs <paramref name="source"/> into <paramref name="destination"/> using a cyclic key.
    /// </summary>
    /// <param name="source">The input bytes. Must have the same length as <paramref name="destination"/>.</param>
    /// <param name="destination">The output bytes; must already have the required capacity.</param>
    /// <param name="key">The cyclic key bytes; must not be empty.</param>
    /// <exception cref="ArgumentException">Thrown when lengths mismatch or the key is empty.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void XorBlock(ReadOnlySpan<byte> source, Span<byte> destination, ReadOnlySpan<byte> key)
    {
        if (source.Length != destination.Length)
        {
            throw new ArgumentException("The source and destination lengths must match.");
        }

        if (key.IsEmpty)
        {
            throw new ArgumentException("The XOR key cannot be empty.");
        }

        if (source.IsEmpty)
        {
            return;
        }

        if (source.Length <= SmallSimdThreshold)
        {
            XorBlockScalar(source, destination, key);
            return;
        }

        fixed (byte* sourcePtr = source, destinationPtr = destination, keyPtr = key)
        {
            XorBlockSimd(sourcePtr, destinationPtr, keyPtr, key.Length, source.Length);
        }
    }

    /// <summary>
    /// Scalar fallback that avoids the per-byte modulo by tracking the key phase explicitly.
    /// </summary>
    private static void XorBlockScalar(ReadOnlySpan<byte> source, Span<byte> destination, ReadOnlySpan<byte> key)
    {
        int keyLength = key.Length;
        int phase = 0;

        for (int i = 0; i < source.Length; i++)
        {
            destination[i] = (byte)(source[i] ^ key[phase]);

            phase++;
            if (phase == keyLength)
            {
                phase = 0;
            }
        }
    }

    /// <summary>
    /// SIMD-accelerated XOR of <c>length</c> bytes using a cyclic key of <paramref name="keyLength"/> bytes.
    /// </summary>
    private static void XorBlockSimd(byte* source, byte* destination, byte* key, int keyLength, long length)
    {
        long remaining = length;
        int phase = 0;

        if (Avx2.IsSupported && keyLength >= 32)
        {
            const long simdSize = 32;
            const long unroll = 8;
            const long blockSize = simdSize * unroll;
            byte* keyBlock = stackalloc byte[32];

            while (remaining >= blockSize)
            {
                Vector256<byte> sourceVector = Load256(source);
                Vector256<byte> keyVector;

                if (phase + 32 <= keyLength)
                {
                    keyVector = Load256(key + phase);
                }
                else
                {
                    keyVector = LoadWrappedKeyVector(key, keyLength, phase, keyBlock);
                }

                Store256(destination, Avx2.Xor(sourceVector, keyVector));

                source += simdSize;
                destination += simdSize;
                remaining -= simdSize;
                phase = AdvancePhase(phase, simdSize, keyLength);
            }

            while (remaining >= simdSize)
            {
                Vector256<byte> sourceVector = Load256(source);
                Vector256<byte> keyVector = phase + 32 <= keyLength
                    ? Load256(key + phase)
                    : LoadWrappedKeyVector(key, keyLength, phase, keyBlock);

                Store256(destination, Avx2.Xor(sourceVector, keyVector));

                source += simdSize;
                destination += simdSize;
                remaining -= simdSize;
                phase = AdvancePhase(phase, simdSize, keyLength);
            }
        }
        else if (Sse2.IsSupported && keyLength >= 16)
        {
            const long simdSize = 16;
            const long unroll = 8;
            const long blockSize = simdSize * unroll;
            byte* keyBlock = stackalloc byte[16];

            while (remaining >= blockSize)
            {
                Vector128<byte> sourceVector = Sse2.LoadVector128(source);
                Vector128<byte> keyVector;

                if (phase + 16 <= keyLength)
                {
                    keyVector = Sse2.LoadVector128(key + phase);
                }
                else
                {
                    keyVector = LoadWrappedKeyVector128(key, keyLength, phase, keyBlock);
                }

                Store128(destination, Sse2.Xor(sourceVector, keyVector));

                source += simdSize;
                destination += simdSize;
                remaining -= simdSize;
                phase = AdvancePhase(phase, simdSize, keyLength);
            }

            while (remaining >= simdSize)
            {
                Vector128<byte> sourceVector = Sse2.LoadVector128(source);
                Vector128<byte> keyVector = phase + 16 <= keyLength
                    ? Sse2.LoadVector128(key + phase)
                    : LoadWrappedKeyVector128(key, keyLength, phase, keyBlock);

                Store128(destination, Sse2.Xor(sourceVector, keyVector));

                source += simdSize;
                destination += simdSize;
                remaining -= simdSize;
                phase = AdvancePhase(phase, simdSize, keyLength);
            }
        }

        // Scalar tail (and full path on systems without usable SIMD support).
        for (; remaining > 0; remaining--)
        {
            destination[0] = (byte)(source[0] ^ key[phase]);

            source++;
            destination++;
            phase = AdvancePhase(phase, 1, keyLength);
        }
    }

    /// <summary>
    /// Performs an unaligned 256-bit load from <paramref name="pointer"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<byte> Load256(byte* pointer) => Unsafe.ReadUnaligned<Vector256<byte>>(pointer);

    /// <summary>
    /// Performs an unaligned 256-bit store to <paramref name="pointer"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Store256(byte* pointer, Vector256<byte> value) => Unsafe.WriteUnaligned(pointer, value);

    /// <summary>
    /// Performs an unaligned 128-bit load from <paramref name="pointer"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> Load128(byte* pointer) => Unsafe.ReadUnaligned<Vector128<byte>>(pointer);

    /// <summary>
    /// Performs an unaligned 128-bit store to <paramref name="pointer"/>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Store128(byte* pointer, Vector128<byte> value) => Unsafe.WriteUnaligned(pointer, value);

    /// <summary>
    /// Loads a 32-byte key block that wraps around the end of the key without reading past its bounds.
    /// </summary>
    private static Vector256<byte> LoadWrappedKeyVector(byte* key, int keyLength, int phase, byte* keyBlock)
    {
        CopyWrappedKey(key, keyLength, phase, keyBlock, 32);

        return Avx.LoadVector256(keyBlock);
    }

    /// <summary>
    /// Loads a 16-byte key block that wraps around the end of the key without reading past its bounds.
    /// </summary>
    private static Vector128<byte> LoadWrappedKeyVector128(byte* key, int keyLength, int phase, byte* keyBlock)
    {
        CopyWrappedKey(key, keyLength, phase, keyBlock, 16);

        return Sse2.LoadVector128(keyBlock);
    }

    /// <summary>
    /// Copies a <paramref name="vectorSize"/>-byte key block starting at <paramref name="phase"/>,
    /// wrapping around the end of the key without reading past its bounds.
    /// </summary>
    private static void CopyWrappedKey(byte* key, int keyLength, int phase, byte* keyBlock, long vectorSize)
    {
        int tail = keyLength - phase;

        Buffer.MemoryCopy(key + phase, keyBlock, tail, tail);
        Buffer.MemoryCopy(key, keyBlock + tail, vectorSize - tail, vectorSize - tail);
    }

    /// <summary>
    /// Advances the key phase with a single conditional subtraction (the phase never exceeds
    /// one vector width plus the key length, so one subtraction is always sufficient).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int AdvancePhase(int phase, long step, int keyLength)
    {
        phase += (int)step;
        if (phase >= keyLength)
        {
            phase -= keyLength;
        }

        return phase;
    }
}