using System.Buffers;
using System.Security.Cryptography;

namespace Cryptor.Encryption;

/// <summary>
/// Bridges span-based encryption APIs onto <see cref="ICryptoTransform"/>, which only
/// accepts array buffers. Uses pooled arrays so no persistent heap allocations occur.
/// </summary>
internal static class SpanCryptoTransform
{
    /// <summary>
    /// Transforms <paramref name="source"/> into <paramref name="destination"/> using
    /// <paramref name="transform"/>, copying through pooled arrays.
    /// </summary>
    /// <param name="transform">The cryptographic transform to apply.</param>
    /// <param name="source">The input bytes.</param>
    /// <param name="destination">
    /// The output buffer; must provide at least <c>source.Length + extraCapacity</c> bytes of capacity.
    /// </param>
    /// <param name="extraCapacity">
    /// The maximum number of additional bytes the transform may produce (block size or padding overhead).
    /// </param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    public static int Transform(ICryptoTransform transform, ReadOnlySpan<byte> source, Span<byte> destination, int extraCapacity)
    {
        int inputLength = source.Length;
        int outputLength = inputLength + extraCapacity;

        byte[] input = ArrayPool<byte>.Shared.Rent(Math.Max(inputLength, 1));
        byte[] output = ArrayPool<byte>.Shared.Rent(Math.Max(outputLength, 1));

        try
        {
            source.CopyTo(input);

            // ICryptoTransform.TransformBlock only accepts block-sized increments,
            // so process whole blocks and let the remainder go through the final block.
            int blockSize = transform.InputBlockSize;
            int written = 0;
            int offset = 0;

            while (inputLength - offset >= blockSize)
            {
                written += transform.TransformBlock(input, offset, blockSize, output, written);
                offset += blockSize;
            }

            byte[] finalBlock = transform.TransformFinalBlock(input, offset, inputLength - offset);

            output.AsSpan(0, written).CopyTo(destination);

            if (finalBlock.Length > 0)
            {
                finalBlock.CopyTo(destination[written..]);
            }

            return written + finalBlock.Length;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
            ArrayPool<byte>.Shared.Return(input);
            ArrayPool<byte>.Shared.Return(output);
        }
    }
}