using System.Buffers;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Cryptor.Encryption;
using Cryptor.Interfaces;

namespace Cryptor.Services;

/// <summary>
/// Streams file encryption and decryption using pooled memory buffers and spans,
/// so large files are processed without per-chunk heap allocations.
/// </summary>
/// <remarks>
/// Encrypted files keep the legacy layout: an ASCII header line
/// <c>{(int)EncryptionType}\n</c> followed by per-chunk transformed content,
/// which remains readable by the legacy application and vice versa.
/// </remarks>
internal sealed class FileProcessor
{
    /// <summary>
    /// The default transform buffer size in bytes.
    /// </summary>
    public const int DefaultBufferSize = 65_536;

    /// <summary>
    /// Extra padding headroom requested for transformed chunks (max CBC padding headroom).
    /// </summary>
    private const int PaddingHeadroom = 32;

    private const string EncryptionSuffix = ".encrypted";
    private const string DecryptionSuffix = ".decrypted";

    public async Task EncryptFileAsync(
        string sourcePath,
        EncryptionType encryptionType,
        string key,
        bool replaceOriginal,
        int bufferSize,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sourcePath);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferSize);

        using IEncryption encryption = EncryptionFactory.Create(encryptionType, key);
        string outputPath = replaceOriginal ? sourcePath : sourcePath + EncryptionSuffix;
        string temporaryPath = CreateTemporaryPath(sourcePath);
        byte[] header = BuildHeader(encryptionType);

        try
        {
            await using (var source = OpenSource(sourcePath, bufferSize))
            {
                await using (var destination = OpenDestination(temporaryPath))
                {
                    await destination.WriteAsync(header, cancellationToken);

                    await TransformFileAsync(
                        source, destination, encryption, encrypting: true,
                        chunkSize: bufferSize, progress, source.Length, cancellationToken);
                }
            }

            // Commit the finished output only after transformation and authentication succeeded.
            File.Move(temporaryPath, outputPath, overwrite: true);
        }
        catch
        {
            // Clean up only the operation-owned temporary file; any existing output stays untouched.
            TryDelete(temporaryPath);
            throw;
        }
    }

    public async Task DecryptFileAsync(
        string sourcePath,
        string key,
        bool replaceOriginal,
        int bufferSize,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sourcePath);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferSize);

        EncryptionType encryptionType = await ReadHeaderTypeAsync(sourcePath, cancellationToken);
        using IEncryption encryption = EncryptionFactory.Create(encryptionType, key);
        string outputPath = replaceOriginal ? sourcePath : sourcePath + DecryptionSuffix;
        string temporaryPath = CreateTemporaryPath(sourcePath);

        long contentOffset = await GetContentOffsetAsync(sourcePath, cancellationToken);

        try
        {
            await using (var source = OpenSource(sourcePath, bufferSize))
            {
                await using (var destination = OpenDestination(temporaryPath))
                {
                    source.Seek(contentOffset, SeekOrigin.Begin);

                    await TransformFileAsync(
                        source, destination, encryption, encrypting: false,
                        chunkSize: bufferSize, progress, Math.Max(source.Length - contentOffset, 1), cancellationToken);
                }
            }

            // Commit the finished output only after transformation and authentication succeeded.
            File.Move(temporaryPath, outputPath, overwrite: true);
        }
        catch
        {
            // Clean up only the operation-owned temporary file; any existing output stays untouched.
            TryDelete(temporaryPath);
            throw;
        }
    }

    /// <summary>
    /// Reads the ASCII header line <c>{(int)EncryptionType}\n</c> from an encrypted file.
    /// </summary>
    public static async Task<EncryptionType> ReadHeaderTypeAsync(string filePath, CancellationToken cancellationToken = default)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 4096,
            useAsync: true);

        using var buffer = new MemoryStream();
        int byteValue;

        while ((byteValue = await ReadByteAsync(stream, cancellationToken)) is >= 0 and not (int)'\n')
        {
            buffer.WriteByte((byte)byteValue);

            if (buffer.Length > 32)
            {
                throw new InvalidDataException("The encrypted file header is malformed.");
            }
        }

        if (byteValue < 0)
        {
            throw new InvalidDataException("The encrypted file header is missing.");
        }

        string headerText = Encoding.ASCII.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);

        if (!int.TryParse(headerText, out int numericType) || !Enum.IsDefined(typeof(EncryptionType), numericType))
        {
            throw new InvalidDataException($"The encrypted file header '{headerText}' is not recognized.");
        }

        return (EncryptionType)numericType;
    }

    private static byte[] BuildHeader(EncryptionType encryptionType) =>
        Encoding.ASCII.GetBytes($"{(int)encryptionType}\n");

    private static async Task<long> GetContentOffsetAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 4096,
            useAsync: true);

        long offset = 0;
        int byteValue;

        while ((byteValue = await ReadByteAsync(stream, cancellationToken)) is >= 0 and not (int)'\n')
        {
            offset++;

            if (offset > 32)
            {
                throw new InvalidDataException("The encrypted file header is malformed.");
            }
        }

        if (byteValue < 0)
        {
            throw new InvalidDataException("The encrypted file header is missing.");
        }

        return offset + 1;
    }

    private static async ValueTask<int> ReadByteAsync(FileStream stream, CancellationToken cancellationToken)
    {
        byte[] byteBuffer = new byte[1];

        int read = await stream.ReadAsync(byteBuffer, 0, 1, cancellationToken).ConfigureAwait(false);

        return read == 0 ? -1 : byteBuffer[0];
    }

    private static FileStream OpenSource(string path, int bufferSize) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize, useAsync: true);

    private static FileStream OpenDestination(string path) =>
        new(path, FileMode.Create, FileAccess.Write, FileShare.None, 4096, useAsync: true);

    /// <summary>
    /// Creates an operation-owned temporary path next to <paramref name="sourcePath"/>.
    /// The GUID suffix keeps concurrent operations on the same source from colliding.
    /// </summary>
    private static string CreateTemporaryPath(string sourcePath) =>
        sourcePath + "." + Guid.NewGuid().ToString("N") + ".tmp";

    /// <summary>
    /// Streams <paramref name="source"/> through the selected transform into
    /// <paramref name="destination"/>. When the algorithm provides a continuous-stream
    /// transform (block ciphers, AES-GCM framing), a single <see cref="CryptoStream"/>
    /// is used so the ciphertext layout matches the legacy <c>CryptoStream</c> format;
    /// otherwise each chunk is transformed independently.
    /// </summary>
    private static async Task TransformFileAsync(
        Stream source,
        Stream destination,
        IEncryption encryption,
        bool encrypting,
        int chunkSize,
        IProgress<double>? progress,
        long totalBytes,
        CancellationToken cancellationToken)
    {
        ICryptoTransform? transform = encryption.CreateTransform(encrypting);

        if (transform is not null)
        {
            // CryptoStream does not dispose the transform it is given, so own it here.
            // Declared before the CryptoStream so disposal order is stream first, then transform.
            using ICryptoTransform ownedTransform = transform;

            // Continuous-stream path: one CryptoStream keeps CBC/GCM framing intact
            // across chunk boundaries, matching the legacy single-stream layout.
            await using var cryptoStream = encrypting
                ? new CryptoStream(destination, transform, CryptoStreamMode.Write)
                : new CryptoStream(source, transform, CryptoStreamMode.Read);

            byte[] buffer = ArrayPool<byte>.Shared.Rent(chunkSize);
            long processedBytes = 0;

            try
            {
                if (encrypting)
                {
                    while (true)
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        int bytesRead = await source.ReadAsync(buffer.AsMemory(0, chunkSize), cancellationToken);
                        if (bytesRead == 0)
                        {
                            break;
                        }

                        await cryptoStream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken);

                        processedBytes += bytesRead;
                        ReportProgress(progress, processedBytes, totalBytes);
                    }

                    await cryptoStream.FlushFinalBlockAsync(cancellationToken);
                }
                else
                {
                    while (true)
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        int bytesRead = await cryptoStream.ReadAsync(buffer.AsMemory(0, chunkSize), cancellationToken);
                        if (bytesRead == 0)
                        {
                            break;
                        }

                        await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken);

                        processedBytes += bytesRead;
                        ReportProgress(progress, processedBytes, totalBytes);
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }

            return;
        }

        byte[] sourceBuffer = ArrayPool<byte>.Shared.Rent(chunkSize);
        byte[] transformBuffer = ArrayPool<byte>.Shared.Rent(chunkSize + PaddingHeadroom);
        long processed = 0;

        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                int bytesRead = await source.ReadAsync(sourceBuffer.AsMemory(0, chunkSize), cancellationToken);
                if (bytesRead == 0)
                {
                    break;
                }

                int bytesWritten = encrypting
                    ? encryption.Apply(sourceBuffer.AsSpan(0, bytesRead), transformBuffer.AsSpan(0, transformBuffer.Length))
                    : encryption.Remove(sourceBuffer.AsSpan(0, bytesRead), transformBuffer.AsSpan(0, transformBuffer.Length));

                await destination.WriteAsync(transformBuffer.AsMemory(0, bytesWritten), cancellationToken);

                processed += bytesRead;
                ReportProgress(progress, processed, totalBytes);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(sourceBuffer);
            ArrayPool<byte>.Shared.Return(transformBuffer);
        }
    }

    private static void ReportProgress(IProgress<double>? progress, long processedBytes, long totalBytes)
    {
        if (progress is not null && totalBytes > 0)
        {
            progress.Report(Math.Min(1.0, (double)processedBytes / totalBytes));
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            // Best effort cleanup; the original failure is more important.
        }
    }
}