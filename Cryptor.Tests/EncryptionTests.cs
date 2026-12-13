using System.IO;
using System.Text;
using Cryptor.Encryption;
using Cryptor.Interfaces;
using Cryptor.Services;
using Cryptor.Utilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Cryptor.Tests;

[TestClass]
public sealed class EncryptionTests
{
    private const string Key = "test-password-123";

    [TestMethod]
    [DataRow(EncryptionType.AES)]
    [DataRow(EncryptionType.TripleDES)]
    [DataRow(EncryptionType.XOR)]
    [DataRow(EncryptionType.AESGCM)]
    [DataRow(EncryptionType.ChaCha20Poly1305)]
    [DataRow(EncryptionType.AesCcm)]
    [DataRow(EncryptionType.ChaCha20)]
    public void Roundtrip_RestoresOriginalBytes(EncryptionType encryptionType)
    {
        byte[] plaintext = Encoding.UTF8.GetBytes("The quick brown fox jumps over the lazy dog. 0123456789");

        using IEncryption encryption = EncryptionFactory.Create(encryptionType, Key);

        byte[] ciphertext = new byte[plaintext.Length + 64];
        int written = encryption.Apply(plaintext, ciphertext);
        Assert.IsTrue(written >= plaintext.Length, "Ciphertext should be at least as large as the plaintext.");

        byte[] decrypted = new byte[ciphertext.Length];
        int read = encryption.Remove(ciphertext.AsSpan(0, written), decrypted);

        CollectionAssert.AreEqual(plaintext.ToArray(), decrypted.AsSpan(0, read).ToArray());
    }

    [TestMethod]
    [DataRow(EncryptionType.AES)]
    [DataRow(EncryptionType.TripleDES)]
    [DataRow(EncryptionType.XOR)]
    [DataRow(EncryptionType.AESGCM)]
    [DataRow(EncryptionType.ChaCha20Poly1305)]
    [DataRow(EncryptionType.AesCcm)]
    [DataRow(EncryptionType.ChaCha20)]
    public void ChangeKey_RotatesKeyMaterial(EncryptionType encryptionType)
    {
        byte[] plaintext = Encoding.UTF8.GetBytes("rotate me");

        using IEncryption encryption = EncryptionFactory.Create(encryptionType, Key);
        encryption.ChangeKey("second-password-456");

        byte[] ciphertext = new byte[plaintext.Length + 64];
        int written = encryption.Apply(plaintext, ciphertext);

        using IEncryption wrongKey = EncryptionFactory.Create(encryptionType, "third-password-789");
        byte[] destination = new byte[ciphertext.Length];
        bool failedWithWrongKey = false;
        try
        {
            wrongKey.Remove(ciphertext.AsSpan(0, written), destination);
        }
        catch (Exception)
        {
            failedWithWrongKey = true;
        }

        Assert.IsTrue(failedWithWrongKey || !destination.AsSpan(0, plaintext.Length).SequenceEqual(plaintext),
            "Decrypting with the wrong key must not restore the original plaintext.");
    }

    [TestMethod]
    public void SHA256_ProducesKnownHash()
    {
        using IEncryption sha256 = new Cryptor.Encryption.SHA256();
        byte[] source = Encoding.UTF8.GetBytes("abc");
        byte[] destination = new byte[32];

        int written = sha256.Apply(source, destination);

        // Known SHA-256 digest of "abc".
        string expected = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        Assert.AreEqual(expected, Convert.ToHexString(destination.AsSpan(0, written)));
    }

    [TestMethod]
    public void SimdUtilities_XorBlock_MatchesScalarXor()
    {
        const int size = 4096;
        byte[] source = new byte[size];
        byte[] keyBytes = new byte[32];
        byte[] destination = new byte[size];
        byte[] expected = new byte[size];

        Random random = Random.Shared;
        random.NextBytes(source);
        random.NextBytes(keyBytes);

        SimdUtilities.XorBlock(source, destination, keyBytes);

        for (int i = 0; i < size; i++)
        {
            expected[i] = (byte)(source[i] ^ keyBytes[i % keyBytes.Length]);
        }

        CollectionAssert.AreEqual(expected, destination);
    }
}

[TestClass]
public sealed class FileProcessorTests
{
    [TestMethod]
    [DataRow(EncryptionType.AES)]
    [DataRow(EncryptionType.AESGCM)]
    [DataRow(EncryptionType.ChaCha20Poly1305)]
    [DataRow(EncryptionType.AesCcm)]
    [DataRow(EncryptionType.XOR)]
    public async Task EncryptDecryptFile_RoundtripsContent(EncryptionType encryptionType)
    {
        string directory = Path.Combine(Path.GetTempPath(), "cryptor-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);

        try
        {
            string sourcePath = Path.Combine(directory, "payload.bin");
            byte[] content = new byte[200_000];
            Random.Shared.NextBytes(content);
            await File.WriteAllBytesAsync(sourcePath, content);

            FileProcessor processor = new();
            await processor.EncryptFileAsync(
                sourcePath, encryptionType, "file-key", replaceOriginal: false,
                bufferSize: 4096, progress: null, cancellationToken: default);

            string encryptedPath = Path.Combine(directory, "payload.bin.encrypted");
            Assert.IsTrue(File.Exists(encryptedPath));

            EncryptionType headerType = await FileProcessor.ReadHeaderTypeAsync(encryptedPath);
            Assert.AreEqual(encryptionType, headerType);

            await processor.DecryptFileAsync(
                encryptedPath, "file-key", replaceOriginal: false,
                bufferSize: 4096, progress: null, cancellationToken: default);

            string decryptedPath = Path.Combine(directory, "payload.bin.encrypted.decrypted");
            Assert.IsTrue(File.Exists(decryptedPath));

            byte[] roundtripped = await File.ReadAllBytesAsync(decryptedPath);
            CollectionAssert.AreEqual(content, roundtripped);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task EncryptDecryptFile_ChaCha20PerChunkNonces_RoundtripsContent(bool replaceOriginal)
    {
        // ChaCha20 carries an independent random nonce per transformed chunk
        // (no continuous-stream transform), so files are exercised with a
        // buffer size that does not divide the payload evenly.
        string directory = Path.Combine(Path.GetTempPath(), "cryptor-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);

        try
        {
            string sourcePath = Path.Combine(directory, "payload.bin");
            byte[] content = new byte[200_000];
            Random.Shared.NextBytes(content);
            await File.WriteAllBytesAsync(sourcePath, content);

            FileProcessor processor = new();
            await processor.EncryptFileAsync(
                sourcePath, EncryptionType.ChaCha20, "file-key", replaceOriginal: replaceOriginal,
                bufferSize: 4096, progress: null, cancellationToken: default);

            string encryptedPath = Path.Combine(directory, replaceOriginal ? "payload.bin" : "payload.bin.encrypted");
            Assert.IsTrue(File.Exists(encryptedPath));

            EncryptionType headerType = await FileProcessor.ReadHeaderTypeAsync(encryptedPath);
            Assert.AreEqual(EncryptionType.ChaCha20, headerType);

            await processor.DecryptFileAsync(
                encryptedPath, "file-key", replaceOriginal: false,
                bufferSize: 4096, progress: null, cancellationToken: default);

            string decryptedPath = Path.Combine(directory, replaceOriginal ? "payload.bin.decrypted" : "payload.bin.encrypted.decrypted");
            Assert.IsTrue(File.Exists(decryptedPath));

            byte[] roundtripped = await File.ReadAllBytesAsync(decryptedPath);
            CollectionAssert.AreEqual(content, roundtripped);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public async Task EncryptFile_WrongKey_ProducesUnreadableOutput()
    {
        string directory = Path.Combine(Path.GetTempPath(), "cryptor-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);

        try
        {
            string sourcePath = Path.Combine(directory, "secret.txt");
            await File.WriteAllTextAsync(sourcePath, "top secret");

            FileProcessor processor = new();
            await processor.EncryptFileAsync(
                sourcePath, EncryptionType.AESGCM, "right-key", replaceOriginal: false,
                bufferSize: 65_536, progress: null, cancellationToken: default);

            string encryptedPath = Path.Combine(directory, "secret.txt.encrypted");

            bool threw = false;
            try
            {
                await processor.DecryptFileAsync(
                    encryptedPath, "wrong-key", replaceOriginal: false,
                    bufferSize: 65_536, progress: null, cancellationToken: default);
            }
            catch (Exception)
            {
                threw = true;
            }

            Assert.IsTrue(threw, "Decrypting with the wrong key should fail.");
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
