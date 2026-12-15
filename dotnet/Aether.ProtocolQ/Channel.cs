using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Aether.ProtocolQ;

public enum Layout { V1 = 1, V2 }
public enum Suite { V1 = 1, Cnsa2 }
public enum Refusal { Input, Storage, Provider }

public sealed class DeliveryRefused(Refusal reason) : Exception($"Protocol-Q refused delivery ({reason})")
{
    public Refusal Reason { get; } = reason;
}

public sealed class Peer
{
    internal string Path { get; }
    internal byte[] Pin { get; }

    public Peer(string certificate, string sha256)
    {
        if (string.IsNullOrWhiteSpace(certificate) || sha256 is not { Length: 64 } ||
            !sha256.All(Uri.IsHexDigit))
            throw new DeliveryRefused(Refusal.Input);
        Path = certificate;
        Pin = Convert.FromHexString(sha256);
    }
}

public sealed class Channel
{
    internal const int Limit = 16 * 1024 * 1024;
    private readonly Peer sender, recipient;
    private readonly bool v2;

    public Channel(Peer sender, Peer recipient, Layout layout)
    {
        Require(sender is not null && recipient is not null && Enum.IsDefined(layout));
        this.sender = sender!;
        this.recipient = recipient!;
        v2 = layout == Layout.V2;
    }

    public byte[] SealBytes(byte[] data, string signingKey, Suite suite = Suite.V1, byte[]? psk = null)
        => Guard(() => Deliver(true, data, signingKey, suite, psk).Payload);

    public byte[] OpenBytes(byte[] envelope, string recipientKey, Suite? minSuite = null, byte[]? psk = null)
        => Guard(() =>
        {
            // ASN.1 readers retain slices. Verify and decrypt the same private snapshot.
            Require(envelope is { Length: <= Limit });
            return Deliver(false, (byte[])envelope.Clone(), recipientKey, minSuite, psk).Payload;
        });

    public Suite SealFile(string source, string output, string signingKey, Suite suite = Suite.V1, byte[]? psk = null)
        => Guard(() => FileDelivery(true, source, output, signingKey, suite, psk));

    public Suite OpenFile(string source, string output, string recipientKey, Suite? minSuite = null, byte[]? psk = null)
        => Guard(() => FileDelivery(false, source, output, recipientKey, minSuite, psk));

    private Suite FileDelivery(bool seal, string source, string output, string key, Suite? suite, byte[]? psk)
    {
        var result = Deliver(seal, Read(source, Limit), key, suite, psk);
        Publish(output, result.Payload);
        return result.Suite;
    }

    private (byte[] Payload, Suite Suite) Deliver(bool seal, byte[] data, string key, Suite? choice, byte[]? psk)
    {
        Require(data is { Length: <= Limit } && (choice is null || Enum.IsDefined(choice.Value)));
        Require(psk is null || (v2 && psk.Length is >= 32 and <= 1024));
        if (seal && v2) Require(data.Length <= Limit - 8192 - (psk is null ? 0 : 60));
        if (!MLDsa.IsSupported || !MLKem.IsSupported || !AesGcm.IsSupported)
            throw new DeliveryRefused(Refusal.Provider);
        using var signer = Leaf(sender);
        using var receiver = Leaf(recipient);
        var suite = Cms.Identify(signer, receiver);
        if (suite == Suite.V1 && !Shake256.IsSupported) throw new DeliveryRefused(Refusal.Provider);
        Require(seal ? choice == suite : choice is null || suite >= choice);
        var cms = new Cms(signer, receiver, suite, v2);
        if (seal)
        {
            var wire = cms.Seal(v2 ? Frame(data, psk) : data, key);
            Require(wire.Length <= Limit);
            return (wire, suite);
        }
        var clear = cms.Open(data, key);
        return (v2 ? Unframe(clear, psk) : clear, suite);
    }

    private byte[] Header(bool layered) =>
        [.. "PQFILE\0"u8, (byte)(layered ? 3 : 2), 1, 32, .. sender.Pin, 2, 32, .. recipient.Pin];

    private byte[] Frame(byte[] data, byte[]? psk)
    {
        byte[] body = psk is null ? data : Layer(data, psk, true);
        byte[] result = [.. Header(psk is not null), 0, 0, 0, 0, .. body];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(result.AsSpan(76), body.Length);
        return result;
    }

    private byte[] Unframe(byte[] data, byte[]? psk)
    {
        Require(data.Length is >= 80 and <= Limit - 8192 + 80 &&
                CryptographicOperations.FixedTimeEquals(data.AsSpan(0, 76), Header(psk is not null)) &&
                System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(76)) == data.Length - 80);
        return psk is null ? data[80..] : Layer(data[80..], psk, false);
    }

    private byte[] Layer(byte[] data, byte[] psk, bool seal)
    {
        Require(seal || data.Length >= 60);
        byte[] info = [.. "protocol-q pre-shared key layer v1\0"u8, .. sender.Pin, .. recipient.Pin];
        byte[] salt = seal ? RandomNumberGenerator.GetBytes(32) : data[..32];
        byte[] nonce = seal ? RandomNumberGenerator.GetBytes(12) : data[32..44];
        byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA256, psk, 32, salt, info);
        try
        {
            using var aes = new AesGcm(key, 16);
            if (seal)
            {
                byte[] cipher = new byte[data.Length], tag = new byte[16];
                aes.Encrypt(nonce, data, cipher, tag, info);
                return [.. salt, .. nonce, .. cipher, .. tag];
            }
            byte[] clear = new byte[data.Length - 60];
            aes.Decrypt(nonce, data.AsSpan(44, clear.Length), data.AsSpan(data.Length - 16), clear, info);
            return clear;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static void Require(bool valid)
    {
        if (!valid) throw new DeliveryRefused(Refusal.Input);
    }

    private static T Guard<T>(Func<T> work)
    {
        try { return work(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { throw new DeliveryRefused(Refusal.Storage); }
        catch (NotSupportedException) { throw new DeliveryRefused(Refusal.Provider); }
        catch (Exception e) when (e is ArgumentException or FormatException or AsnContentException
                                  or CryptographicException or OverflowException or InvalidOperationException)
        { throw new DeliveryRefused(Refusal.Input); }
    }

    private static byte[] Read(string path, int limit)
    {
        using var input = File.OpenRead(path);
        long length = input.Length;
        Require(length <= limit);
        byte[] data = new byte[(int)length];
        input.ReadExactly(data);
        Require(input.ReadByte() == -1);
        return data;
    }

    internal static byte[] Pem(string path, string label)
    {
        byte[] raw = Read(path, 65536);
        try
        {
            ReadOnlySpan<byte> pem = ((ReadOnlySpan<byte>)raw).Trim(" \t\r\n"u8);
            var fields = PemEncoding.FindUtf8(pem);
            Require(pem[fields.Location].Length == pem.Length && pem[fields.Label].SequenceEqual(System.Text.Encoding.ASCII.GetBytes(label)));
            var result = new byte[fields.DecodedDataLength];
            Require(System.Buffers.Text.Base64.DecodeFromUtf8(pem[fields.Base64Data], result, out _, out int n)
                    == System.Buffers.OperationStatus.Done && n == result.Length);
            var der = new AsnReader(result, AsnEncodingRules.DER);
            der.ReadSequence();
            der.ThrowIfNotEmpty();
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }

    private static X509Certificate2 Leaf(Peer peer)
    {
        byte[] der = Pem(peer.Path, "CERTIFICATE");
        Require(CryptographicOperations.FixedTimeEquals(SHA256.HashData(der), peer.Pin));
        return X509CertificateLoader.LoadCertificate(der);
    }

    [DllImport("libc", EntryPoint = "link", CharSet = CharSet.Ansi)]
    private static extern int Link(string from, string to);

    private static void Publish(string output, byte[] data)
    {
        string target = Path.GetFullPath(output);
        string stage = Path.Combine(Path.GetDirectoryName(target)!, Path.GetRandomFileName());
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write,
                                             Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        bool created = false;
        try
        {
            using (var stream = new FileStream(stage, options))
            {
                created = true;
                stream.Write(data);
                stream.Flush(true);
            }
            if (OperatingSystem.IsWindows())
            {
                File.Move(stage, target, overwrite: false);
                created = false;
            }
            else if (Link(stage, target) != 0) throw new DeliveryRefused(Refusal.Storage);
        }
        finally
        {
            if (created)
            {
                try { File.Delete(stage); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }
}
