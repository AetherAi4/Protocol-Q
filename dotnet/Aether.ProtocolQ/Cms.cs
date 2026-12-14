// .NET 10 PQ key encodings are experimental. Keep this opt-in local to CMS.
#pragma warning disable SYSLIB5006
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static Aether.ProtocolQ.Channel;

namespace Aether.ProtocolQ;

// Strict subset emitted by the Python native backend. No embedded certificates,
// detached CMS content, alternate recipients, optional UKM or extra attributes.
internal sealed class Cms(X509Certificate2 signer, X509Certificate2 recipient, Suite suite, bool v2)
{
    private const string Data = "1.2.840.113549.1.7.1", Signed = "1.2.840.113549.1.7.2";
    private const string Auth = "1.2.840.113549.1.9.16.1.23", Ori = "1.2.840.113549.1.9.16.13.3";
    private const string Type = "1.2.840.113549.1.9.3", Digest = "1.2.840.113549.1.9.4";
    private const string Time = "1.2.840.113549.1.9.5";
    private const string Wrap = "2.16.840.1.101.3.4.1.45", Gcm = "2.16.840.1.101.3.4.1.46";
    private static readonly Asn1Tag Zero = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag Four = new(TagClass.ContextSpecific, 4);
    private string Content => v2 ? Auth : Data;
    private string Hash => suite == Suite.V1 ? "2.16.840.1.101.3.4.2.12" : "2.16.840.1.101.3.4.2.3";
    private string Kdf => suite == Suite.V1 ? "1.2.840.113549.1.9.16.3.28" : "1.2.840.113549.1.9.16.3.29";
    private byte[] DigestOf(byte[] data) => suite == Suite.V1 ? Shake256.HashData(data, 64) : SHA512.HashData(data);

    internal static Suite Identify(X509Certificate2 sender, X509Certificate2 receiver) =>
        (sender.PublicKey.Oid.Value, receiver.PublicKey.Oid.Value) switch
        {
            ("2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.4.2") => Suite.V1,
            ("2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.4.3") => Suite.Cnsa2,
            _ => throw new DeliveryRefused(Refusal.Input)
        };

    private static AsnWriter Writer() => new(AsnEncodingRules.DER);
    private static AsnReader Reader(byte[] bytes) => new(bytes, AsnEncodingRules.DER);

    private static int Integer(AsnReader r)
    {
        Require(r.TryReadInt32(out int value));
        return value;
    }

    private static void Algorithm(AsnWriter w, string oid)
    {
        using (w.PushSequence()) w.WriteObjectIdentifier(oid);
    }

    private static void ExpectAlgorithm(AsnReader r, string oid)
    {
        var a = r.ReadSequence();
        Require(a.ReadObjectIdentifier() == oid);
        a.ThrowIfNotEmpty();
    }

    private static byte[] Identifier(X509Certificate2 leaf)
    {
        var w = Writer();
        using (w.PushSequence())
        {
            w.WriteEncodedValue(leaf.IssuerName.RawData);
            w.WriteIntegerUnsigned(leaf.SerialNumberBytes.Span);
        }
        return w.Encode();
    }

    private static byte[] ContentInfo(string oid, byte[] value)
    {
        var w = Writer();
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier(oid);
            using (w.PushSequence(Zero)) w.WriteEncodedValue(value);
        }
        return w.Encode();
    }

    private static AsnReader SingleSequence(AsnReader r, Asn1Tag? tag = null)
    {
        var child = r.ReadSequence(tag);
        r.ThrowIfNotEmpty();
        return child;
    }

    private static AsnReader Unwrap(byte[] data, string oid)
    {
        var ci = SingleSequence(Reader(data));
        Require(ci.ReadObjectIdentifier() == oid);
        return SingleSequence(SingleSequence(ci, Zero));
    }

    private byte[] Kek(byte[] secret)
    {
        try
        {
            var w = Writer();
            using (w.PushSequence())
            {
                Algorithm(w, Wrap);
                w.WriteInteger(32);
            }
            return HKDF.DeriveKey(suite == Suite.V1 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384,
                                  secret, 32, info: w.Encode());
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private byte[] Encrypt(byte[] data)
    {
        using var kem = MLKem.ImportSubjectPublicKeyInfo(recipient.PublicKey.ExportSubjectPublicKeyInfo());
        kem.Encapsulate(out byte[] ct, out byte[] secret);
        byte[] nonce = RandomNumberGenerator.GetBytes(12), tag = new byte[16], cipher = new byte[data.Length];
        byte[] kek = Kek(secret), cek = RandomNumberGenerator.GetBytes(32), wrapped;
        try
        {
            wrapped = KeyWrap.Transform(kek, cek, true);
            using var aes = new AesGcm(cek, 16);
            aes.Encrypt(nonce, data, cipher, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(cek);
        }
        var w = Writer();
        using (w.PushSequence())
        {
            w.WriteInteger(0);
            using (w.PushSetOf())
            using (w.PushSequence(Four))
            {
                w.WriteObjectIdentifier(Ori);
                using (w.PushSequence())
                {
                    w.WriteInteger(0);
                    w.WriteEncodedValue(Identifier(recipient));
                    Algorithm(w, recipient.PublicKey.Oid.Value!);
                    w.WriteOctetString(ct);
                    Algorithm(w, Kdf);
                    w.WriteInteger(32);
                    Algorithm(w, Wrap);
                    w.WriteOctetString(wrapped);
                }
            }
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(Data);
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(Gcm);
                    using (w.PushSequence())
                    {
                        w.WriteOctetString(nonce);
                        w.WriteInteger(16);
                    }
                }
                w.WriteOctetString(cipher, Zero);
            }
            w.WriteOctetString(tag);
        }
        return v2 ? w.Encode() : ContentInfo(Auth, w.Encode());
    }

    private byte[] Decrypt(byte[] data, string key)
    {
        var env = v2 ? SingleSequence(Reader(data)) : Unwrap(data, Auth);
        Require(Integer(env) == 0);
        var ori = SingleSequence(env.ReadSetOf(), Four);
        Require(ori.ReadObjectIdentifier() == Ori);
        var ri = SingleSequence(ori);
        Require(Integer(ri) == 0 && ri.ReadEncodedValue().Span.SequenceEqual(Identifier(recipient)));
        ExpectAlgorithm(ri, recipient.PublicKey.Oid.Value!);
        byte[] ct = ri.ReadOctetString();
        Require(ct.Length == (suite == Suite.V1 ? 1088 : 1568));
        ExpectAlgorithm(ri, Kdf);
        Require(Integer(ri) == 32);
        ExpectAlgorithm(ri, Wrap);
        byte[] wrapped = ri.ReadOctetString();
        Require(wrapped.Length == 40);
        ri.ThrowIfNotEmpty();
        var eci = env.ReadSequence();
        Require(eci.ReadObjectIdentifier() == Data);
        var algorithm = eci.ReadSequence();
        Require(algorithm.ReadObjectIdentifier() == Gcm);
        var parameters = SingleSequence(algorithm);
        byte[] nonce = parameters.ReadOctetString();
        Require(nonce.Length == 12 && Integer(parameters) == 16);
        parameters.ThrowIfNotEmpty();
        byte[] cipher = eci.ReadOctetString(Zero), tag = env.ReadOctetString();
        Require(tag.Length == 16);
        env.ThrowIfNotEmpty();
        eci.ThrowIfNotEmpty();

        byte[] der = Pem(key, "PRIVATE KEY");
        MLKem kem;
        try { kem = MLKem.ImportPkcs8PrivateKey(der); }
        finally { CryptographicOperations.ZeroMemory(der); }
        using (kem)
        {
            Require(kem.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(recipient.PublicKey.ExportSubjectPublicKeyInfo()));
            byte[] kek = Kek(kem.Decapsulate(ct)), cek;
            try { cek = KeyWrap.Transform(kek, wrapped, false); }
            finally { CryptographicOperations.ZeroMemory(kek); }
            try
            {
                using var aes = new AesGcm(cek, 16);
                byte[] clear = new byte[cipher.Length];
                aes.Decrypt(nonce, cipher, tag, clear);
                return clear;
            }
            finally { CryptographicOperations.ZeroMemory(cek); }
        }
    }

    private static void Attribute(AsnWriter w, string oid, Action writeValue)
    {
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier(oid);
            using (w.PushSetOf()) writeValue();
        }
    }

    internal byte[] Seal(byte[] data, string key)
    {
        byte[] der = Pem(key, "PRIVATE KEY");
        MLDsa dsa;
        try { dsa = MLDsa.ImportPkcs8PrivateKey(der); }
        finally { CryptographicOperations.ZeroMemory(der); }
        using (dsa)
        {
            Require(dsa.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(signer.PublicKey.ExportSubjectPublicKeyInfo()));
            byte[] content = Encrypt(data);
            var a = Writer();
            using (a.PushSetOf())
            {
                Attribute(a, Type, () => a.WriteObjectIdentifier(Content));
                Attribute(a, Digest, () => a.WriteOctetString(DigestOf(content)));
                Attribute(a, Time, () => a.WriteUtcTime(DateTimeOffset.UtcNow));
            }
            var attrs = a.Encode();
            var signature = dsa.SignData(attrs);
            attrs[0] = 0xa0; // IMPLICIT [0] on wire, universal SET OF for signing
            var w = Writer();
            using (w.PushSequence())
            {
                w.WriteInteger(v2 ? 3 : 1);
                using (w.PushSetOf()) Algorithm(w, Hash);
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(Content);
                    using (w.PushSequence(Zero)) w.WriteOctetString(content);
                }
                using (w.PushSetOf())
                using (w.PushSequence())
                {
                    w.WriteInteger(1);
                    w.WriteEncodedValue(Identifier(signer));
                    Algorithm(w, Hash);
                    w.WriteEncodedValue(attrs);
                    Algorithm(w, signer.PublicKey.Oid.Value!);
                    w.WriteOctetString(signature);
                }
            }
            return ContentInfo(Signed, w.Encode());
        }
    }

    internal byte[] Open(byte[] wire, string key)
    {
        var signed = Unwrap(wire, Signed);
        Require(Integer(signed) == (v2 ? 3 : 1));
        var hashes = signed.ReadSetOf();
        ExpectAlgorithm(hashes, Hash);
        hashes.ThrowIfNotEmpty();
        var encap = signed.ReadSequence();
        Require(encap.ReadObjectIdentifier() == Content);
        var attached = SingleSequence(encap, Zero);
        var content = attached.ReadOctetString();
        attached.ThrowIfNotEmpty();
        var info = SingleSequence(signed.ReadSetOf());
        signed.ThrowIfNotEmpty();
        Require(Integer(info) == 1 && info.ReadEncodedValue().Span.SequenceEqual(Identifier(signer)));
        ExpectAlgorithm(info, Hash);
        byte[] message = info.PeekEncodedValue().ToArray();
        var attrs = info.ReadSetOf(Zero);
        var found = new HashSet<string>();
        while (attrs.HasData)
        {
            var attr = attrs.ReadSequence();
            string oid = attr.ReadObjectIdentifier();
            Require(found.Add(oid));
            var values = attr.ReadSetOf();
            attr.ThrowIfNotEmpty();
            switch (oid)
            {
                case Type: Require(values.ReadObjectIdentifier() == Content); break;
                case Digest: Require(values.ReadOctetString().AsSpan().SequenceEqual(DigestOf(content))); break;
                case Time: values.ReadUtcTime(); break;
                default: throw new DeliveryRefused(Refusal.Input);
            }
            values.ThrowIfNotEmpty();
        }
        Require(found.Contains(Type) && found.Contains(Digest));
        ExpectAlgorithm(info, signer.PublicKey.Oid.Value!);
        byte[] signature = info.ReadOctetString();
        info.ThrowIfNotEmpty();
        message[0] = 0x31;
        using var dsa = MLDsa.ImportSubjectPublicKeyInfo(signer.PublicKey.ExportSubjectPublicKeyInfo());
        Require(dsa.VerifyData(message, signature));
        return Decrypt(content, key);
    }
}
