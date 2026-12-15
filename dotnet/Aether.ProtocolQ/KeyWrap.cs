using System.Security.Cryptography;
using static Aether.ProtocolQ.Channel;

namespace Aether.ProtocolQ;

// RFC 3394 §§2.2.1–2, restricted to four 64-bit blocks and the default IV.
// The padded .NET AES-KWP primitive has a different wire encoding.
internal static class KeyWrap
{
    internal static byte[] Transform(byte[] kek, byte[] input, bool wrap)
    {
        Require(kek.Length == 32 && input.Length == (wrap ? 32 : 40));
        using var aes = Aes.Create();
        aes.Key = kek;
        Span<byte> state = stackalloc byte[40];
        Span<byte> block = stackalloc byte[16];
        Span<byte> result = stackalloc byte[16];
        ReadOnlySpan<byte> iv = [0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6];
        iv.CopyTo(state);
        input.CopyTo(state[(wrap ? 8 : 0)..]);
        try
        {
            for (int step = 0; step < 24; step++)
            {
                int t = wrap ? step + 1 : 24 - step;
                Span<byte> r = state.Slice(8 + 8 * ((t - 1) % 4), 8);
                state[..8].CopyTo(block);
                r.CopyTo(block[8..]);
                if (wrap)
                {
                    aes.EncryptEcb(block, result, PaddingMode.None);
                    result[7] ^= (byte)t;
                }
                else
                {
                    block[7] ^= (byte)t;
                    aes.DecryptEcb(block, result, PaddingMode.None);
                }
                result[..8].CopyTo(state);
                result[8..].CopyTo(r);
            }
            if (wrap) return state.ToArray();
            Require(CryptographicOperations.FixedTimeEquals(iv, state[..8]));
            return state[8..].ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(block);
            CryptographicOperations.ZeroMemory(result);
        }
    }
}
