using System.Runtime.InteropServices;
using System.Security.Cryptography;


namespace FluentCertificates;

/// <summary>
/// The Blowfish cipher state with the expensive key schedule ("eksblowfish") that bcrypt uses, as far as
/// <see cref="BcryptPbkdf"/> needs it. Follows <c>Blowfish_expandstate</c>, <c>Blowfish_expand0state</c> and
/// <c>Blowfish_encipher</c> in OpenSSH's <c>openbsd-compat/blowfish.c</c>.
/// </summary>
internal sealed partial class Blowfish : IDisposable
{
    /// <summary>Resets the state to the initial P-array and S-boxes.</summary>
    public void Reset()
    {
        InitialP.CopyTo(_p);
        InitialS.CopyTo(_s);
    }


    /// <summary>
    /// Mixes <paramref name="key"/> into the P-array, then re-encrypts the P-array and S-boxes, folding
    /// <paramref name="data"/> into each block before it is encrypted. Both inputs repeat cyclically.
    /// </summary>
    public void ExpandState(ReadOnlySpan<byte> data, ReadOnlySpan<byte> key)
    {
        var j = 0;
        for (var i = 0; i < _p.Length; i++) {
            _p[i] ^= ReadStreamWord(key, ref j);
        }

        j = 0;
        uint left = 0, right = 0;
        for (var i = 0; i < _p.Length; i += 2) {
            left ^= ReadStreamWord(data, ref j);
            right ^= ReadStreamWord(data, ref j);
            Encipher(ref left, ref right);
            _p[i] = left;
            _p[i + 1] = right;
        }

        for (var i = 0; i < _s.Length; i += 2) {
            left ^= ReadStreamWord(data, ref j);
            right ^= ReadStreamWord(data, ref j);
            Encipher(ref left, ref right);
            _s[i] = left;
            _s[i + 1] = right;
        }
    }


    /// <summary>As <see cref="ExpandState(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> with no data folded in.</summary>
    public void ExpandState(ReadOnlySpan<byte> key)
    {
        var j = 0;
        for (var i = 0; i < _p.Length; i++) {
            _p[i] ^= ReadStreamWord(key, ref j);
        }

        uint left = 0, right = 0;
        for (var i = 0; i < _p.Length; i += 2) {
            Encipher(ref left, ref right);
            _p[i] = left;
            _p[i + 1] = right;
        }

        for (var i = 0; i < _s.Length; i += 2) {
            Encipher(ref left, ref right);
            _s[i] = left;
            _s[i + 1] = right;
        }
    }


    /// <summary>Encrypts <paramref name="blocks"/> in place, each consecutive pair of words one 64-bit block.</summary>
    public void Encrypt(Span<uint> blocks)
    {
        for (var i = 0; i < blocks.Length; i += 2) {
            Encipher(ref blocks[i], ref blocks[i + 1]);
        }
    }


    /// <summary>
    /// Reads the next four bytes of <paramref name="data"/> as a big-endian word, wrapping to the start when
    /// it runs out, and advances <paramref name="position"/>.
    /// </summary>
    public static uint ReadStreamWord(ReadOnlySpan<byte> data, ref int position)
    {
        uint word = 0;
        for (var i = 0; i < 4; i++) {
            if (position >= data.Length) {
                position = 0;
            }
            word = (word << 8) | data[position++];
        }

        return word;
    }


    /// <summary>Zeroes the key-dependent state.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_p.AsSpan()));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_s.AsSpan()));
    }


    private void Encipher(ref uint left, ref uint right)
    {
        var l = left ^ _p[0];
        var r = right;
        for (var i = 1; i <= 16; i += 2) {
            r ^= RunFeistel(l) ^ _p[i];
            l ^= RunFeistel(r) ^ _p[i + 1];
        }

        left = r ^ _p[17];
        right = l;
    }


    private uint RunFeistel(uint x)
        => ((_s[(int)(x >> 24)] + _s[0x100 + (int)((x >> 16) & 0xff)]) ^ _s[0x200 + (int)((x >> 8) & 0xff)]) + _s[0x300 + (int)(x & 0xff)];


    private readonly uint[] _p = new uint[18];
    private readonly uint[] _s = new uint[4 * 256];
}
