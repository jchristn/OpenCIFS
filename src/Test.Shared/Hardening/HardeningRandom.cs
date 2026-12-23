namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;

    /// <summary>
    /// Deterministic xorshift64* generator, identical on every runtime and platform, so a fuzz seed always produces
    /// the same mutations.
    /// </summary>
    internal sealed class HardeningRandom
    {
        private ulong _State;

        internal HardeningRandom(uint seed)
        {
            _State = 0x9E3779B97F4A7C15UL ^ seed;

            if (_State == 0)
            {
                _State = 1;
            }
        }

        internal ulong NextUInt64()
        {
            _State ^= _State >> 12;
            _State ^= _State << 25;
            _State ^= _State >> 27;
            return _State * 0x2545F4914F6CDD1DUL;
        }

        /// <summary>
        /// Value in [0, maxExclusive); 0 when maxExclusive is 0 or less.
        /// </summary>
        internal int Next(int maxExclusive)
        {
            if (maxExclusive <= 0)
            {
                return 0;
            }

            return (int)(NextUInt64() % (ulong)maxExclusive);
        }

        internal int Next(int minInclusive, int maxExclusive)
        {
            return minInclusive + Next(maxExclusive - minInclusive);
        }

        internal bool Chance(int percent)
        {
            return Next(100) < percent;
        }

        internal void Fill(Span<byte> buffer)
        {
            for (int index = 0; index < buffer.Length; index++)
            {
                buffer[index] = (byte)NextUInt64();
            }
        }
    }
}
