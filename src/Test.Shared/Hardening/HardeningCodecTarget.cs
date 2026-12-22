namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;

    /// <summary>
    /// A parser fed mutated copies of one valid encoding.
    /// </summary>
    internal sealed class HardeningCodecTarget
    {
        internal HardeningCodecTarget(string name, byte[] seed, Action<byte[]> parse, int regionStart = 0)
        {
            Name = name;
            Seed = seed;
            Parse = parse;
            RegionStart = regionStart;
        }

        internal string Name { get; }

        internal byte[] Seed { get; }

        internal Action<byte[]> Parse { get; }

        internal int RegionStart { get; }
    }
}
