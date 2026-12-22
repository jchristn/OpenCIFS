namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Collections.Generic;

    /// <summary>
    /// Seeded byte-level mutations of valid captured messages: bit flips, interesting values written into 8-, 16-,
    /// 32- and 64-bit fields (so offset and length fields point past the buffer, overlap other fields, or become
    /// zero or huge), truncation, extension, duplicated and overlapping slices, and random spans.
    /// </summary>
    internal static class HardeningMutator
    {
        private static readonly uint[] _Interesting32 = new uint[]
        {
            0U, 1U, 2U, 7U, 8U, 0x3FU, 0x40U, 0x41U, 0x48U, 0x7FU, 0x80U, 0xFFU, 0x100U, 0xFFFFU, 0x10000U, 0x10001U,
            0x11000U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFF0U, 0xFFFFFFFEU, 0xFFFFFFFFU, 0x00800000U, 0x00FFFFFFU
        };

        private static readonly ushort[] _Interesting16 = new ushort[]
        {
            0, 1, 2, 3, 4, 8, 0x3F, 0x40, 0x41, 0x48, 0x78, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF
        };

        /// <summary>
        /// Return a mutated copy of <paramref name="input" />: between one and four mutations, applied inside
        /// [<paramref name="regionStart" />, end of buffer) where the region is not empty.
        /// </summary>
        internal static byte[] Mutate(byte[] input, HardeningRandom random, int regionStart = 0)
        {
            byte[] data = (byte[])input.Clone();
            int count = 1 + random.Next(4);

            for (int index = 0; index < count; index++)
            {
                data = MutateOnce(data, random, Math.Min(regionStart, data.Length));
            }

            return data;
        }

        internal static byte[] MutateOnce(byte[] data, HardeningRandom random, int regionStart)
        {
            int regionLength = data.Length - regionStart;

            if (regionLength <= 0)
            {
                byte[] extended = new byte[data.Length + 1 + random.Next(64)];
                Buffer.BlockCopy(data, 0, extended, 0, data.Length);
                random.Fill(extended.AsSpan(data.Length));
                return extended;
            }

            switch (random.Next(11))
            {
                case 0:
                    {
                        int position = regionStart + random.Next(regionLength);
                        data[position] ^= (byte)(1 << random.Next(8));
                        return data;
                    }

                case 1:
                    {
                        int position = regionStart + random.Next(regionLength);
                        data[position] = random.Chance(50) ? (byte)random.NextUInt64() : (random.Chance(50) ? (byte)0xFF : (byte)0x00);
                        return data;
                    }

                case 2:
                case 3:
                    {
                        if (regionLength < 2)
                        {
                            return data;
                        }

                        int position = regionStart + (random.Next(regionLength - 1) & ~1);
                        ushort value = random.Chance(25) ? (ushort)(data.Length - random.Next(8) + random.Next(16)) : _Interesting16[random.Next(_Interesting16.Length)];
                        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(position, 2), value);
                        return data;
                    }

                case 4:
                case 5:
                    {
                        if (regionLength < 4)
                        {
                            return data;
                        }

                        int position = regionStart + (random.Next(regionLength - 3) & ~3);
                        uint value = random.Chance(25) ? (uint)(data.Length - random.Next(8) + random.Next(16)) : _Interesting32[random.Next(_Interesting32.Length)];
                        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(position, 4), value);
                        return data;
                    }

                case 6:
                    {
                        if (regionLength < 8)
                        {
                            return data;
                        }

                        int position = regionStart + (random.Next(regionLength - 7) & ~7);
                        ulong value = random.Chance(50) ? ulong.MaxValue : random.NextUInt64();
                        BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(position, 8), value);
                        return data;
                    }

                case 7:
                    {
                        // Truncate.
                        int keep = regionStart + random.Next(regionLength);
                        return data.AsSpan(0, keep).ToArray();
                    }

                case 8:
                    {
                        // Extend with zeros or random bytes.
                        int extra = 1 + random.Next(random.Chance(10) ? 4096 : 64);
                        byte[] extended = new byte[data.Length + extra];
                        Buffer.BlockCopy(data, 0, extended, 0, data.Length);

                        if (random.Chance(50))
                        {
                            random.Fill(extended.AsSpan(data.Length));
                        }

                        return extended;
                    }

                case 9:
                    {
                        // Duplicate a slice in place (overlapping buffers) or insert a copy of it.
                        int sourceStart = regionStart + random.Next(regionLength);
                        int sliceLength = 1 + random.Next(Math.Min(64, data.Length - sourceStart));
                        byte[] slice = data.AsSpan(sourceStart, sliceLength).ToArray();
                        int destination = regionStart + random.Next(regionLength);

                        if (random.Chance(50))
                        {
                            int copyLength = Math.Min(slice.Length, data.Length - destination);
                            Buffer.BlockCopy(slice, 0, data, destination, copyLength);
                            return data;
                        }

                        List<byte> inserted = new List<byte>(data.Length + slice.Length);
                        inserted.AddRange(data.AsSpan(0, destination).ToArray());
                        inserted.AddRange(slice);
                        inserted.AddRange(data.AsSpan(destination).ToArray());
                        return inserted.ToArray();
                    }

                default:
                    {
                        int position = regionStart + random.Next(regionLength);
                        int spanLength = 1 + random.Next(Math.Min(16, data.Length - position));
                        random.Fill(data.AsSpan(position, spanLength));
                        return data;
                    }
            }
        }
    }
}
