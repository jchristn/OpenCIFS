namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Text;
    using OpenCIFS.Core.Tests.Shared;

    /// <summary>
    /// Assertions for the encoding cases: byte-for-byte comparison with the first differing offset and a hex dump of
    /// both sides, and field comparison naming the structure and field.
    /// </summary>
    internal static class ComplianceEncodingAssert
    {
        internal static void Bytes(byte[] expected, byte[] actual, string what)
        {
            if (expected.AsSpan().SequenceEqual(actual))
            {
                return;
            }

            int first = 0;

            while (first < expected.Length && first < actual.Length && expected[first] == actual[first])
            {
                first++;
            }

            TestAssertions.True(
                false,
                what + ": the bytes differ at offset " + first + " (expected " + expected.Length + " bytes, actual " + actual.Length + ")."
                + " expected=" + Hex(expected) + " actual=" + Hex(actual));
        }

        internal static void Field<T>(T expected, T actual, string what, string field)
        {
            TestAssertions.Equal(expected, actual, what + ": " + field + ".");
        }

        internal static void FieldBytes(byte[] expected, byte[] actual, string what, string field)
        {
            Bytes(expected, actual, what + " " + field);
        }

        internal static void Rejects(Action action, string what, string because)
        {
            bool threw = false;

            try
            {
                action();
            }
            catch (Exception)
            {
                threw = true;
            }

            TestAssertions.True(threw, what + ": the decoder must reject " + because + ".");
        }

        internal static string Hex(byte[] value)
        {
            StringBuilder builder = new StringBuilder(value.Length * 2);

            for (int index = 0; index < value.Length; index++)
            {
                builder.Append(value[index].ToString("x2"));
            }

            return builder.ToString();
        }

        internal static byte[] FromHex(string hex)
        {
            string compact = hex.Replace(" ", string.Empty).Replace("\n", string.Empty).Replace("\r", string.Empty);
            return Convert.FromHexString(compact);
        }

        internal static byte[] Filled(int length, byte value)
        {
            byte[] result = new byte[length];
            result.AsSpan().Fill(value);
            return result;
        }

        internal static byte[] Sequence(int length, byte start)
        {
            byte[] result = new byte[length];

            for (int index = 0; index < length; index++)
            {
                result[index] = (byte)(start + index);
            }

            return result;
        }
    }
}
