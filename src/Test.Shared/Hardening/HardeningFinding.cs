namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;

    /// <summary>
    /// A fuzz outcome the server or parser must never produce, with what reproduces it.
    /// </summary>
    internal sealed class HardeningFinding
    {
        internal HardeningFinding(string target, int iteration, string kind, string detail, byte[] input)
        {
            Target = target;
            Iteration = iteration;
            Kind = kind;
            Detail = detail;
            Input = input;
        }

        internal string Target { get; }

        internal int Iteration { get; }

        internal string Kind { get; }

        internal string Detail { get; }

        internal byte[] Input { get; }

        public override string ToString()
        {
            string hex = Convert.ToHexString(Input.AsSpan(0, Math.Min(Input.Length, 160)));
            return Target + " iteration " + Iteration + ": " + Kind + ": " + Detail + " (input " + Input.Length + " bytes: " + hex + (Input.Length > 160 ? "..." : string.Empty) + ")";
        }
    }
}
