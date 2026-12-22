namespace OpenCIFS.Client.Tests.Shared
{
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// The OpenCIFS client against a misbehaving server.
    /// </summary>
    internal static class ClientRobustnessSuite
    {
        internal const string SuiteId = "Client-Robustness";

        internal static TestSuiteDescriptor Create()
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();
            foreach (SmbDialect dialect in new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 })
            {
                SmbDialect current = dialect;
                cases.Add(new TestCaseDescriptor(SuiteId, "Baseline" + ((ushort)current).ToString("X4"), "Baseline " + current, token => BaselineAsync(current, false, token)));
            }

            cases.Add(new TestCaseDescriptor(SuiteId, "BaselineEncrypted", "Baseline encrypted", token => BaselineAsync(SmbDialect.Smb311, true, token)));
            return new TestSuiteDescriptor(SuiteId, "Client against a misbehaving server", cases);
        }

        private static async Task BaselineAsync(SmbDialect dialect, bool encrypted, CancellationToken token)
        {
            await using HostileServer server = HostileServer.Start(dialect, null, token, s => s.SessionFlags = encrypted ? (ushort)0x0004 : (ushort)0);
            List<System.Exception?> outcomes = await ClientRobustnessWorkload.RunAsync(dialect, server.Port, encrypted, token).ConfigureAwait(false);
            for (int index = 0; index < outcomes.Count; index++)
            {
                if (outcomes[index] != null)
                {
                    throw new System.InvalidOperationException("Step " + index + " failed: " + outcomes[index]!.GetType().Name + ": " + outcomes[index]!.Message);
                }
            }
        }
    }
}
