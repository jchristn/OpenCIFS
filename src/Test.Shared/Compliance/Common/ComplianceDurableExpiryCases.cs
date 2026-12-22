namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// A durable open the client does not reclaim is closed when its timeout runs out ([MS-SMB2] 3.3.6.2), and a
    /// delete-on-close open then deletes the file as any close of it does ([MS-FSA] 2.1.5.5). The case uses a short
    /// SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 Timeout, so it runs on the SMB 3.x dialects only: a version 1 durable
    /// open gets the server's fixed 300-second timeout, too long for a test.
    /// </summary>
    internal static class ComplianceDurableExpiryCases
    {
        private const uint ShortTimeoutMs = 1000;

        internal static IReadOnlyList<TestCaseDescriptor> Create(SmbDialect dialect)
        {
            List<TestCaseDescriptor> cases = new List<TestCaseDescriptor>();

            if (!ComplianceDialects.IsSmb3(dialect))
            {
                return cases;
            }

            cases.Add(ComplianceCase.Create(dialect, "Durable.DeleteOnCloseExpiredTimeout", "A detached durable v2 open with FILE_DELETE_ON_CLOSE whose Timeout runs out is closed by the durable open scavenger, so the file is deleted ([MS-SMB2] 3.3.6.2, 3.3.4.17; [MS-FSA] 2.1.5.5)",
                ComplianceCase.Ids("FEAT.DURABLE.V2"),
                async token =>
                {
                    ComplianceTreeContext tree = await ComplianceTreeContext.OpenAsync(dialect, token).ConfigureAwait(false);
                    ComplianceTreeContext? peer = null;

                    try
                    {
                        ComplianceMessage response = await tree.CreateAsync(
                            "durable-doc-expiry.dat",
                            token,
                            shareAccess: 0,
                            disposition: ComplianceRequests.DispositionCreate,
                            options: ComplianceRequests.OptionNonDirectoryFile | ComplianceRequests.OptionDeleteOnClose,
                            oplock: ComplianceRequests.OplockBatch,
                            contexts: new ComplianceCreateContext[] { ComplianceRequests.DurableV2Request(Guid.NewGuid(), ShortTimeoutMs, 0) }).ConfigureAwait(false);
                        ComplianceAssert.Status(NtStatus.Success, response, "Durable v2 CREATE with FILE_DELETE_ON_CLOSE and Timeout " + ShortTimeoutMs);
                        ComplianceCreateResponse open = ComplianceCreateResponse.Parse(response.Body);
                        ComplianceCreateContext? granted = open.FindContext("DH2Q");
                        TestAssertions.True(granted != null, "Durable v2 handle granted.");
                        TestAssertions.Equal(ShortTimeoutMs, ComplianceReader.U32(granted!.Data, 0, "Timeout"), "The granted Timeout is the requested one ([MS-SMB2] 3.3.5.9.10).");
                        await tree.WriteAsync(open, 0, new byte[] { 0 }, token).ConfigureAwait(false);

                        await tree.Connection.DisposeAsync().ConfigureAwait(false);
                        await Task.Delay(TimeSpan.FromMilliseconds(ShortTimeoutMs + 1000), token).ConfigureAwait(false);

                        peer = await tree.OpenPeerAsync(token).ConfigureAwait(false);
                        ComplianceMessage gone = await peer.CreateAsync("durable-doc-expiry.dat", token, ComplianceRequests.GenericRead, disposition: ComplianceRequests.DispositionOpen).ConfigureAwait(false);
                        ComplianceAssert.Error(NtStatus.ObjectNameNotFound, gone, dialect, "The expired delete-on-close open deleted the file");
                    }
                    finally
                    {
                        if (peer != null)
                        {
                            await peer.DisposeAsync().ConfigureAwait(false);
                        }

                        await tree.Server.DisposeAsync().ConfigureAwait(false);
                    }
                }));

            return cases;
        }
    }
}
