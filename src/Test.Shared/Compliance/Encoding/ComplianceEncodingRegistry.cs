namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;

    /// <summary>
    /// Every structure-encoding item, in a stable order. <see cref="ComplianceCatalogEncoding" /> turns them into
    /// catalog entries and <see cref="ComplianceEncodingCases" /> into one case per item per applicable dialect.
    /// </summary>
    internal static class ComplianceEncodingRegistry
    {
        private static IReadOnlyList<ComplianceEncodingItem>? _Items;

        internal static IReadOnlyList<ComplianceEncodingItem> Items
        {
            get
            {
                if (_Items == null)
                {
                    List<ComplianceEncodingItem> items = new List<ComplianceEncodingItem>();
                    ComplianceEncodingHeaders.Add(items);
                    ComplianceEncodingNegotiate.Add(items);
                    ComplianceEncodingSession.Add(items);
                    ComplianceEncodingCreate.Add(items);
                    ComplianceEncodingCreateContexts.Add(items);
                    ComplianceEncodingFileIo.Add(items);
                    ComplianceEncodingBreaks.Add(items);
                    ComplianceEncodingIoctl.Add(items);
                    ComplianceEncodingInfo.Add(items);
                    ComplianceEncodingFscc.Add(items);
                    ComplianceEncodingDirectory.Add(items);
                    _Items = items;
                }

                return _Items;
            }
        }
    }
}
