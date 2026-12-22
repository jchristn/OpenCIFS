namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;

    /// <summary>
    /// Every Compliance-NTLM item, in suite order.
    /// </summary>
    internal static class ComplianceNtlmRegistry
    {
        private static readonly object _Lock = new object();
        private static List<ComplianceNtlmItem>? _Items;

        internal static IReadOnlyList<ComplianceNtlmItem> Items
        {
            get
            {
                lock (_Lock)
                {
                    if (_Items == null)
                    {
                        List<ComplianceNtlmItem> items = new List<ComplianceNtlmItem>();
                        ComplianceNtlmEncodingCases.Add(items);
                        ComplianceSpnegoEncodingCases.Add(items);
                        ComplianceNtlmWireCases.Add(items);
                        _Items = items;
                    }

                    return _Items;
                }
            }
        }
    }
}
