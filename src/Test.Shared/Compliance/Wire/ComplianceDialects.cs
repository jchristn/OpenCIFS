namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Dialect revision numbers ([MS-SMB2] 2.2.3) and the suite names the compliance suites use for them.
    /// </summary>
    internal static class ComplianceDialects
    {
        internal static readonly SmbDialect[] All = new SmbDialect[] { SmbDialect.Smb2002, SmbDialect.Smb21, SmbDialect.Smb30, SmbDialect.Smb302, SmbDialect.Smb311 };

        internal static SmbDialect? FromRevision(ushort revision)
        {
            switch (revision)
            {
                case 0x0202:
                    return SmbDialect.Smb2002;
                case 0x0210:
                    return SmbDialect.Smb21;
                case 0x0300:
                    return SmbDialect.Smb30;
                case 0x0302:
                    return SmbDialect.Smb302;
                case 0x0311:
                    return SmbDialect.Smb311;
                default:
                    return null;
            }
        }

        internal static ushort Revision(SmbDialect dialect)
        {
            return ComplianceRequests.DialectValue(dialect);
        }

        internal static string Name(SmbDialect dialect)
        {
            switch (dialect)
            {
                case SmbDialect.Smb2002:
                    return "SMB2.0.2";
                case SmbDialect.Smb21:
                    return "SMB2.1";
                case SmbDialect.Smb30:
                    return "SMB3.0";
                case SmbDialect.Smb302:
                    return "SMB3.0.2";
                case SmbDialect.Smb311:
                    return "SMB3.1.1";
                default:
                    throw new ArgumentOutOfRangeException(nameof(dialect), "SMB1 has no compliance suite of its own.");
            }
        }

        internal static string SuiteId(SmbDialect dialect)
        {
            // Touchstone suite identities may not contain '.', so the dialect's dots become '-'.
            return "Compliance-" + Name(dialect).Replace('.', '-');
        }

        internal static bool IsSmb3(SmbDialect dialect)
        {
            return dialect >= SmbDialect.Smb30;
        }
    }
}
