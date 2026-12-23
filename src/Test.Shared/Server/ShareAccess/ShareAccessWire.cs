namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using Touchstone.Core;

    /// <summary>
    /// Constants and helpers of the share access cases.
    /// </summary>
    internal static class ShareAccessWire
    {
        internal const string Tag = "share-access";
        internal const byte InfoTypeFile = 1;
        internal const byte InfoTypeFileSystem = 2;
        internal const byte InfoTypeSecurity = 3;
        internal const byte FileBasicInformationClass = 4;
        internal const byte FileAccessInformationClass = 8;
        internal const byte FileRenameInformationClass = 10;
        internal const byte FileLinkInformationClass = 11;
        internal const byte FileDispositionInformationClass = 13;
        internal const byte FileFullEaInformationClass = 15;
        internal const byte FileAllocationInformationClass = 19;
        internal const byte FileEndOfFileInformationClass = 20;
        internal const byte FileShortNameInformationClass = 40;
        internal const byte FileFsAttributeInformationClass = 5;
        internal const byte FileNamesInformationClass = 12;
        internal const uint FileReadOnlyVolume = 0x00080000U;
        internal const uint AttributeReadOnly = 0x00000001U;
        internal const uint FileExecute = 0x00000020U;
        internal const uint FileWriteEa = 0x00000010U;
        internal const uint FileDeleteChild = 0x00000040U;
        internal const uint WriteDac = 0x00040000U;
        internal const uint WriteOwner = 0x00080000U;
        internal const uint GenericExecute = 0x20000000U;
        internal const uint OwnerSecurityInformation = 0x00000001U;
        internal const uint DaclSecurityInformation = 0x00000004U;
        internal const uint SaclSecurityInformation = 0x00000008U;
        internal const uint FullAccess = 0x001F01FFU;
        internal const uint ReadOnlyAccess = 0x001200A9U;

        /// <summary>
        /// A case of the share access suite.
        /// </summary>
        internal static TestCaseDescriptor Case(string caseId, string displayName, Func<System.Threading.CancellationToken, System.Threading.Tasks.Task> body)
        {
            return new TestCaseDescriptor(
                suiteId: ShareAccessSuite.SuiteId,
                caseId: caseId,
                displayName: displayName,
                executeAsync: body,
                tags: new[] { Tag });
        }

        /// <summary>
        /// Case identity suffix for a dialect: Touchstone identities may not contain '.'.
        /// </summary>
        internal static string Suffix(SmbDialect dialect)
        {
            return ComplianceDialects.Name(dialect).Replace('.', '-');
        }

        /// <summary>
        /// The OutputBuffer of a QUERY_INFO response ([MS-SMB2] 2.2.38).
        /// </summary>
        internal static byte[] OutputBuffer(ComplianceMessage response)
        {
            ushort offset = ComplianceReader.U16(response.Body, 2, "OutputBufferOffset");
            uint length = ComplianceReader.U32(response.Body, 4, "OutputBufferLength");

            if (length == 0)
            {
                return Array.Empty<byte>();
            }

            return ComplianceReader.Slice(response.Body, offset - ComplianceHeader.Size, (int)length, "OutputBuffer");
        }

        /// <summary>
        /// FILE_BASIC_INFORMATION ([MS-FSCC] 2.4.7) that changes only the attributes.
        /// </summary>
        internal static byte[] BasicInformation(uint attributes)
        {
            byte[] buffer = new byte[40];
            BitConverter.TryWriteBytes(buffer.AsSpan(32, 4), attributes);
            return buffer;
        }

        /// <summary>
        /// FILE_RENAME_INFORMATION / FILE_LINK_INFORMATION ([MS-FSCC] 2.4.42.2, 2.4.27.2) for SMB2.
        /// </summary>
        internal static byte[] RenameInformation(string fileName)
        {
            byte[] name = System.Text.Encoding.Unicode.GetBytes(fileName);
            byte[] buffer = new byte[20 + name.Length];
            BitConverter.TryWriteBytes(buffer.AsSpan(16, 4), (uint)name.Length);
            name.CopyTo(buffer, 20);
            return buffer;
        }

        /// <summary>
        /// An SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST context ([MS-SMB2] 2.2.13.2.5) with no timestamp.
        /// </summary>
        internal static IReadOnlyList<ComplianceCreateContext> MaximalAccessContext()
        {
            return new List<ComplianceCreateContext> { new ComplianceCreateContext("MxAc", Array.Empty<byte>()) };
        }

        /// <summary>
        /// The MaximalAccess of the SMB2_CREATE_QUERY_MAXIMAL_ACCESS_RESPONSE ([MS-SMB2] 2.2.14.2.5); QueryStatus must be
        /// STATUS_SUCCESS.
        /// </summary>
        internal static uint ReadMaximalAccessContext(ComplianceCreateResponse open)
        {
            ComplianceCreateContext? context = open.FindContext("MxAc");
            TestAssertions.True(context != null, "The response carries an MxAc create context ([MS-SMB2] 3.3.5.9.5).");
            TestAssertions.Equal(0U, ComplianceReader.U32(context!.Data, 0, "QueryStatus"), "MxAc QueryStatus is STATUS_SUCCESS ([MS-SMB2] 2.2.14.2.5).");
            return ComplianceReader.U32(context.Data, 4, "MaximalAccess");
        }

        internal static string Hex(uint value)
        {
            return "0x" + value.ToString("X8");
        }
    }
}
