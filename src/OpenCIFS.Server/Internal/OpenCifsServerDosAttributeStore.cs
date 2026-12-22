namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Runtime.InteropServices;
    using System.Text;
    using ProtocolFileAttributes = OpenCIFS.Protocol.FileAttributes;

    /// <summary>
    /// Keeps DOS attributes (FILE_ATTRIBUTE_HIDDEN, SYSTEM, ARCHIVE and the rest of [MS-FSCC] 2.6) for a local file
    /// system that has no native place for them. On Linux and macOS the attributes are stored in the
    /// <c>user.DOSATTRIB</c> extended attribute in the form Samba reads (a NUL-terminated <c>0x%X</c> string); values
    /// Samba wrote, which carry a binary structure after that string, are read from the same prefix. When the volume
    /// rejects extended attributes the store falls back to memory, keyed by file ID, for the life of the process.
    /// Thread safety: all members are safe to call concurrently.
    /// </summary>
    internal sealed class OpenCifsServerDosAttributeStore
    {
        internal const string AttributeName = "user.DOSATTRIB";
        internal const string CreationTimeAttributeName = "user.opencifs.creationtime";

        internal OpenCifsServerDosAttributeStore()
        {
            _UseExtendedAttributes = OperatingSystem.IsLinux() || OperatingSystem.IsMacOS();
        }

        /// <summary>
        /// Whether attributes currently persist in extended attributes (false after the volume rejected them).
        /// </summary>
        internal bool IsPersistent
        {
            get
            {
                return _UseExtendedAttributes;
            }
        }

        internal ProtocolFileAttributes? TryRead(string fullPath, ulong fileId)
        {
            lock (_Fallback)
            {
                // A value held in memory is newer than the extended attribute: it is only kept when writing failed.
                if (_Fallback.TryGetValue(fileId, out ProtocolFileAttributes remembered))
                {
                    return remembered;
                }
            }

            if (_UseExtendedAttributes)
            {
                byte[] buffer = new byte[256];
                nint length = OperatingSystem.IsMacOS()
                    ? OpenCifsServerExtendedAttributeNative.GetMacOs(fullPath, AttributeName, buffer, (nuint)buffer.Length, 0, 0)
                    : OpenCifsServerExtendedAttributeNative.GetLinux(fullPath, AttributeName, buffer, (nuint)buffer.Length);

                if (length > 0)
                {
                    return Parse(buffer, (int)length);
                }

                int error = Marshal.GetLastPInvokeError();

                if (!IsMissingAttribute(error) && IsUnsupported(error))
                {
                    _UseExtendedAttributes = false;
                }
                else
                {
                    return null;
                }
            }

            return null;
        }

        internal void Write(string fullPath, ulong fileId, ProtocolFileAttributes attributes)
        {
            attributes &= ~(ProtocolFileAttributes.Directory | ProtocolFileAttributes.Normal);

            if (_UseExtendedAttributes)
            {
                byte[] value = Encoding.ASCII.GetBytes("0x" + ((uint)attributes).ToString("X", CultureInfo.InvariantCulture) + "\0");
                int result = OperatingSystem.IsMacOS()
                    ? OpenCifsServerExtendedAttributeNative.SetMacOs(fullPath, AttributeName, value, (nuint)value.Length, 0, 0)
                    : OpenCifsServerExtendedAttributeNative.SetLinux(fullPath, AttributeName, value, (nuint)value.Length, 0);

                if (result == 0)
                {
                    lock (_Fallback)
                    {
                        _Fallback.Remove(fileId);
                    }

                    return;
                }

                if (IsUnsupported(Marshal.GetLastPInvokeError()))
                {
                    _UseExtendedAttributes = false;
                }
            }

            lock (_Fallback)
            {
                _Fallback[fileId] = attributes;
            }
        }

        /// <summary>
        /// Creation time kept for the file on Linux, or <c>null</c> when none is stored (always on other platforms,
        /// whose file systems keep a birth time).
        /// </summary>
        internal DateTime? TryReadCreationTime(string fullPath)
        {
            if (!_UseExtendedAttributes || !OperatingSystem.IsLinux())
            {
                return null;
            }

            byte[] buffer = new byte[8];
            nint length = OpenCifsServerExtendedAttributeNative.GetLinux(fullPath, CreationTimeAttributeName, buffer, (nuint)buffer.Length);

            if (length != buffer.Length)
            {
                return null;
            }

            if (!BitConverter.IsLittleEndian)
            {
                Array.Reverse(buffer);
            }

            long fileTime = BitConverter.ToInt64(buffer, 0);
            return fileTime > 0 ? DateTime.FromFileTimeUtc(fileTime) : null;
        }

        internal void WriteCreationTime(string fullPath, DateTime creationTimeUtc)
        {
            if (!_UseExtendedAttributes || !OperatingSystem.IsLinux() || creationTimeUtc.ToUniversalTime() < DateTime.FromFileTimeUtc(0))
            {
                return;
            }

            byte[] value = BitConverter.GetBytes(creationTimeUtc.ToUniversalTime().ToFileTimeUtc());

            if (!BitConverter.IsLittleEndian)
            {
                Array.Reverse(value);
            }

            OpenCifsServerExtendedAttributeNative.SetLinux(fullPath, CreationTimeAttributeName, value, (nuint)value.Length, 0);
        }

        internal void Forget(ulong fileId)
        {
            lock (_Fallback)
            {
                _Fallback.Remove(fileId);
            }
        }

        private static ProtocolFileAttributes? Parse(byte[] buffer, int length)
        {
            int end = Array.IndexOf(buffer, (byte)0, 0, length);
            string text = Encoding.ASCII.GetString(buffer, 0, end < 0 ? length : end).Trim();

            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                text = text.Substring(2);
            }

            return UInt32.TryParse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint value)
                ? (ProtocolFileAttributes)value & ~(ProtocolFileAttributes.Directory | ProtocolFileAttributes.Normal)
                : null;
        }

        private static bool IsMissingAttribute(int error)
        {
            return error == OpenCifsServerExtendedAttributeNative.ErrorNoAttribute ||
                (OperatingSystem.IsMacOS() && error == OpenCifsServerExtendedAttributeNative.ErrorNoAttributeMacOs);
        }

        private static bool IsUnsupported(int error)
        {
            // ENOTSUP / EOPNOTSUPP: 95 on Linux, 45 and 102 on macOS. Any other failure affects one file only, which then
            // keeps its attributes in memory.
            return OperatingSystem.IsMacOS() ? error == 45 || error == 102 : error == 95;
        }

        private readonly Dictionary<ulong, ProtocolFileAttributes> _Fallback = new Dictionary<ulong, ProtocolFileAttributes>();
        private volatile bool _UseExtendedAttributes;
    }
}
