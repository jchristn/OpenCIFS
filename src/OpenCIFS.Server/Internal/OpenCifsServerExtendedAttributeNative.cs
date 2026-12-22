namespace OpenCIFS.Server
{
    using System;
    using System.Runtime.InteropServices;

    /// <summary>
    /// Extended-attribute system calls of libc on Linux and macOS. The two platforms take different parameters: macOS
    /// adds a position and an options argument.
    /// </summary>
    internal static partial class OpenCifsServerExtendedAttributeNative
    {
        internal const int ErrorNoAttribute = 61;
        internal const int ErrorNoAttributeMacOs = 93;

        [LibraryImport("libc", EntryPoint = "getxattr", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
        internal static partial nint GetLinux(string path, string name, byte[] value, nuint size);

        [LibraryImport("libc", EntryPoint = "setxattr", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
        internal static partial int SetLinux(string path, string name, byte[] value, nuint size, int flags);

        [LibraryImport("libc", EntryPoint = "getxattr", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
        internal static partial nint GetMacOs(string path, string name, byte[] value, nuint size, uint position, int options);

        [LibraryImport("libc", EntryPoint = "setxattr", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
        internal static partial int SetMacOs(string path, string name, byte[] value, nuint size, uint position, int options);
    }
}
