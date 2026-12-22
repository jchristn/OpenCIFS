namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Server;
    using static OpenCIFS.Client.Tests.Shared.ClientTestSupport;

    /// <summary>
    /// Shared helpers for the primary-surface data-path suites (paging, short reads, ranged and streamed I/O, concurrency).
    /// </summary>
    internal static class ClientPrimaryDataTestSupport
    {
        /// <summary>
        /// Start a live direct-TCP server, connect a primary client, open the default share, and run the supplied body.
        /// </summary>
        /// <param name="prefix">Temporary share directory prefix.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <param name="body">Test body receiving the client, share session, and local share path.</param>
        /// <param name="maximumDialect">Maximum dialect negotiated by the client.</param>
        /// <param name="backendFactory">Optional factory for a custom primary share file system rooted at the local share path.</param>
        /// <returns>Completion task.</returns>
        internal static async Task RunWithPrimaryShareAsync(
            string prefix,
            CancellationToken cancellationToken,
            Func<OpenCifsClient, OpenCifsShareSession, string, Task> body,
            SmbDialect maximumDialect = SmbDialect.Smb21,
            Func<string, IOpenCifsFileSystem>? backendFactory = null)
        {
            string sharePath = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(sharePath);
            int port = AllocateTcpPort();
            DirectTcpServerHandle serverHandle = await StartDirectTcpServerAsync(
                sharePath,
                port,
                cancellationToken,
                primaryShareBackend: backendFactory?.Invoke(sharePath)).ConfigureAwait(false);

            try
            {
                await using OpenCifsClient client = new OpenCifsClientBuilder()
                    .WithServer("127.0.0.1", port)
                    .WithDialectRange(SmbDialect.Smb2002, maximumDialect)
                    .Build();
                await client.ConnectAsync(CreateCredential(), cancellationToken).ConfigureAwait(false);
                await using OpenCifsShareSession share = await client.OpenShareAsync(TestEnvironmentDefaults.DefaultShareName, cancellationToken).ConfigureAwait(false);
                await body(client, share, sharePath).ConfigureAwait(false);
            }
            finally
            {
                await StopDirectTcpServerAsync(serverHandle.CancellationTokenSource, serverHandle.ServerTask).ConfigureAwait(false);

                try
                {
                    if (Directory.Exists(sharePath))
                    {
                        Directory.Delete(sharePath, recursive: true);
                    }
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        /// <summary>
        /// Create a deterministic payload whose bytes vary with position so truncation and misplacement are detectable.
        /// </summary>
        /// <param name="length">Payload length.</param>
        /// <param name="seed">Seed mixed into every byte.</param>
        /// <returns>Payload bytes.</returns>
        internal static byte[] CreatePatternBytes(int length, int seed = 0)
        {
            byte[] bytes = new byte[length];

            for (int index = 0; index < bytes.Length; index++)
            {
                bytes[index] = unchecked((byte)((index * 31) + (index >> 8) + seed));
            }

            return bytes;
        }

        /// <summary>
        /// Build a long, unique file name used to force directory listings across several QUERY_DIRECTORY pages.
        /// </summary>
        /// <param name="prefix">Name prefix.</param>
        /// <param name="index">Entry index.</param>
        /// <param name="extension">File extension including the leading dot.</param>
        /// <returns>File name.</returns>
        internal static string CreateLongEntryName(string prefix, int index, string extension)
        {
            return prefix + "-" + new string('x', 96) + "-" + index.ToString("D5", System.Globalization.CultureInfo.InvariantCulture) + extension;
        }

        /// <summary>
        /// Read an entire stream into memory.
        /// </summary>
        /// <param name="stream">Source stream.</param>
        /// <param name="bufferSize">Read buffer size.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>Stream contents.</returns>
        internal static async Task<byte[]> ReadToEndAsync(Stream stream, int bufferSize, CancellationToken cancellationToken)
        {
            using MemoryStream destination = new MemoryStream();
            byte[] buffer = new byte[bufferSize];

            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false);

                if (read == 0)
                {
                    break;
                }

                destination.Write(buffer, 0, read);
            }

            return destination.ToArray();
        }

        /// <summary>
        /// Collect the set of file names from directory entries.
        /// </summary>
        /// <param name="entries">Directory entries.</param>
        /// <returns>Case-insensitive name set.</returns>
        internal static HashSet<string> GetNames(OpenCifsClientDirectoryEntry[] entries)
        {
            HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int index = 0; index < entries.Length; index++)
            {
                names.Add(entries[index].FileName);
            }

            return names;
        }
    }

    /// <summary>
    /// Read-only, non-seekable stream wrapper used to prove streamed uploads do not require seekable sources.
    /// </summary>
    internal sealed class NonSeekableReadStream : Stream
    {
        /// <summary>
        /// Initialize the wrapper.
        /// </summary>
        /// <param name="data">Backing bytes.</param>
        /// <param name="maximumReadLength">Maximum bytes returned per read so callers must loop.</param>
        internal NonSeekableReadStream(byte[] data, int maximumReadLength)
        {
            _Inner = new MemoryStream(data, writable: false);
            _MaximumReadLength = maximumReadLength;
        }

        /// <inheritdoc />
        public override bool CanRead
        {
            get
            {
                return true;
            }
        }

        /// <inheritdoc />
        public override bool CanSeek
        {
            get
            {
                return false;
            }
        }

        /// <inheritdoc />
        public override bool CanWrite
        {
            get
            {
                return false;
            }
        }

        /// <inheritdoc />
        public override long Length
        {
            get
            {
                throw new NotSupportedException("Length is not supported by the non-seekable test stream.");
            }
        }

        /// <inheritdoc />
        public override long Position
        {
            get
            {
                throw new NotSupportedException("Position is not supported by the non-seekable test stream.");
            }
            set
            {
                throw new NotSupportedException("Position is not supported by the non-seekable test stream.");
            }
        }

        /// <inheritdoc />
        public override void Flush()
        {
        }

        /// <inheritdoc />
        public override int Read(byte[] buffer, int offset, int count)
        {
            return _Inner.Read(buffer, offset, Math.Min(count, _MaximumReadLength));
        }

        /// <inheritdoc />
        public override long Seek(long offset, SeekOrigin origin)
        {
            throw new NotSupportedException("Seek is not supported by the non-seekable test stream.");
        }

        /// <inheritdoc />
        public override void SetLength(long value)
        {
            throw new NotSupportedException("SetLength is not supported by the non-seekable test stream.");
        }

        /// <inheritdoc />
        public override void Write(byte[] buffer, int offset, int count)
        {
            throw new NotSupportedException("Write is not supported by the non-seekable test stream.");
        }

        /// <inheritdoc />
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _Inner.Dispose();
            }

            base.Dispose(disposing);
        }

        private readonly MemoryStream _Inner;
        private readonly int _MaximumReadLength;
    }
}
