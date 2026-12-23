namespace OpenCIFS.Server
{
    using System;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;

    /// <summary>
    /// Directory lease breaks of one request packet that are sent after the packet's response. A PARENT_OBJECT break
    /// ([MS-FSA] 2.1.4.12) never makes the operation wait, so the operation completes first and its response reaches
    /// the client ahead of the break, as on other servers. Once the packet's response is written the list is closed,
    /// and a break added later (by a request that went asynchronous) is sent at once.
    /// </summary>
    internal sealed class OpenCifsServerDeferredDirectoryBreaks
    {
        private readonly object _Lock = new object();
        private readonly List<Func<CancellationToken, Task>> _Breaks = new List<Func<CancellationToken, Task>>();
        private bool _Closed;

        /// <summary>
        /// Add a break to send after the response. Returns <c>false</c> when the response was already written.
        /// </summary>
        public bool TryAdd(Func<CancellationToken, Task> breakAction)
        {
            if (breakAction == null)
            {
                throw new ArgumentNullException(nameof(breakAction));
            }

            lock (_Lock)
            {
                if (_Closed)
                {
                    return false;
                }

                _Breaks.Add(breakAction);
                return true;
            }
        }

        /// <summary>
        /// Close the list and return the breaks added to it, in the order they were added.
        /// </summary>
        public List<Func<CancellationToken, Task>> Close()
        {
            lock (_Lock)
            {
                _Closed = true;
                List<Func<CancellationToken, Task>> breaks = new List<Func<CancellationToken, Task>>(_Breaks);
                _Breaks.Clear();
                return breaks;
            }
        }
    }
}
