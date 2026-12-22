namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Protocol;

    /// <summary>
    /// A <see cref="HostileServer" /> hook that changes responses to one command once the test arms it, either the
    /// first such response only or every one after arming.
    /// </summary>
    internal sealed class HostileServerTrigger
    {
        private readonly Smb2Command? _Command;
        private readonly bool _Once;
        private readonly Func<HostileServer, HostileServerResponse, CancellationToken, Task> _Action;

        internal HostileServerTrigger(Smb2Command? command, bool once, bool armed, Func<HostileServer, HostileServerResponse, CancellationToken, Task> action)
        {
            _Command = command;
            _Once = once;
            Armed = armed;
            _Action = action;
        }

        /// <summary>
        /// Whether responses are changed. Set it once the client is connected to leave the setup alone.
        /// </summary>
        internal bool Armed
        {
            get
            {
                return Volatile.Read(ref _Armed);
            }
            set
            {
                Volatile.Write(ref _Armed, value);
            }
        }

        /// <summary>
        /// How many responses were changed.
        /// </summary>
        internal int Fired => _Fired;

        internal Task HookAsync(HostileServer server, HostileServerResponse response, CancellationToken token)
        {
            if (!Armed || (_Command.HasValue && response.Command != _Command.Value))
            {
                return Task.CompletedTask;
            }

            if (_Once && Interlocked.Increment(ref _Fired) > 1)
            {
                return Task.CompletedTask;
            }

            if (!_Once)
            {
                Interlocked.Increment(ref _Fired);
            }

            return _Action(server, response, token);
        }

        /// <summary>
        /// Require that the trigger changed at least one response (otherwise the case did not test anything).
        /// </summary>
        internal void RequireFired(string what)
        {
            if (_Fired == 0)
            {
                throw new InvalidOperationException("The server never changed a response for " + what + "; the case exercised nothing.");
            }
        }

        private int _Fired;
        private bool _Armed;
    }
}
