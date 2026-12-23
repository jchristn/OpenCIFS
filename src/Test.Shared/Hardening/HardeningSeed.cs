namespace OpenCIFS.Hardening.Tests.Shared
{
    using OpenCIFS.Protocol;

    /// <summary>
    /// One valid request body that a fuzz target mutates, with the command it belongs to.
    /// </summary>
    internal sealed class HardeningSeed
    {
        internal HardeningSeed(string name, Smb2Command command, byte[] body)
        {
            Name = name;
            Command = command;
            Body = body;
        }

        internal string Name { get; }

        internal Smb2Command Command { get; }

        internal byte[] Body { get; }
    }
}
