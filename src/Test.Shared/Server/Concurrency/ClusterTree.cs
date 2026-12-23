namespace OpenCIFS.Server.Tests.Shared
{
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// A wire connection to one instance of a loopback cluster with an authenticated session and a connected tree.
    /// </summary>
    internal sealed class ClusterTree
    {
        internal ClusterTree(ComplianceConnection connection, uint treeId)
        {
            Connection = connection;
            TreeId = treeId;
        }

        internal ComplianceConnection Connection { get; }

        internal uint TreeId { get; }

        internal ComplianceRequest Request(Smb2Command command, byte[] body)
        {
            return new ComplianceRequest(command, body) { TreeId = TreeId };
        }
    }
}
