namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;

    /// <summary>
    /// What one run of <see cref="ComplianceClientWorkload" /> through <see cref="ComplianceClientProxy" /> produced:
    /// the decoded traffic and the outcome the client reported for its session.
    /// </summary>
    internal sealed class ComplianceClientCapture
    {
        internal ComplianceClientCapture(SmbDialect dialect, ComplianceClientLane lane, IReadOnlyList<ComplianceClientWireMessage> messages)
        {
            Dialect = dialect;
            Lane = lane;
            Messages = messages;
        }

        internal SmbDialect Dialect { get; }

        internal ComplianceClientLane Lane { get; }

        internal IReadOnlyList<ComplianceClientWireMessage> Messages { get; }

        internal SmbDialect? NegotiatedDialect { get; set; }

        internal SmbCipherAlgorithmId? NegotiatedCipher { get; set; }

        internal SigningAlgorithmId? NegotiatedSigningAlgorithm { get; set; }

        internal bool SessionEncrypted { get; set; }

        internal bool SigningRequired { get; set; }

        internal bool SecureNegotiateValidated { get; set; }

        internal List<ComplianceClientWireMessage> Requests
        {
            get
            {
                List<ComplianceClientWireMessage> requests = new List<ComplianceClientWireMessage>();

                for (int index = 0; index < Messages.Count; index++)
                {
                    if (Messages[index].IsRequest)
                    {
                        requests.Add(Messages[index]);
                    }
                }

                return requests;
            }
        }

        internal List<ComplianceClientWireMessage> RequestsOf(Smb2Command command)
        {
            List<ComplianceClientWireMessage> requests = new List<ComplianceClientWireMessage>();

            for (int index = 0; index < Messages.Count; index++)
            {
                if (Messages[index].IsRequest && Messages[index].Command == command)
                {
                    requests.Add(Messages[index]);
                }
            }

            return requests;
        }

        internal ComplianceClientWireMessage FirstRequest(Smb2Command command)
        {
            List<ComplianceClientWireMessage> requests = RequestsOf(command);

            if (requests.Count == 0)
            {
                throw new ComplianceWireException("The capture holds no " + command + " request." + Environment.NewLine + Describe());
            }

            return requests[0];
        }

        /// <summary>
        /// One line per message, for failure messages.
        /// </summary>
        internal string Describe()
        {
            StringBuilder builder = new StringBuilder();

            for (int index = 0; index < Messages.Count; index++)
            {
                builder.AppendLine(Messages[index].ToString());
            }

            return builder.ToString();
        }
    }
}
