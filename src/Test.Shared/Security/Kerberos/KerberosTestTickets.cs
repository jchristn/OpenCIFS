namespace OpenCIFS.Security.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Security;

    /// <summary>
    /// Issues Kerberos service tickets the way a KDC would (RFC 4120 section 3.3), so that the server's acceptor can be
    /// tested without a KDC: a ticket for <c>cifs/opencifs.test@OPENCIFS.TEST</c> encrypted in a known service key.
    /// </summary>
    internal static class KerberosTestTickets
    {
        internal const string Realm = "OPENCIFS.TEST";

        internal const string ServiceHost = "opencifs.test";

        internal const string ClientUser = "alice";

        internal const uint ServiceKeyVersion = 2;

        private const int TicketKeyUsage = 2;

        internal static readonly KerberosEncryptionType[] AesTypes = new KerberosEncryptionType[]
        {
            KerberosEncryptionType.Aes256CtsHmacSha196,
            KerberosEncryptionType.Aes128CtsHmacSha196,
            KerberosEncryptionType.Aes256CtsHmacSha384192,
            KerberosEncryptionType.Aes128CtsHmacSha256128
        };

        internal static KerberosPrincipalName ServicePrincipal => new KerberosPrincipalName(KerberosPrincipalName.NameServiceInstance, new string[] { "cifs", ServiceHost });

        internal static KerberosPrincipalName ClientPrincipal => new KerberosPrincipalName(KerberosPrincipalName.NamePrincipal, new string[] { ClientUser });

        /// <summary>
        /// A random service key of the given type.
        /// </summary>
        internal static KerberosKey CreateServiceKey(KerberosEncryptionType type, uint keyVersion = ServiceKeyVersion)
        {
            return new KerberosKey(type, KerberosCryptography.GenerateRandomKey(type), keyVersion);
        }

        /// <summary>
        /// Keytab entries for the service principal.
        /// </summary>
        internal static List<KerberosKeytabEntry> CreateKeytab(IEnumerable<KerberosKey> keys)
        {
            List<KerberosKeytabEntry> entries = new List<KerberosKeytabEntry>();

            foreach (KerberosKey key in keys)
            {
                entries.Add(new KerberosKeytabEntry(Realm, ServicePrincipal, key, DateTimeOffset.UtcNow));
            }

            return entries;
        }

        /// <summary>
        /// Issue a service ticket.
        /// </summary>
        /// <param name="serviceKey">Key the ticket is encrypted in.</param>
        /// <param name="sessionKeyType">Session key type. Default: the service key type.</param>
        /// <param name="startTime">Ticket start time. Default: none (the auth time).</param>
        /// <param name="endTime">Ticket end time. Default: ten hours from now.</param>
        /// <param name="ticketEncryptionTypeOverride">Encryption type written into the ticket in place of the real one.</param>
        /// <param name="tamper">Flip one ciphertext byte.</param>
        /// <param name="flags">Ticket flags.</param>
        /// <returns>The credential a client would hold.</returns>
        internal static KerberosCredential Issue(
            KerberosKey serviceKey,
            KerberosEncryptionType? sessionKeyType = null,
            DateTimeOffset? startTime = null,
            DateTimeOffset? endTime = null,
            int? ticketEncryptionTypeOverride = null,
            bool tamper = false,
            uint flags = 0)
        {
            DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            KerberosEncryptionType keyType = sessionKeyType ?? serviceKey.EncryptionType;
            KerberosKey sessionKey = new KerberosKey(keyType, KerberosCryptography.GenerateRandomKey(keyType));
            DateTimeOffset end = endTime ?? now.AddHours(10);
            KerberosEncTicketPart part = new KerberosEncTicketPart
            {
                Flags = flags,
                SessionKey = sessionKey,
                ClientRealm = Realm,
                ClientName = ClientPrincipal,
                AuthTime = now,
                StartTime = startTime,
                EndTime = end
            };
            byte[] cipher = KerberosCryptography.Encrypt(serviceKey.EncryptionType, serviceKey.KeyValue.ToArray(), TicketKeyUsage, KerberosMessageCodec.EncodeEncTicketPart(part));

            if (tamper)
            {
                cipher[cipher.Length / 2] ^= 0x5A;
            }

            KerberosTicket ticket = new KerberosTicket
            {
                Realm = Realm,
                ServerName = ServicePrincipal,
                EncryptedPart = new KerberosEncryptedData
                {
                    EncryptionType = ticketEncryptionTypeOverride ?? (int)serviceKey.EncryptionType,
                    KeyVersionNumber = serviceKey.KeyVersionNumber,
                    Cipher = cipher
                }
            };
            return new KerberosCredential(Realm, ClientPrincipal, Realm, ServicePrincipal, KerberosMessageCodec.EncodeTicket(ticket), sessionKey, now, startTime ?? now, end);
        }
    }
}
