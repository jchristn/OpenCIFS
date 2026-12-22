namespace OpenCIFS.Compliance.Tests.Shared
{
    using System.Collections.Generic;
    using OpenCIFS.Protocol;

    /// <summary>
    /// OPLOCK_BREAK notification, acknowledgment and response ([MS-SMB2] 2.2.23.1, 2.2.24.1, 2.2.25.1) and LEASE_BREAK
    /// notification, acknowledgment and response (2.2.23.2, 2.2.24.2, 2.2.25.2).
    /// </summary>
    internal static class ComplianceEncodingBreaks
    {
        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.OPLOCK_BREAK", "OplockBreak", "SMB2 OPLOCK_BREAK notification, acknowledgment and response (StructureSize 24, OplockLevel, FileId)", "[MS-SMB2] 2.2.23.1, 2.2.24.1, 2.2.25.1", ComplianceCatalog.AllDialects, dialect => OplockBreak()));
            items.Add(new ComplianceEncodingItem("ENC.LEASE_BREAK", "LeaseBreak", "SMB2 LEASE_BREAK notification (StructureSize 44), acknowledgment and response (StructureSize 36)", "[MS-SMB2] 2.2.23.2, 2.2.24.2, 2.2.25.2", ComplianceCatalog.Smb21AndLater, LeaseBreak));
        }

        private static void OplockBreak()
        {
            byte[] expected = new ComplianceWriter().U16(24).U8(0x01).U8(0).U32(0).U64(0x1234).U64(0x5678).ToArray();

            Smb2OplockBreakNotification notification = new Smb2OplockBreakNotification { OplockLevel = (Smb2OplockLevel)0x01, PersistentFileId = 0x1234, VolatileFileId = 0x5678 };
            ComplianceEncodingAssert.Bytes(expected, notification.ToByteArray(), "OPLOCK_BREAK notification encoding");
            Smb2OplockBreakNotification parsedNotification = Smb2OplockBreakNotification.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2OplockLevel)0x01, parsedNotification.OplockLevel, "OPLOCK_BREAK notification", "OplockLevel (SMB2_OPLOCK_LEVEL_II)");
            ComplianceEncodingAssert.Field(0x1234UL, parsedNotification.PersistentFileId, "OPLOCK_BREAK notification", "FileId.Persistent");
            ComplianceEncodingAssert.Field(0x5678UL, parsedNotification.VolatileFileId, "OPLOCK_BREAK notification", "FileId.Volatile");
            ComplianceEncodingAssert.Bytes(expected, parsedNotification.ToByteArray(), "OPLOCK_BREAK notification round trip");

            Smb2OplockBreakAcknowledgment ack = new Smb2OplockBreakAcknowledgment { OplockLevel = (Smb2OplockLevel)0x01, PersistentFileId = 0x1234, VolatileFileId = 0x5678 };
            ComplianceEncodingAssert.Bytes(expected, ack.ToByteArray(), "OPLOCK_BREAK acknowledgment encoding");
            Smb2OplockBreakAcknowledgment parsedAck = Smb2OplockBreakAcknowledgment.ReadFrom(expected);
            ComplianceEncodingAssert.Field((Smb2OplockLevel)0x01, parsedAck.OplockLevel, "OPLOCK_BREAK acknowledgment", "OplockLevel");
            ComplianceEncodingAssert.Field(0x5678UL, parsedAck.VolatileFileId, "OPLOCK_BREAK acknowledgment", "FileId.Volatile");

            Smb2OplockBreakResponse response = new Smb2OplockBreakResponse { OplockLevel = (Smb2OplockLevel)0x01, PersistentFileId = 0x1234, VolatileFileId = 0x5678 };
            ComplianceEncodingAssert.Bytes(expected, response.ToByteArray(), "OPLOCK_BREAK response encoding");
            Smb2OplockBreakResponse parsedResponse = Smb2OplockBreakResponse.ReadFrom(expected);
            ComplianceEncodingAssert.Field(0x1234UL, parsedResponse.PersistentFileId, "OPLOCK_BREAK response", "FileId.Persistent");
            ComplianceEncodingAssert.Bytes(expected, parsedResponse.ToByteArray(), "OPLOCK_BREAK response round trip");
        }

        private static void LeaseBreak(SmbDialect dialect)
        {
            byte[] key = ComplianceEncodingAssert.Sequence(16, 0x90);
            ushort epoch = ComplianceDialects.IsSmb3(dialect) ? (ushort)3 : (ushort)0;
            byte[] notificationBytes = new ComplianceWriter().U16(44).U16(epoch).U32(0x00000001U).Bytes(key).U32(0x07).U32(0x01).U32(0).U32(0).U32(0).ToArray();
            ComplianceEncodingAssert.Field(44, notificationBytes.Length, "LEASE_BREAK notification", "the body is 44 bytes");
            Smb2LeaseBreakNotification notification = new Smb2LeaseBreakNotification
            {
                NewEpoch = epoch,
                Flags = (Smb2LeaseBreakNotificationFlags)0x01U,
                LeaseKey = key,
                CurrentLeaseState = (Smb2LeaseState)0x07U,
                NewLeaseState = (Smb2LeaseState)0x01U
            };
            ComplianceEncodingAssert.Bytes(notificationBytes, notification.ToByteArray(), "LEASE_BREAK notification encoding");
            Smb2LeaseBreakNotification parsed = Smb2LeaseBreakNotification.ReadFrom(notificationBytes);
            ComplianceEncodingAssert.Field(epoch, parsed.NewEpoch, "LEASE_BREAK notification", "NewEpoch");
            ComplianceEncodingAssert.Field((Smb2LeaseBreakNotificationFlags)0x01U, parsed.Flags, "LEASE_BREAK notification", "Flags (SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED)");
            ComplianceEncodingAssert.FieldBytes(key, parsed.LeaseKey, "LEASE_BREAK notification", "LeaseKey");
            ComplianceEncodingAssert.Field((Smb2LeaseState)0x07U, parsed.CurrentLeaseState, "LEASE_BREAK notification", "CurrentLeaseState");
            ComplianceEncodingAssert.Field((Smb2LeaseState)0x01U, parsed.NewLeaseState, "LEASE_BREAK notification", "NewLeaseState");
            ComplianceEncodingAssert.Bytes(notificationBytes, parsed.ToByteArray(), "LEASE_BREAK notification round trip");

            byte[] ackBytes = new ComplianceWriter().U16(36).U16(0).U32(0).Bytes(key).U32(0x01).U64(0).ToArray();
            Smb2LeaseBreakAcknowledgment ack = new Smb2LeaseBreakAcknowledgment { LeaseKey = key, LeaseState = (Smb2LeaseState)0x01U };
            ComplianceEncodingAssert.Bytes(ackBytes, ack.ToByteArray(), "LEASE_BREAK acknowledgment encoding");
            Smb2LeaseBreakAcknowledgment parsedAck = Smb2LeaseBreakAcknowledgment.ReadFrom(ackBytes);
            ComplianceEncodingAssert.FieldBytes(key, parsedAck.LeaseKey, "LEASE_BREAK acknowledgment", "LeaseKey");
            ComplianceEncodingAssert.Field((Smb2LeaseState)0x01U, parsedAck.LeaseState, "LEASE_BREAK acknowledgment", "LeaseState");
            ComplianceEncodingAssert.Bytes(ackBytes, parsedAck.ToByteArray(), "LEASE_BREAK acknowledgment round trip");

            Smb2LeaseBreakResponse response = new Smb2LeaseBreakResponse { LeaseKey = key, LeaseState = (Smb2LeaseState)0x01U };
            ComplianceEncodingAssert.Bytes(ackBytes, response.ToByteArray(), "LEASE_BREAK response encoding");
            Smb2LeaseBreakResponse parsedResponse = Smb2LeaseBreakResponse.ReadFrom(ackBytes);
            ComplianceEncodingAssert.Field((Smb2LeaseState)0x01U, parsedResponse.LeaseState, "LEASE_BREAK response", "LeaseState");
            ComplianceEncodingAssert.Bytes(ackBytes, parsedResponse.ToByteArray(), "LEASE_BREAK response round trip");
            ComplianceEncodingAssert.Rejects(() => Smb2LeaseBreakAcknowledgment.ReadFrom(new ComplianceWriter().U16(24).Zeros(34).ToArray()), "LEASE_BREAK acknowledgment", "a StructureSize other than 36");
        }
    }
}
