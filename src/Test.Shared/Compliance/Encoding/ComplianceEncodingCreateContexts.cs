namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Text;
    using OpenCIFS.Protocol;

    /// <summary>
    /// The typed create contexts the library models: DHnQ, DHnC ([MS-SMB2] 2.2.13.2.3, 2.2.13.2.4, 2.2.14.2.3),
    /// RqLs version 1 (2.2.13.2.8, 2.2.14.2.10) and DH2Q, DH2C (2.2.13.2.11, 2.2.13.2.12, 2.2.14.2.12). Each is
    /// checked as a whole SMB2_CREATE_CONTEXT: name, data layout and the 8-byte aligned DataOffset.
    /// </summary>
    internal static class ComplianceEncodingCreateContexts
    {
        private static readonly Guid CreateGuid = new Guid("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");

        internal static void Add(List<ComplianceEncodingItem> items)
        {
            items.Add(new ComplianceEncodingItem("ENC.CREATE_CONTEXT.DHNQ", "CreateContextDurableRequest", "SMB2_CREATE_DURABLE_HANDLE_REQUEST (DHnQ, 16 reserved bytes) and its 8-byte response", "[MS-SMB2] 2.2.13.2.3, 2.2.14.2.3", ComplianceCatalog.AllDialects, dialect => DurableRequest()));
            items.Add(new ComplianceEncodingItem("ENC.CREATE_CONTEXT.DHNC", "CreateContextDurableReconnect", "SMB2_CREATE_DURABLE_HANDLE_RECONNECT (DHnC, 16-byte FileId)", "[MS-SMB2] 2.2.13.2.4", ComplianceCatalog.AllDialects, dialect => DurableReconnect()));
            items.Add(new ComplianceEncodingItem("ENC.CREATE_CONTEXT.RQLS_V1", "CreateContextLeaseV1", "SMB2_CREATE_REQUEST_LEASE and SMB2_CREATE_RESPONSE_LEASE (RqLs version 1, 32 bytes)", "[MS-SMB2] 2.2.13.2.8, 2.2.14.2.10", ComplianceCatalog.Smb21AndLater, dialect => LeaseV1()));
            items.Add(new ComplianceEncodingItem("ENC.CREATE_CONTEXT.DH2Q", "CreateContextDurableV2Request", "SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2 (DH2Q, 32 bytes) and its 8-byte response", "[MS-SMB2] 2.2.13.2.11, 2.2.14.2.12", ComplianceCatalog.Smb3x, dialect => DurableV2Request()));
            items.Add(new ComplianceEncodingItem("ENC.CREATE_CONTEXT.DH2C", "CreateContextDurableV2Reconnect", "SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2 (DH2C, 36 bytes)", "[MS-SMB2] 2.2.13.2.12", ComplianceCatalog.Smb3x, dialect => DurableV2Reconnect()));
        }

        private static void Whole(Smb2CreateContext context, string name, byte[] data, string what)
        {
            ComplianceEncodingAssert.FieldBytes(Encoding.ASCII.GetBytes(name), context.Name, what, "Name");
            ComplianceEncodingAssert.FieldBytes(data, context.Data, what, "Data");
            byte[] expected = ComplianceEncodingCreate.Context(name, data, true);
            ComplianceEncodingAssert.Bytes(expected, Smb2CreateContextCodec.Encode(new List<Smb2CreateContext> { context }), what + " as an SMB2_CREATE_CONTEXT (DataOffset 24)");
            Smb2CreateContext[] parsed = Smb2CreateContextCodec.Decode(expected);
            ComplianceEncodingAssert.FieldBytes(data, parsed[0].Data, what, "decoded Data");
        }

        private static void DurableRequest()
        {
            Smb2CreateContext request = Smb2DurableHandleRequestContext.Create();
            Whole(request, "DHnQ", new byte[16], "SMB2_CREATE_DURABLE_HANDLE_REQUEST");
            Smb2DurableHandleRequestContext.Validate(request);
            ComplianceEncodingAssert.Rejects(() => Smb2DurableHandleRequestContext.Validate(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("DHnQ"), Data = new byte[8] }), "SMB2_CREATE_DURABLE_HANDLE_REQUEST", "a payload other than 16 bytes");
            Smb2CreateContext response = Smb2DurableHandleResponseContext.Create();
            Whole(response, "DHnQ", new byte[8], "SMB2_CREATE_DURABLE_HANDLE_RESPONSE");
            Smb2DurableHandleResponseContext.Validate(response);
        }

        private static void DurableReconnect()
        {
            const string What = "SMB2_CREATE_DURABLE_HANDLE_RECONNECT";
            byte[] data = new ComplianceWriter().U64(0x1111222233334444UL).U64(0x5555666677778888UL).ToArray();
            Smb2DurableHandleReconnectContext context = new Smb2DurableHandleReconnectContext { PersistentFileId = 0x1111222233334444UL, VolatileFileId = 0x5555666677778888UL };
            Smb2CreateContext generic = context.ToCreateContext();
            Whole(generic, "DHnC", data, What);
            Smb2DurableHandleReconnectContext parsed = Smb2DurableHandleReconnectContext.ReadFrom(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("DHnC"), Data = data });
            ComplianceEncodingAssert.Field(0x1111222233334444UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(0x5555666677778888UL, parsed.VolatileFileId, What, "FileId.Volatile");
        }

        private static void LeaseV1()
        {
            const string What = "SMB2_CREATE_REQUEST_LEASE";
            byte[] key = ComplianceEncodingAssert.Sequence(16, 0xC0);
            byte[] data = new ComplianceWriter().Bytes(key).U32(0x00000007U).U32(0).U64(0).ToArray();
            Smb2CreateRequestLeaseContext request = new Smb2CreateRequestLeaseContext { LeaseKey = key, LeaseState = (Smb2LeaseState)0x07U };
            Whole(request.ToCreateContext(), "RqLs", data, What);
            Smb2CreateRequestLeaseContext parsed = Smb2CreateRequestLeaseContext.ReadFrom(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("RqLs"), Data = data });
            ComplianceEncodingAssert.FieldBytes(key, parsed.LeaseKey, What, "LeaseKey");
            ComplianceEncodingAssert.Field((Smb2LeaseState)0x07U, parsed.LeaseState, What, "LeaseState (R|H|W)");
            ComplianceEncodingAssert.Field(0U, parsed.LeaseFlags, What, "LeaseFlags");
            ComplianceEncodingAssert.Field(0UL, parsed.LeaseDuration, What, "LeaseDuration");

            const string Response = "SMB2_CREATE_RESPONSE_LEASE";
            byte[] responseData = new ComplianceWriter().Bytes(key).U32(0x00000003U).U32(0x00000002U).U64(0).ToArray();
            Smb2CreateResponseLeaseContext response = new Smb2CreateResponseLeaseContext { LeaseKey = key, LeaseState = (Smb2LeaseState)0x03U, LeaseFlags = (Smb2LeaseFlags)0x02U };
            Whole(response.ToCreateContext(), "RqLs", responseData, Response);
            Smb2CreateResponseLeaseContext parsedResponse = Smb2CreateResponseLeaseContext.ReadFrom(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("RqLs"), Data = responseData });
            ComplianceEncodingAssert.Field((Smb2LeaseState)0x03U, parsedResponse.LeaseState, Response, "LeaseState (R|H)");
            ComplianceEncodingAssert.Field((Smb2LeaseFlags)0x02U, parsedResponse.LeaseFlags, Response, "LeaseFlags (SMB2_LEASE_FLAG_BREAK_IN_PROGRESS)");
        }

        private static void DurableV2Request()
        {
            const string What = "SMB2_CREATE_DURABLE_HANDLE_REQUEST_V2";
            byte[] data = new ComplianceWriter().U32(60000).U32(0x00000002U).Zeros(8).Guid(CreateGuid).ToArray();
            Smb2DurableHandleRequestV2Context request = new Smb2DurableHandleRequestV2Context { Timeout = 60000, Flags = (Smb2DurableHandleFlags)0x2U, CreateGuid = CreateGuid };
            Whole(request.ToCreateContext(), "DH2Q", data, What);
            Smb2DurableHandleRequestV2Context parsed = Smb2DurableHandleRequestV2Context.ReadFrom(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("DH2Q"), Data = data });
            ComplianceEncodingAssert.Field(60000U, parsed.Timeout, What, "Timeout");
            ComplianceEncodingAssert.Field((Smb2DurableHandleFlags)0x2U, parsed.Flags, What, "Flags (SMB2_DHANDLE_FLAG_PERSISTENT)");
            ComplianceEncodingAssert.Field(CreateGuid, parsed.CreateGuid, What, "CreateGuid");

            const string Response = "SMB2_CREATE_DURABLE_HANDLE_RESPONSE_V2";
            byte[] responseData = new ComplianceWriter().U32(60000).U32(0x00000002U).ToArray();
            Smb2DurableHandleResponseV2Context response = new Smb2DurableHandleResponseV2Context { Timeout = 60000, Flags = (Smb2DurableHandleFlags)0x2U };
            Whole(response.ToCreateContext(), "DH2Q", responseData, Response);
            Smb2DurableHandleResponseV2Context parsedResponse = Smb2DurableHandleResponseV2Context.ReadFrom(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("DH2Q"), Data = responseData });
            ComplianceEncodingAssert.Field(60000U, parsedResponse.Timeout, Response, "Timeout");
        }

        private static void DurableV2Reconnect()
        {
            const string What = "SMB2_CREATE_DURABLE_HANDLE_RECONNECT_V2";
            byte[] data = new ComplianceWriter().U64(0x10).U64(0x20).Guid(CreateGuid).U32(0x00000002U).ToArray();
            Smb2DurableHandleReconnectV2Context context = new Smb2DurableHandleReconnectV2Context { PersistentFileId = 0x10, VolatileFileId = 0x20, CreateGuid = CreateGuid, Flags = (Smb2DurableHandleFlags)0x2U };
            Whole(context.ToCreateContext(), "DH2C", data, What);
            Smb2DurableHandleReconnectV2Context parsed = Smb2DurableHandleReconnectV2Context.ReadFrom(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("DH2C"), Data = data });
            ComplianceEncodingAssert.Field(0x10UL, parsed.PersistentFileId, What, "FileId.Persistent");
            ComplianceEncodingAssert.Field(0x20UL, parsed.VolatileFileId, What, "FileId.Volatile");
            ComplianceEncodingAssert.Field(CreateGuid, parsed.CreateGuid, What, "CreateGuid");
            ComplianceEncodingAssert.Field((Smb2DurableHandleFlags)0x2U, parsed.Flags, What, "Flags");
            ComplianceEncodingAssert.Rejects(() => Smb2DurableHandleReconnectV2Context.ReadFrom(new Smb2CreateContext { Name = Encoding.ASCII.GetBytes("DH2C"), Data = new byte[32] }), What, "a payload other than 36 bytes");
        }
    }
}
