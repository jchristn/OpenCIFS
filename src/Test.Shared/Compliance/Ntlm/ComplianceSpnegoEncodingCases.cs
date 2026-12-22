namespace OpenCIFS.Compliance.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Security;

    /// <summary>
    /// SPNEGO NegTokenInit and NegTokenResp DER encodings ([RFC4178] 4.2, [MS-SPNG] 2.2) against hand-built bytes.
    /// </summary>
    internal static class ComplianceSpnegoEncodingCases
    {
        internal static void Add(List<ComplianceNtlmItem> items)
        {
            items.Add(ComplianceNtlmItem.Sync("SPNEGO.NEG_TOKEN_INIT", "NegTokenInit", "NegTokenInit in the InitialContextToken wrapper, mechTypes, mechToken, mechListMIC", "[RFC4178] 4.2.1, [RFC2743] 3.1, [MS-SPNG] 2.2.1", NegTokenInit));
            items.Add(ComplianceNtlmItem.Sync("SPNEGO.NEG_TOKEN_RESP", "NegTokenResp", "NegTokenResp negState, supportedMech, responseToken, mechListMIC", "[RFC4178] 4.2.2, [MS-SPNG] 2.2", NegTokenResp));
        }

        private static byte[] H(string hex)
        {
            return ComplianceEncodingAssert.FromHex(hex);
        }

        private static void NegTokenInit()
        {
            const string What = "NegTokenInit";
            byte[] literal = H("6023" + "06062b0601050502" + "a019" + "3017" + "a00e" + "300c" + "060a2b06010401823702020a" + "a205" + "0403010203");
            SpnegoNegTokenInit token = new SpnegoNegTokenInit
            {
                MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm },
                MechanismToken = H("010203")
            };
            ComplianceEncodingAssert.Bytes(literal, SpnegoTokenCodec.EncodeNegTokenInit(token), What + " (NTLM, optimistic token)");
            ComplianceEncodingAssert.Bytes(literal, ComplianceDer.NegTokenInit(new byte[][] { ComplianceDer.NtlmOid }, H("010203"), null), What + " harness builder");
            ComplianceEncodingAssert.Bytes(literal.AsSpan(10).ToArray(), SpnegoTokenCodec.EncodeNegTokenInit(token, includeGssApiWrapper: false), What + " without the GSS-API wrapper");

            SpnegoNegTokenInit parsed = SpnegoTokenCodec.DecodeNegTokenInit(literal);
            ComplianceEncodingAssert.Field(1, parsed.MechanismTypes.Length, What, "mechTypes count");
            ComplianceEncodingAssert.Field(SpnegoMechanismOid.Ntlm, parsed.MechanismTypes[0], What, "mechTypes[0]");
            ComplianceEncodingAssert.FieldBytes(H("010203"), parsed.MechanismToken ?? new byte[0], What, "mechToken");
            TestAssertions.True(parsed.RequestFlags == null && parsed.MechanismListMic == null, What + ": absent reqFlags and mechListMIC decode as absent.");
            ComplianceEncodingAssert.Field(SpnegoMechanismOid.Ntlm, SpnegoTokenCodec.DecodeNegTokenInit(literal.AsSpan(10).ToArray()).MechanismTypes[0], What, "mechTypes[0] without wrapper");

            byte[][] mechs = new byte[][] { ComplianceDer.MicrosoftKerberosOid, ComplianceDer.KerberosOid, ComplianceDer.NtlmOid };
            byte[] mic = ComplianceEncodingAssert.Sequence(16, 0x40);
            byte[] three = ComplianceDer.NegTokenInit(mechs, null, mic);
            SpnegoNegTokenInit threeToken = new SpnegoNegTokenInit
            {
                MechanismTypes = new string[] { SpnegoMechanismOid.MicrosoftKerberos, SpnegoMechanismOid.Kerberos, SpnegoMechanismOid.Ntlm },
                MechanismListMic = mic
            };
            ComplianceEncodingAssert.Bytes(three, SpnegoTokenCodec.EncodeNegTokenInit(threeToken), What + " (three mechTypes, mechListMIC, no mechToken)");
            SpnegoNegTokenInit threeParsed = SpnegoTokenCodec.DecodeNegTokenInit(three);
            ComplianceEncodingAssert.Field(SpnegoMechanismOid.MicrosoftKerberos, threeParsed.MechanismTypes[0], What, "mechTypes[0] (preference order kept)");
            ComplianceEncodingAssert.FieldBytes(mic, threeParsed.MechanismListMic ?? new byte[0], What, "mechListMIC");

            // A 300-byte mechToken takes the long length form.
            byte[] big = ComplianceEncodingAssert.Filled(300, 0x5A);
            byte[] bigExpected = ComplianceDer.NegTokenInit(new byte[][] { ComplianceDer.NtlmOid }, big, null);
            ComplianceEncodingAssert.Field((byte)0x82, bigExpected[1], What, "harness long-form length");
            ComplianceEncodingAssert.Bytes(bigExpected, SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit { MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm }, MechanismToken = big }), What + " with a long-form length");

            byte[] wrongOid = (byte[])literal.Clone();
            wrongOid[9] = 0x03;
            ComplianceEncodingAssert.Rejects(() => SpnegoTokenCodec.DecodeNegTokenInit(wrongOid), What, "a wrapper whose thisMech is not 1.3.6.1.5.5.2");
            ComplianceEncodingAssert.Rejects(() => SpnegoTokenCodec.DecodeNegTokenInit(literal.AsSpan(0, literal.Length - 1).ToArray()), What, "a truncated token");
        }

        private static void NegTokenResp()
        {
            const string What = "NegTokenResp";
            byte[] literal = H("a11c" + "301a" + "a003" + "0a0101" + "a10c" + "060a2b06010401823702020a" + "a205" + "0403010203");
            SpnegoNegTokenResp token = new SpnegoNegTokenResp
            {
                NegotiationState = SpnegoNegState.AcceptIncomplete,
                SupportedMechanism = SpnegoMechanismOid.Ntlm,
                ResponseToken = H("010203")
            };
            ComplianceEncodingAssert.Bytes(literal, SpnegoTokenCodec.EncodeNegTokenResp(token), What + " (accept-incomplete, NTLM, responseToken)");
            ComplianceEncodingAssert.Bytes(literal, ComplianceDer.NegTokenResp(1, ComplianceDer.NtlmOid, H("010203"), null), What + " harness builder");
            SpnegoNegTokenResp parsed = SpnegoTokenCodec.DecodeNegTokenResp(literal);
            ComplianceEncodingAssert.Field((SpnegoNegState?)SpnegoNegState.AcceptIncomplete, parsed.NegotiationState, What, "negState");
            ComplianceEncodingAssert.Field(SpnegoMechanismOid.Ntlm, parsed.SupportedMechanism, What, "supportedMech");
            ComplianceEncodingAssert.FieldBytes(H("010203"), parsed.ResponseToken ?? new byte[0], What, "responseToken");

            byte[] mic = ComplianceEncodingAssert.Sequence(16, 0x01);
            byte[] complete = ComplianceDer.NegTokenResp(0, null, null, mic);
            ComplianceEncodingAssert.Bytes(H("a11b" + "3019" + "a003" + "0a0100" + "a312" + "0410" + ComplianceEncodingAssert.Hex(mic)), complete, What + " harness accept-completed with mechListMIC");
            ComplianceEncodingAssert.Bytes(complete, SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { NegotiationState = SpnegoNegState.AcceptCompleted, MechanismListMic = mic }), What + " (accept-completed, mechListMIC)");
            ComplianceEncodingAssert.FieldBytes(mic, SpnegoTokenCodec.DecodeNegTokenResp(complete).MechanismListMic ?? new byte[0], What, "mechListMIC");

            byte[] reject = H("a107" + "3005" + "a003" + "0a0102");
            ComplianceEncodingAssert.Bytes(reject, SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { NegotiationState = SpnegoNegState.Reject }), What + " (reject)");
            ComplianceEncodingAssert.Field((SpnegoNegState?)SpnegoNegState.Reject, SpnegoTokenCodec.DecodeNegTokenResp(reject).NegotiationState, What, "negState reject");

            // The client's last leg: responseToken only, negState absent ([RFC4178] 4.2.2 makes it optional after the first reply).
            byte[] last = ComplianceDer.NegTokenResp(null, null, H("0a0b"), null);
            ComplianceEncodingAssert.Bytes(H("a108" + "3006" + "a204" + "04020a0b"), last, What + " harness responseToken only");
            ComplianceEncodingAssert.Bytes(last, SpnegoTokenCodec.EncodeNegTokenResp(new SpnegoNegTokenResp { ResponseToken = H("0a0b") }), What + " (responseToken only)");
            TestAssertions.True(SpnegoTokenCodec.DecodeNegTokenResp(last).NegotiationState == null, What + ": an absent negState decodes as absent.");
            ComplianceEncodingAssert.Rejects(() => SpnegoTokenCodec.DecodeNegTokenResp(H("a0073005a0030a0101")), What, "a negTokenInit [0] choice where negTokenResp [1] is expected");
        }
    }
}
