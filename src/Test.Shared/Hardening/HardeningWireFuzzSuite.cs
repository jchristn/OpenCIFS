namespace OpenCIFS.Hardening.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.Diagnostics;
    using System.Globalization;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;
    using OpenCIFS.Security;
    using OpenCIFS.Server;
    using Touchstone.Core;

    /// <summary>
    /// Seeded fuzzing of the server over real connections ([MS-SMB2] 3.3.5.2): mutated NEGOTIATE requests and
    /// negotiate context lists, SPNEGO and NTLM session-setup tokens, every post-authentication command (with CREATE
    /// context chains), SMB2 headers, compound chains (NextCommand loops, misalignment, overlap, mixed related
    /// flags), direct-TCP framing, and SMB3 transform headers (OriginalMessageSize, nonce reuse, truncated
    /// signatures, flags, session identifiers) and compression transform headers. See
    /// <see cref="HardeningWireFuzzer" /> for what each frame is checked for. Iterations per target: 400 by default,
    /// <see cref="HardeningFuzzSettings.IterationsVariable" /> for long runs.
    /// </summary>
    internal static class HardeningWireFuzzSuite
    {
        internal const string SuiteId = "Hardening-WireFuzz";

        private const int CiIterations = 400;

        /// <summary>
        /// <c>OPENCIFS_FUZZ_ISOLATE=1</c> gives every mutated command its own connection and checks after each that
        /// the server released everything, to find which input leaks.
        /// </summary>
        private static bool Isolate
        {
            get
            {
                return Environment.GetEnvironmentVariable("OPENCIFS_FUZZ_ISOLATE") == "1";
            }
        }

        internal static TestSuiteDescriptor Create()
        {
            return new TestSuiteDescriptor(
                suiteId: SuiteId,
                displayName: "Seeded server fuzzing over the wire",
                cases: new List<TestCaseDescriptor>
                {
                    Case("Negotiate", "Mutated NEGOTIATE requests (dialects, contexts, header fields) are answered or disconnected, never hang or fault", NegotiateAsync),
                    Case("SessionSetup", "Mutated SPNEGO NegTokenInit and NegTokenResp, NTLM NEGOTIATE and AUTHENTICATE tokens (AV pairs, ASN.1 lengths) are answered or disconnected", SessionSetupAsync),
                    Case("Commands-SMB2_1", "Mutated bodies of every post-authentication command on SMB 2.1 are answered with an error or disconnected", token => CommandsAsync(SmbDialect.Smb21, token)),
                    Case("Commands-SMB3_1_1", "Mutated bodies of every post-authentication command on SMB 3.1.1 are answered with an error or disconnected", token => CommandsAsync(SmbDialect.Smb311, token)),
                    Case("Headers", "Mutated SMB2 headers (StructureSize, Command, CreditCharge, Flags, MessageId, NextCommand, SessionId, TreeId) are answered or disconnected", HeadersAsync),
                    Case("Compounds", "Mutated compound chains (NextCommand loops, misalignment, overlap, related flags, huge counts) are answered or disconnected", CompoundsAsync),
                    Case("Framing", "Malformed direct-TCP frames (length past the buffer, zero length, bad first byte, huge length) disconnect", FramingAsync),
                    Case("Transform", "Mutated SMB3 TRANSFORM_HEADER frames (OriginalMessageSize, nonce reuse, truncated signature, flags, session) and compression headers disconnect", TransformAsync)
                });
        }

        private static TestCaseDescriptor Case(string caseId, string displayName, Func<CancellationToken, Task> run)
        {
            return new TestCaseDescriptor(SuiteId, caseId, displayName, run, new[] { "fuzz" });
        }

        private static async Task NegotiateAsync(CancellationToken token)
        {
            await RunAsync("Negotiate", null, async (fuzzer, random, iterations) =>
            {
                byte[][] seeds = new byte[][] { HardeningSeeds.Negotiate311(), HardeningSeeds.NegotiateLegacy() };

                for (int iteration = 0; iteration < iterations; iteration++)
                {
                    await using ComplianceConnection connection = await HardeningWireFuzzer.ConnectAsync(fuzzer.Server.Port, token).ConfigureAwait(false);
                    byte[] body = seeds[random.Next(seeds.Length)];
                    byte[] message = Concat(new ComplianceHeader { Command = (ushort)Smb2Command.Negotiate, CreditCharge = 0, Credits = 1 }.ToBytes(), body);
                    byte[] mutated = random.Chance(80) ? HardeningMutator.Mutate(message, random, 64) : HardeningMutator.Mutate(message, random, 0);
                    await fuzzer.SendAndProbeAsync(connection, mutated, probe: false, iteration, token).ConfigureAwait(false);
                }
            }, token).ConfigureAwait(false);
        }

        private static async Task SessionSetupAsync(CancellationToken token)
        {
            await RunAsync("SessionSetup", null, async (fuzzer, random, iterations) =>
            {
                for (int iteration = 0; iteration < iterations; iteration++)
                {
                    await using ComplianceConnection connection = await HardeningWireFuzzer.ConnectAsync(fuzzer.Server.Port, token).ConfigureAwait(false);
                    SmbDialect dialect = random.Chance(50) ? SmbDialect.Smb311 : SmbDialect.Smb21;
                    ComplianceMessage negotiate = await ComplianceSteps.NegotiateAsync(connection, dialect, token).ConfigureAwait(false);
                    ComplianceAssert.Status(NtStatus.Success, negotiate, "Setup: NEGOTIATE");
                    ulong sessionId = 0;
                    byte[] token1 = HardeningSeeds.SpnegoInit();
                    byte[] securityBuffer;

                    if (random.Chance(50))
                    {
                        // First leg: the NegTokenInit, or the NTLM NEGOTIATE inside it.
                        securityBuffer = random.Chance(50)
                            ? HardeningMutator.Mutate(token1, random)
                            : SpnegoTokenCodec.EncodeNegTokenInit(new SpnegoNegTokenInit { MechanismTypes = new string[] { SpnegoMechanismOid.Ntlm }, MechanismToken = HardeningMutator.Mutate(HardeningSeeds.NtlmNegotiateToken(), random) });
                    }
                    else
                    {
                        // Second leg: a valid first leg, then a mutated NegTokenResp or NTLM AUTHENTICATE.
                        ComplianceMessage first = await connection.ExchangeAsync(new ComplianceRequest(Smb2Command.SessionSetup, ComplianceRequests.SessionSetup(0, (byte)ComplianceSteps.SigningEnabled, 0, 0, token1)) { Sign = false, Encrypt = false }, token).ConfigureAwait(false);

                        if (first.Status != NtStatus.MoreProcessingRequired)
                        {
                            fuzzer.Add(iteration, "setup", "the unmutated first SESSION_SETUP leg returned " + first.Status, first.Raw);
                            continue;
                        }

                        sessionId = first.Header.SessionId;
                        byte[] authenticate = HardeningSeeds.NtlmAuthenticateToken();
                        securityBuffer = random.Chance(50)
                            ? HardeningMutator.Mutate(HardeningSeeds.SpnegoResp(authenticate), random)
                            : HardeningSeeds.SpnegoResp(HardeningMutator.Mutate(authenticate, random));
                    }

                    byte[] body = ComplianceRequests.SessionSetup(0, (byte)ComplianceSteps.SigningEnabled, 0, 0, securityBuffer);

                    if (random.Chance(20))
                    {
                        body = HardeningMutator.Mutate(body, random);
                    }

                    ComplianceHeader header = new ComplianceHeader { Command = (ushort)Smb2Command.SessionSetup, CreditCharge = (ushort)(dialect == SmbDialect.Smb2002 ? 0 : 1), Credits = 8, MessageId = connection.NextMessageId, SessionId = sessionId };
                    connection.NextMessageId++;
                    await fuzzer.SendAndProbeAsync(connection, Concat(header.ToBytes(), body), probe: true, iteration, token).ConfigureAwait(false);
                }
            }, token).ConfigureAwait(false);
        }

        private static async Task CommandsAsync(SmbDialect dialect, CancellationToken token)
        {
            await RunAsync("Commands-" + ComplianceDialects.Name(dialect), null, async (fuzzer, random, iterations) =>
            {
                HardeningWireSession? session = null;

                try
                {
                    for (int iteration = 0; iteration < iterations; iteration++)
                    {
                        session ??= await HardeningWireSession.OpenResilientAsync(fuzzer.Server.Port, dialect, "target.bin", token).ConfigureAwait(false);
                        List<HardeningSeed> seeds = SeedsFor(session);
                        HardeningSeed seed = seeds[random.Next(seeds.Count)];
                        byte[] body = HardeningMutator.Mutate(seed.Body, random);
                        byte[] payload = Concat(session.NextHeader(seed.Command), body);
                        HardeningProbeOutcome outcome = await fuzzer.SendAndProbeAsync(session.Connection, payload, probe: true, iteration, token).ConfigureAwait(false);

                        if (outcome != HardeningProbeOutcome.Answered || session.Connection.CreditBalance < 8 || Isolate)
                        {
                            await session.DisposeAsync().ConfigureAwait(false);
                            session = null;

                            if (Isolate && !await fuzzer.Server.WaitForQuiescenceAsync(TimeSpan.FromSeconds(3), token).ConfigureAwait(false))
                            {
                                fuzzer.Add(iteration, "leak", "seed " + seed.Name + " left " + fuzzer.Server.Store.FileCount + " shared-state files after its connection closed", payload);
                            }
                        }
                    }
                }
                finally
                {
                    if (session != null)
                    {
                        await session.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }, token).ConfigureAwait(false);
        }

        private static async Task HeadersAsync(CancellationToken token)
        {
            await RunAsync("Headers", null, async (fuzzer, random, iterations) =>
            {
                HardeningWireSession? session = null;

                try
                {
                    for (int iteration = 0; iteration < iterations; iteration++)
                    {
                        session ??= await HardeningWireSession.OpenResilientAsync(fuzzer.Server.Port, random.Chance(50) ? SmbDialect.Smb311 : SmbDialect.Smb21, "headers.bin", token).ConfigureAwait(false);
                        List<HardeningSeed> seeds = SeedsFor(session);
                        HardeningSeed seed = seeds[random.Next(seeds.Count)];
                        byte[] message = Concat(session.NextHeader(seed.Command), seed.Body);
                        byte[] header = HardeningMutator.Mutate(message.AsSpan(0, 64).ToArray(), random);
                        byte[] payload = random.Chance(85) && header.Length == 64 ? Concat(header, seed.Body) : HardeningMutator.Mutate(message, random);
                        HardeningProbeOutcome outcome = await fuzzer.SendAndProbeAsync(session.Connection, payload, probe: true, iteration, token).ConfigureAwait(false);

                        if (outcome != HardeningProbeOutcome.Answered || session.Connection.CreditBalance < 8)
                        {
                            await session.DisposeAsync().ConfigureAwait(false);
                            session = null;
                        }
                    }
                }
                finally
                {
                    if (session != null)
                    {
                        await session.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }, token).ConfigureAwait(false);
        }

        private static async Task CompoundsAsync(CancellationToken token)
        {
            await RunAsync("Compounds", null, async (fuzzer, random, iterations) =>
            {
                HardeningWireSession? session = null;

                try
                {
                    for (int iteration = 0; iteration < iterations; iteration++)
                    {
                        session ??= await HardeningWireSession.OpenResilientAsync(fuzzer.Server.Port, random.Chance(50) ? SmbDialect.Smb311 : SmbDialect.Smb21, "compound.bin", token).ConfigureAwait(false);
                        List<HardeningSeed> seeds = SeedsFor(session);
                        int count = 2 + random.Next(random.Chance(10) ? 30 : 3);
                        bool related = random.Chance(50);
                        List<byte[]> messages = new List<byte[]>();

                        for (int index = 0; index < count; index++)
                        {
                            HardeningSeed seed = seeds[random.Next(seeds.Count)];
                            int length = 64 + seed.Body.Length;
                            int padded = index < count - 1 ? (length + 7) & ~7 : length;
                            uint flags = related && index > 0 ? ComplianceHeader.FlagRelatedOperations : 0U;
                            byte[] message = new byte[padded];
                            byte[] header = session.NextHeader(seed.Command, flags, index < count - 1 ? (uint)padded : 0U);
                            Buffer.BlockCopy(header, 0, message, 0, 64);
                            Buffer.BlockCopy(seed.Body, 0, message, 64, seed.Body.Length);
                            messages.Add(message);
                        }

                        byte[] packet = ConcatAll(messages);
                        byte[] mutated = MutateCompound(packet, messages, random);
                        HardeningProbeOutcome outcome = await fuzzer.SendAndProbeAsync(session.Connection, mutated, probe: true, iteration, token).ConfigureAwait(false);

                        if (outcome != HardeningProbeOutcome.Answered || session.Connection.CreditBalance < 40)
                        {
                            await session.DisposeAsync().ConfigureAwait(false);
                            session = null;
                        }
                    }
                }
                finally
                {
                    if (session != null)
                    {
                        await session.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }, token).ConfigureAwait(false);
        }

        private static byte[] MutateCompound(byte[] packet, List<byte[]> messages, HardeningRandom random)
        {
            byte[] mutated = (byte[])packet.Clone();
            int choice = random.Next(6);
            int index = random.Next(messages.Count);
            int start = 0;

            for (int position = 0; position < index; position++)
            {
                start += messages[position].Length;
            }

            switch (choice)
            {
                case 0:
                    // NextCommand pointing back at itself or an earlier entry (a loop), or to zero mid-chain.
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(mutated.AsSpan(start + 20, 4), random.Chance(50) ? 0U : (uint)(random.Chance(50) ? 64 : 8));
                    return mutated;
                case 1:
                    // NextCommand misaligned, past the end, or huge.
                    uint[] values = new uint[] { 65, 67, 71, (uint)(packet.Length - start + 8), 0x7FFFFFFFU, 0xFFFFFFFFU, (uint)(packet.Length - start) };
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(mutated.AsSpan(start + 20, 4), values[random.Next(values.Length)]);
                    return mutated;
                case 2:
                    // Related flag on the first entry, or missing from one in the middle.
                    mutated[start + 16] ^= 0x04;
                    return mutated;
                case 3:
                    // Overlapping entries: the next entry starts inside this one's body.
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(mutated.AsSpan(start + 20, 4), (uint)(64 + (random.Next(4) * 8)));
                    return mutated;
                case 4:
                    return HardeningMutator.Mutate(mutated, random, start);
                default:
                    return HardeningMutator.Mutate(mutated, random);
            }
        }

        private static async Task FramingAsync(CancellationToken token)
        {
            await RunAsync("Framing", null, async (fuzzer, random, iterations) =>
            {
                byte[] negotiate = Concat(new ComplianceHeader { Command = (ushort)Smb2Command.Negotiate, CreditCharge = 0, Credits = 1 }.ToBytes(), HardeningSeeds.NegotiateLegacy());

                for (int iteration = 0; iteration < iterations; iteration++)
                {
                    await using ComplianceConnection connection = await HardeningWireFuzzer.ConnectAsync(fuzzer.Server.Port, token).ConfigureAwait(false);
                    byte[] frame = new byte[4 + negotiate.Length];
                    frame[1] = (byte)(negotiate.Length >> 16);
                    frame[2] = (byte)(negotiate.Length >> 8);
                    frame[3] = (byte)negotiate.Length;
                    Buffer.BlockCopy(negotiate, 0, frame, 4, negotiate.Length);
                    byte[] mutated = HardeningMutator.Mutate(frame, random, 0);
                    long allocatedBefore = GC.GetTotalAllocatedBytes(false);
                    HardeningProbeOutcome outcome;

                    try
                    {
                        await connection.SendRawAsync(mutated, token).ConfigureAwait(false);

                        // A frame whose length runs past what was sent leaves the server waiting for the rest (the
                        // FrameReceiveTimeout limit covers that); closing the sending side ends it, and the quiescence
                        // check at the end proves the server released the connection.
                        if (mutated.Length == 0 || IsIncompleteFrame(mutated) || random.Chance(20))
                        {
                            await connection.DisposeAsync().ConfigureAwait(false);
                            outcome = HardeningProbeOutcome.Disconnected;
                        }
                        else
                        {
                            outcome = await HardeningWireFuzzer.DrainOrDisconnectAsync(connection, token).ConfigureAwait(false);
                        }
                    }
                    catch (System.IO.IOException)
                    {
                        outcome = HardeningProbeOutcome.Disconnected;
                    }
                    catch (System.Net.Sockets.SocketException)
                    {
                        outcome = HardeningProbeOutcome.Disconnected;
                    }

                    fuzzer.Record(iteration, mutated, outcome, GC.GetTotalAllocatedBytes(false) - allocatedBefore);
                }
            }, token).ConfigureAwait(false);
        }

        private static bool IsIncompleteFrame(byte[] stream)
        {
            int offset = 0;

            while (offset + 4 <= stream.Length)
            {
                int length = (stream[offset + 1] << 16) | (stream[offset + 2] << 8) | stream[offset + 3];
                offset += 4 + length;
            }

            return offset != stream.Length;
        }

        private static async Task TransformAsync(CancellationToken token)
        {
            await RunAsync("Transform", options => options.RequireEncryptionForSmb3 = true, async (fuzzer, random, iterations) =>
            {
                HardeningWireSession? session = null;
                byte[]? previous = null;

                try
                {
                    for (int iteration = 0; iteration < iterations; iteration++)
                    {
                        session ??= await HardeningWireSession.OpenResilientAsync(fuzzer.Server.Port, SmbDialect.Smb311, "transform.bin", token).ConfigureAwait(false);
                        ComplianceSession keys = session.Connection.CurrentSession!;
                        List<HardeningSeed> seeds = SeedsFor(session);
                        HardeningSeed seed = seeds[random.Next(seeds.Count)];
                        byte[] plain = Concat(session.NextHeader(seed.Command), seed.Body);
                        byte[] encrypted = Smb3MessageTransform.EncryptPacket(plain, session.SessionId, keys.ClientToServerKey!, keys.Cipher);
                        byte[] payload;
                        int choice = random.Next(8);

                        if (choice == 0 && previous != null)
                        {
                            // Nonce reuse: the same transform frame again.
                            payload = previous;
                        }
                        else if (choice == 1)
                        {
                            // Truncated signature or header.
                            payload = encrypted.AsSpan(0, random.Next(4, 52)).ToArray();
                        }
                        else if (choice == 2)
                        {
                            // OriginalMessageSize not matching, zero, or huge.
                            payload = (byte[])encrypted.Clone();
                            uint[] sizes = new uint[] { 0U, 1U, (uint)plain.Length - 1, (uint)plain.Length + 1, 0x7FFFFFFFU, 0xFFFFFFFFU, 63U };
                            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(36, 4), sizes[random.Next(sizes.Length)]);
                        }
                        else if (choice == 3)
                        {
                            // A compression transform header ([MS-SMB2] 2.2.42), which the server did not negotiate.
                            payload = HardeningMutator.Mutate(Concat(new byte[] { 0xFC, 0x53, 0x4D, 0x42, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0 }, plain), random, 4);
                        }
                        else if (choice == 4)
                        {
                            // Encrypted plaintext that is itself malformed (a valid tag over a bad message).
                            byte[] mutatedPlain = HardeningMutator.Mutate(plain, random);
                            payload = Smb3MessageTransform.EncryptPacket(mutatedPlain.Length == 0 ? new byte[1] : mutatedPlain, session.SessionId, keys.ClientToServerKey!, keys.Cipher);
                        }
                        else
                        {
                            payload = HardeningMutator.Mutate(encrypted, random, random.Chance(70) ? 0 : 52);
                        }

                        previous = encrypted;
                        HardeningProbeOutcome outcome = await fuzzer.SendAndProbeAsync(session.Connection, payload, probe: true, iteration, token).ConfigureAwait(false);

                        if (outcome != HardeningProbeOutcome.Answered || session.Connection.CreditBalance < 8)
                        {
                            await session.DisposeAsync().ConfigureAwait(false);
                            session = null;
                            previous = null;
                        }
                    }
                }
                finally
                {
                    if (session != null)
                    {
                        await session.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }, token).ConfigureAwait(false);
        }

        private static List<HardeningSeed> SeedsFor(HardeningWireSession session)
        {
            return HardeningSeeds.TreeRequests(session.File.PersistentFileId, session.File.VolatileFileId, session.Directory.PersistentFileId, session.Directory.VolatileFileId, session.Connection.ClientGuid);
        }

        private static async Task RunAsync(string target, Action<OpenCifsServerOptions>? configure, Func<HardeningWireFuzzer, HardeningRandom, int, Task> body, CancellationToken token, int iterationsDivisor = 1)
        {
            int iterations = Math.Max(1, HardeningFuzzSettings.Iterations(CiIterations) / iterationsDivisor);
            HardeningRandom random = new HardeningRandom(HardeningFuzzSettings.SeedFor(target));
            HardeningResourceSnapshot before = HardeningResourceSnapshot.Take();
            HardeningWireFuzzer fuzzer;

            await using (HardeningServer server = await HardeningServer.StartAsync(configure, token).ConfigureAwait(false))
            {
                fuzzer = new HardeningWireFuzzer(target, server);
                await body(fuzzer, random, iterations).ConfigureAwait(false);

                if (!await server.WaitForQuiescenceAsync(TimeSpan.FromSeconds(15), token).ConfigureAwait(false))
                {
                    fuzzer.Add(iterations, "leak", "after every client closed, " + server.Server.ActiveConnectionCount + " connections and " + server.Store.FileCount + " shared-state files remain", Array.Empty<byte>());
                }

                foreach (string unexpected in server.DrainUnexpected())
                {
                    fuzzer.Add(iterations, "exception", unexpected, Array.Empty<byte>());
                }
            }

            string? growth = HardeningResourceSnapshot.Take().DescribeGrowth(before);

            if (growth != null)
            {
                fuzzer.Add(iterations, "resources", growth, Array.Empty<byte>());
            }

            string summary = fuzzer.ThrowIfFindings();
            HardeningFuzzSettings.Report(summary);
        }

        internal static byte[] Concat(byte[] first, byte[] second)
        {
            byte[] result = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, result, 0, first.Length);
            Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
            return result;
        }

        private static byte[] ConcatAll(List<byte[]> parts)
        {
            int total = 0;

            foreach (byte[] part in parts)
            {
                total += part.Length;
            }

            byte[] result = new byte[total];
            int position = 0;

            foreach (byte[] part in parts)
            {
                Buffer.BlockCopy(part, 0, result, position, part.Length);
                position += part.Length;
            }

            return result;
        }
    }
}
