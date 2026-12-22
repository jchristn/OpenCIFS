namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Buffers.Binary;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Compliance.Tests.Shared;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Seeded mutations of one well-formed server response, for <see cref="ClientResponseFuzzSuite" />. A mutation
    /// changes the body or header before signing (so the signature still verifies and the change reaches the client's
    /// parsers), changes the frame after signing or encryption, or changes what is sent (duplicates, unsolicited
    /// messages, partial frames, a silent or closing server). The same seed always picks the same mutation.
    /// </summary>
    internal static class HostileResponseMutator
    {
        internal const int MutationKinds = 26;

        private static readonly uint[] _InterestingValues = new uint[]
        {
            0U, 1U, 2U, 7U, 8U, 0x3FU, 0x40U, 0x41U, 0x48U, 0x50U, 0x7FU, 0x80U, 0xFFU, 0x100U, 0x7FFFU, 0x8000U, 0xFFFFU,
            0x10000U, 0x00FFFFFFU, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFF0U, 0xFFFFFFFFU
        };

        private static readonly NtStatus[] _Statuses = new NtStatus[]
        {
            NtStatus.Pending, NtStatus.MoreProcessingRequired, NtStatus.BufferOverflow, NtStatus.NoMoreFiles, NtStatus.EndOfFile,
            NtStatus.InvalidParameter, NtStatus.AccessDenied, NtStatus.NetworkSessionExpired, NtStatus.UserSessionDeleted,
            NtStatus.NetworkNameDeleted, NtStatus.FileClosed, NtStatus.InsufficientResources, NtStatus.Cancelled,
            NtStatus.NotifyEnumDir, NtStatus.ObjectNameNotFound, (NtStatus)0xC0000001U, (NtStatus)0x80000001U, (NtStatus)0x40000001U
        };

        /// <summary>
        /// Apply mutation <paramref name="kind" /> (0 to <see cref="MutationKinds" /> - 1) to <paramref name="response" />.
        /// Returns a short description of what was done.
        /// </summary>
        internal static async Task<string> ApplyAsync(HostileServer server, HostileServerResponse response, int kind, Random random, CancellationToken token)
        {
            byte[] message = response.Message;
            int bodyLength = Math.Max(0, message.Length - ComplianceHeader.Size);

            switch (kind)
            {
                case 0:
                    {
                        int keep = bodyLength == 0 ? 0 : random.Next(bodyLength);
                        response.Message = message.AsSpan(0, ComplianceHeader.Size + keep).ToArray();
                        return "body truncated to " + keep + " of " + bodyLength + " bytes";
                    }

                case 1:
                    {
                        int flips = 1 + random.Next(4);

                        for (int index = 0; index < flips && bodyLength > 0; index++)
                        {
                            message[ComplianceHeader.Size + random.Next(bodyLength)] ^= (byte)(1 << random.Next(8));
                        }

                        return flips + " body bits flipped";
                    }

                case 2:
                case 3:
                    {
                        if (bodyLength < 2)
                        {
                            return "body too short for a 16-bit field";
                        }

                        int offset = ComplianceHeader.Size + (random.Next(bodyLength / 2) * 2);
                        uint value = Interesting(random, bodyLength);
                        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(offset, 2), (ushort)value);
                        return "16-bit body field at " + (offset - ComplianceHeader.Size) + " set to 0x" + ((ushort)value).ToString("X4");
                    }

                case 4:
                case 5:
                    {
                        if (bodyLength < 4)
                        {
                            return "body too short for a 32-bit field";
                        }

                        int offset = ComplianceHeader.Size + (random.Next(bodyLength / 4) * 4);
                        uint value = Interesting(random, bodyLength);
                        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(offset, 4), value);
                        return "32-bit body field at " + (offset - ComplianceHeader.Size) + " set to 0x" + value.ToString("X8");
                    }

                case 6:
                    {
                        int extra = 1 + random.Next(96);
                        byte[] extended = new byte[message.Length + extra];
                        Buffer.BlockCopy(message, 0, extended, 0, message.Length);
                        random.NextBytes(extended.AsSpan(message.Length));
                        response.Message = extended;
                        return extra + " random bytes appended";
                    }

                case 7:
                    {
                        NtStatus status = _Statuses[random.Next(_Statuses.Length)];
                        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(8, 4), (uint)status);
                        return "Status set to 0x" + ((uint)status).ToString("X8");
                    }

                case 8:
                    {
                        ulong original = BinaryPrimitives.ReadUInt64LittleEndian(message.AsSpan(24, 8));
                        ulong[] choices = new ulong[] { original + 1, original + 1000, original == 0 ? 0 : original - 1, UInt64.MaxValue, (ulong)random.NextInt64() };
                        ulong value = choices[random.Next(choices.Length)];
                        BinaryPrimitives.WriteUInt64LittleEndian(message.AsSpan(24, 8), value);
                        return "MessageId " + original + " changed to " + value;
                    }

                case 9:
                    {
                        ushort[] choices = new ushort[] { 0, 0, 65535, (ushort)random.Next(65536) };
                        ushort credits = choices[random.Next(choices.Length)];
                        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(14, 2), credits);
                        return "CreditResponse set to " + credits;
                    }

                case 10:
                    {
                        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(16, 4));
                        uint[] toggles = new uint[] { ComplianceHeader.FlagAsyncCommand, ComplianceHeader.FlagRelatedOperations, ComplianceHeader.FlagServerToRedirector, 0x10000000U, 0x00000070U };
                        uint toggle = toggles[random.Next(toggles.Length)];
                        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(16, 4), flags ^ toggle);

                        if (toggle == ComplianceHeader.FlagAsyncCommand)
                        {
                            BinaryPrimitives.WriteUInt64LittleEndian(message.AsSpan(32, 8), (ulong)random.NextInt64());
                        }

                        return "header flag 0x" + toggle.ToString("X8") + " toggled";
                    }

                case 11:
                    {
                        uint[] choices = new uint[] { 1U, 8U, 64U, (uint)message.Length, (uint)message.Length + 8U, 0xFFFFFFF8U, (uint)random.Next() };
                        uint value = choices[random.Next(choices.Length)];
                        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(20, 4), value);
                        return "NextCommand set to " + value;
                    }

                case 12:
                    {
                        ushort command = (ushort)random.Next(0x14);
                        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(12, 2), command);
                        return "Command set to 0x" + command.ToString("X4");
                    }

                case 13:
                    {
                        if (random.Next(2) == 0)
                        {
                            BinaryPrimitives.WriteUInt64LittleEndian(message.AsSpan(40, 8), (ulong)random.NextInt64());
                            return "SessionId changed";
                        }

                        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(36, 4), (uint)random.Next());
                        return "TreeId changed";
                    }

                case 14:
                    {
                        if (random.Next(2) == 0)
                        {
                            BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(4, 2), (ushort)Interesting(random, bodyLength));
                            return "header StructureSize changed";
                        }

                        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(0, 4), random.Next(2) == 0 ? 0x424D53FFU : 0x424D53FDU);
                        return "header ProtocolId changed";
                    }

                case 15:
                    response.TransformPayload = payload => payload.AsSpan(0, random.Next(Math.Max(1, payload.Length))).ToArray();
                    return "frame payload truncated after signing";

                case 16:
                    response.TransformPayload = payload =>
                    {
                        byte[] copy = (byte[])payload.Clone();
                        int flips = 1 + random.Next(3);

                        for (int index = 0; index < flips; index++)
                        {
                            copy[random.Next(copy.Length)] ^= (byte)(1 << random.Next(8));
                        }

                        return copy;
                    };
                    return "frame bits flipped after signing or encryption";

                case 17:
                    response.Duplicate = true;
                    return "frame sent twice";

                case 18:
                    {
                        int choice = random.Next(3);

                        if (choice == 0)
                        {
                            response.PartialFrameBytes = 4 + random.Next(Math.Max(1, message.Length));
                            return "partial frame, then silence";
                        }

                        if (choice == 1)
                        {
                            response.DeclaredFrameLength = 0x00FFFFFF;
                            response.PartialFrameBytes = 4 + message.Length;
                            return "frame declares 16 MiB and stops";
                        }

                        response.DeclaredFrameLength = random.Next(Math.Max(1, message.Length));
                        return "frame declares a shorter length than it carries";
                    }

                case 19:
                    response.TransformPayload = payload =>
                    {
                        byte[] wrapped = new byte[52 + payload.Length];
                        uint[] protocols = new uint[] { 0x424D53FDU, 0x424D53FCU, 0x424D53FFU };
                        BinaryPrimitives.WriteUInt32LittleEndian(wrapped.AsSpan(0, 4), protocols[random.Next(protocols.Length)]);
                        random.NextBytes(wrapped.AsSpan(4, 48));

                        if (random.Next(2) == 0)
                        {
                            BinaryPrimitives.WriteUInt64LittleEndian(wrapped.AsSpan(44, 8), HostileServer.SessionId);
                            BinaryPrimitives.WriteUInt32LittleEndian(wrapped.AsSpan(36, 4), (uint)Interesting(random, payload.Length));
                        }

                        Buffer.BlockCopy(payload, 0, wrapped, 52, payload.Length);
                        return wrapped;
                    };
                    return "frame wrapped in a bogus transform, compression or SMB1 header";

                case 20:
                    response.CorruptSignature = true;
                    return "signature (or AEAD tag) corrupted";

                case 21:
                    response.Suppress = true;
                    response.After = random.Next(2) == 0 ? HostileServerAfterSend.Close : HostileServerAfterSend.Stall;
                    return "no response, then " + response.After;

                case 22:
                    {
                        // An unsolicited response for a MessageId the client never used, then the real one.
                        byte[] unsolicited = (byte[])message.Clone();
                        BinaryPrimitives.WriteUInt64LittleEndian(unsolicited.AsSpan(24, 8), BinaryPrimitives.ReadUInt64LittleEndian(message.AsSpan(24, 8)) + 500UL + (ulong)random.Next(1000));
                        await server.SendMessageAsync(unsolicited, response.Sign, response.Encrypt, token).ConfigureAwait(false);
                        return "unsolicited response sent first";
                    }

                case 23:
                    {
                        // An interim response, possibly malformed, before the final one.
                        byte[] interim = new byte[ComplianceHeader.Size + 9];
                        Buffer.BlockCopy(message, 0, interim, 0, ComplianceHeader.Size);
                        BinaryPrimitives.WriteUInt32LittleEndian(interim.AsSpan(8, 4), (uint)NtStatus.Pending);
                        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(interim.AsSpan(16, 4));

                        if (random.Next(3) != 0)
                        {
                            flags |= ComplianceHeader.FlagAsyncCommand;
                            BinaryPrimitives.WriteUInt64LittleEndian(interim.AsSpan(32, 8), (ulong)(random.Next(1000) + 1));
                        }

                        BinaryPrimitives.WriteUInt32LittleEndian(interim.AsSpan(16, 4), flags & ~ComplianceHeader.FlagSigned);
                        BinaryPrimitives.WriteUInt16LittleEndian(interim.AsSpan(64, 2), 9);
                        await server.SendMessageAsync(interim, false, response.Encrypt, token).ConfigureAwait(false);
                        return "interim STATUS_PENDING sent first";
                    }

                case 24:
                    {
                        // A notification-shaped message (MessageId 0xFFFFFFFFFFFFFFFF) with a random command and body.
                        byte[] notification = new byte[ComplianceHeader.Size + 24 + random.Next(40)];
                        Buffer.BlockCopy(message, 0, notification, 0, ComplianceHeader.Size);
                        BinaryPrimitives.WriteUInt64LittleEndian(notification.AsSpan(24, 8), UInt64.MaxValue);
                        BinaryPrimitives.WriteUInt16LittleEndian(notification.AsSpan(12, 2), random.Next(2) == 0 ? (ushort)Smb2Command.OplockBreak : (ushort)random.Next(0x14));
                        BinaryPrimitives.WriteUInt32LittleEndian(notification.AsSpan(8, 4), 0);
                        random.NextBytes(notification.AsSpan(ComplianceHeader.Size));
                        BinaryPrimitives.WriteUInt16LittleEndian(notification.AsSpan(ComplianceHeader.Size, 2), random.Next(2) == 0 ? (ushort)24 : (ushort)44);
                        await server.SendMessageAsync(notification, false, response.Encrypt, token).ConfigureAwait(false);
                        return "random notification sent first";
                    }

                default:
                    {
                        // Two mutations at once.
                        string first = await ApplyAsync(server, response, random.Next(15), random, token).ConfigureAwait(false);
                        string second = await ApplyAsync(server, response, random.Next(15), random, token).ConfigureAwait(false);
                        return first + "; " + second;
                    }
            }
        }

        private static uint Interesting(Random random, int bodyLength)
        {
            if (random.Next(4) == 0)
            {
                int[] relative = new int[] { bodyLength, bodyLength + 1, bodyLength + 64, bodyLength + 65, bodyLength - 1 };
                return (uint)Math.Max(0, relative[random.Next(relative.Length)]);
            }

            return _InterestingValues[random.Next(_InterestingValues.Length)];
        }
    }
}
