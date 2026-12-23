namespace OpenCIFS.Server.Tests.Shared
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Core.Tests.Shared;
    using OpenCIFS.Server;
    using Sample.OpenCifsServer;
    using Touchstone.Core;

    /// <summary>
    /// The share authorization API without a server: the access mask constants and generic mapping
    /// ([MS-SMB2] 2.2.13.1.1), the built-in policies, the authorization results, and the sample server's flags.
    /// </summary>
    internal static class ShareAccessPolicyCases
    {
        internal static IReadOnlyList<TestCaseDescriptor> CreateCases()
        {
            return new List<TestCaseDescriptor>
            {
                ShareAccessWire.Case("AccessMaskConstants", "FILE_ALL_ACCESS is 0x001F01FF, read-only is 0x001200A9, and GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE and GENERIC_ALL map to 0x00120089, 0x00120116, 0x001200A0 and 0x001F01FF ([MS-SMB2] 2.2.13.1.1)", AccessMaskConstantsAsync),
                ShareAccessWire.Case("AuthorizationResults", "Grant maps generic rights and masks to FILE_ALL_ACCESS, refuses an empty grant, and Denied, ReadOnly and ReadWrite carry the expected masks", AuthorizationResultsAsync),
                ShareAccessWire.Case("BuiltInPolicies", "Default is authenticated read-write, guest read-only, anonymous denied; ReadOnly, DenyGuestAndAnonymous and ReadOnlyDenyGuestAndAnonymous answer per identity; an undefined level is refused", BuiltInPoliciesAsync),
                ShareAccessWire.Case("ServerDefaults", "OpenCifsServerOptions.ShareAuthorizer defaults to OpenCifsShareAccessPolicy.Default and refuses null; the share builder's ReadOnly() and WithAuthorizer set a per-share authorizer", ServerDefaultsAsync),
                ShareAccessWire.Case("SampleShareAccessFlags", "Sample --read-only, --allow-guest, --map-unknown-users-to-guest, --guest-access and --anonymous-access reach the server options; --read-only limits guests and anonymous sessions to read-only; bad values are refused", SampleFlagsAsync)
            };
        }

        private static OpenCifsServerSessionIdentity Identity(bool isGuest, bool isAnonymous)
        {
            return new OpenCifsServerSessionIdentity(1, isAnonymous ? string.Empty : "user", "DOMAIN", "WS", isGuest, isAnonymous, OpenCifsServerAuthenticationMechanism.SpnegoNtlm, !isGuest && !isAnonymous, null);
        }

        private static Task AccessMaskConstantsAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            TestAssertions.Equal(0x001F01FFU, OpenCifsShareAccessMask.FullAccess, "FILE_ALL_ACCESS ([MS-SMB2] 2.2.13.1.1).");
            TestAssertions.Equal(0x001200A9U, OpenCifsShareAccessMask.ReadOnly, "Read-only access: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE.");
            TestAssertions.Equal(0x00120089U, OpenCifsShareAccessMask.FileGenericRead, "FILE_GENERIC_READ.");
            TestAssertions.Equal(0x00120116U, OpenCifsShareAccessMask.FileGenericWrite, "FILE_GENERIC_WRITE.");
            TestAssertions.Equal(0x001200A0U, OpenCifsShareAccessMask.FileGenericExecute, "FILE_GENERIC_EXECUTE.");
            TestAssertions.Equal(0x00120089U, OpenCifsShareAccessMask.MapGenericRights(OpenCifsShareAccessMask.GenericRead), "GENERIC_READ maps to FILE_GENERIC_READ ([MS-SMB2] 2.2.13.1.1).");
            TestAssertions.Equal(0x00120116U, OpenCifsShareAccessMask.MapGenericRights(OpenCifsShareAccessMask.GenericWrite), "GENERIC_WRITE maps to FILE_GENERIC_WRITE.");
            TestAssertions.Equal(0x001200A0U, OpenCifsShareAccessMask.MapGenericRights(OpenCifsShareAccessMask.GenericExecute), "GENERIC_EXECUTE maps to FILE_GENERIC_EXECUTE.");
            TestAssertions.Equal(0x001F01FFU, OpenCifsShareAccessMask.MapGenericRights(OpenCifsShareAccessMask.GenericAll), "GENERIC_ALL maps to FILE_ALL_ACCESS.");
            TestAssertions.Equal(0x02130089U, OpenCifsShareAccessMask.MapGenericRights(OpenCifsShareAccessMask.GenericRead | OpenCifsShareAccessMask.Delete | OpenCifsShareAccessMask.MaximumAllowed), "Specific rights and MAXIMUM_ALLOWED are kept beside the mapped generic rights.");
            TestAssertions.True(OpenCifsShareAccessMask.IsReadOnly(OpenCifsShareAccessMask.ReadOnly), "0x001200A9 has no write right.");
            TestAssertions.True(OpenCifsShareAccessMask.IsReadOnly(OpenCifsShareAccessMask.FileGenericRead), "FILE_GENERIC_READ has no write right.");
            TestAssertions.False(OpenCifsShareAccessMask.IsReadOnly(OpenCifsShareAccessMask.FullAccess), "FILE_ALL_ACCESS has write rights.");
            TestAssertions.False(OpenCifsShareAccessMask.IsReadOnly(OpenCifsShareAccessMask.ReadOnly | OpenCifsShareAccessMask.Delete), "DELETE is a write right.");
            return Task.CompletedTask;
        }

        private static Task AuthorizationResultsAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            TestAssertions.False(OpenCifsShareAuthorizationResult.Denied.IsGranted, "Denied is not granted.");
            TestAssertions.Equal(0U, OpenCifsShareAuthorizationResult.Denied.MaximalAccess, "Denied has no access.");
            TestAssertions.Equal(0x001F01FFU, OpenCifsShareAuthorizationResult.ReadWrite.MaximalAccess, "ReadWrite is FILE_ALL_ACCESS.");
            TestAssertions.Equal(0x001200A9U, OpenCifsShareAuthorizationResult.ReadOnly.MaximalAccess, "ReadOnly is 0x001200A9.");
            TestAssertions.Equal(0x00120089U, OpenCifsShareAuthorizationResult.Grant(OpenCifsShareAccessMask.GenericRead).MaximalAccess, "Grant maps generic rights.");
            TestAssertions.Equal(0x001F01FFU, OpenCifsShareAuthorizationResult.Grant(0xFFFFFFFFU).MaximalAccess, "Grant keeps only FILE_ALL_ACCESS bits.");
            TestAssertions.True(OpenCifsShareAuthorizationResult.Grant(OpenCifsShareAccessMask.FileReadData).IsGranted, "A non-empty grant is granted.");
            TestAssertions.Throws<ArgumentOutOfRangeException>(() => OpenCifsShareAuthorizationResult.Grant(0), "An empty grant is refused: use Denied.");
            TestAssertions.Throws<ArgumentOutOfRangeException>(() => OpenCifsShareAuthorizationResult.Grant(OpenCifsShareAccessMask.MaximumAllowed), "MAXIMUM_ALLOWED alone grants nothing.");
            return Task.CompletedTask;
        }

        private static async Task BuiltInPoliciesAsync(CancellationToken token)
        {
            OpenCifsServerSessionIdentity user = Identity(false, false);
            OpenCifsServerSessionIdentity guest = Identity(true, false);
            OpenCifsServerSessionIdentity anonymous = Identity(false, true);

            await ExpectAsync(OpenCifsShareAccessPolicy.Default, user, 0x001F01FFU, "Default: authenticated read-write", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.Default, guest, 0x001200A9U, "Default: guest read-only", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.Default, anonymous, 0U, "Default: anonymous denied", token).ConfigureAwait(false);
            TestAssertions.True(ReferenceEquals(OpenCifsShareAccessPolicy.Default, OpenCifsShareAccessPolicy.ReadWrite), "ReadWrite is the default policy.");
            await ExpectAsync(OpenCifsShareAccessPolicy.ReadOnly, user, 0x001200A9U, "ReadOnly: authenticated read-only", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.ReadOnly, guest, 0x001200A9U, "ReadOnly: guest read-only", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.ReadOnly, anonymous, 0U, "ReadOnly: anonymous denied", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.DenyGuestAndAnonymous, user, 0x001F01FFU, "DenyGuestAndAnonymous: authenticated read-write", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.DenyGuestAndAnonymous, guest, 0U, "DenyGuestAndAnonymous: guest denied", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.ReadOnlyDenyGuestAndAnonymous, user, 0x001200A9U, "ReadOnlyDenyGuestAndAnonymous: authenticated read-only", token).ConfigureAwait(false);
            await ExpectAsync(OpenCifsShareAccessPolicy.ReadOnlyDenyGuestAndAnonymous, guest, 0U, "ReadOnlyDenyGuestAndAnonymous: guest denied", token).ConfigureAwait(false);

            OpenCifsShareAccessPolicy custom = new OpenCifsShareAccessPolicy(OpenCifsShareAccessLevel.ReadOnly, OpenCifsShareAccessLevel.None, OpenCifsShareAccessLevel.ReadWrite);
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadWrite, custom.GetAccessLevel(anonymous), "An anonymous session gets AnonymousAccess.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.None, custom.GetAccessLevel(guest), "A guest session gets GuestAccess.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadOnly, custom.GetAccessLevel(user), "An authenticated session gets AuthenticatedAccess.");
            TestAssertions.Throws<ArgumentOutOfRangeException>(() => new OpenCifsShareAccessPolicy((OpenCifsShareAccessLevel)7, OpenCifsShareAccessLevel.None, OpenCifsShareAccessLevel.None), "An undefined level is refused.");
            TestAssertions.Throws<ArgumentNullException>(() => custom.GetAccessLevel(null!), "A null identity is refused.");
        }

        private static async Task ExpectAsync(OpenCifsShareAccessPolicy policy, OpenCifsServerSessionIdentity identity, uint expected, string because, CancellationToken token)
        {
            OpenCifsShareAuthorizationRequest request = new OpenCifsShareAuthorizationRequest("share", identity, null, null, false, false);
            OpenCifsShareAuthorizationResult result = await policy.AuthorizeAsync(request, token).ConfigureAwait(false);
            TestAssertions.Equal(expected != 0, result.IsGranted, because + ": IsGranted.");
            TestAssertions.Equal(expected, result.MaximalAccess, because + ": MaximalAccess.");
        }

        private static Task ServerDefaultsAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            OpenCifsServerOptions options = new OpenCifsServerOptions();
            TestAssertions.True(ReferenceEquals(OpenCifsShareAccessPolicy.Default, options.ShareAuthorizer), "The server-wide authorizer defaults to OpenCifsShareAccessPolicy.Default.");
            TestAssertions.Throws<ArgumentNullException>(() => options.ShareAuthorizer = null!, "A null server-wide authorizer is refused.");

            OpenCifsServerBuilder builder = new OpenCifsServerBuilder();
            builder.AddShare("ro", share => share.UseInMemoryFileSystem().ReadOnly());
            builder.AddShare("custom", share => share.UseInMemoryFileSystem().WithAuthorizer(OpenCifsShareAccessPolicy.DenyGuestAndAnonymous));
            builder.AddInMemoryShare("plain");
            builder.WithShareAuthorizer(OpenCifsShareAccessPolicy.ReadOnlyDenyGuestAndAnonymous);
            TestAssertions.True(ReferenceEquals(OpenCifsShareAccessPolicy.ReadOnlyDenyGuestAndAnonymous, builder.Options.ShareAuthorizer), "WithShareAuthorizer sets the server-wide authorizer.");
            TestAssertions.Throws<ArgumentNullException>(() => builder.WithShareAuthorizer(null!), "WithShareAuthorizer refuses null.");

            OpenCifsServerShare share = new OpenCifsServerShare("share", new OpenCifsServerInMemoryFileSystem(), OpenCifsShareAccessPolicy.ReadOnly);
            TestAssertions.True(ReferenceEquals(OpenCifsShareAccessPolicy.ReadOnly, share.Authorizer), "OpenCifsServerShare keeps its authorizer.");
            TestAssertions.True(new OpenCifsServerShare("share", new OpenCifsServerInMemoryFileSystem()).Authorizer == null, "A share without an authorizer uses the server-wide one.");
            return Task.CompletedTask;
        }

        private static Task SampleFlagsAsync(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            string configurationPath = Path.Combine(Path.GetTempPath(), "opencifs-sample-share-access.json");
            SampleServerConfiguration defaults = new SampleServerConfiguration();
            TestAssertions.False(defaults.ReadOnly, "The sample share is read-write by default.");
            TestAssertions.False(defaults.AllowGuest, "The sample refuses guests by default.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadOnly, defaults.GuestAccess, "Guests are read-only by default.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.None, defaults.AnonymousAccess, "Anonymous sessions are denied by default.");
            OpenCifsShareAccessPolicy defaultPolicy = (OpenCifsShareAccessPolicy)defaults.ToServerOptions(configurationPath).ShareAuthorizer;
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadWrite, defaultPolicy.AuthenticatedAccess, "Default policy: authenticated read-write.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadOnly, defaultPolicy.GuestAccess, "Default policy: guest read-only.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.None, defaultPolicy.AnonymousAccess, "Default policy: anonymous denied.");

            SampleServerCommandLineOptions bare = SampleServerCommandLineParser.Parse(new string[] { "--read-only" });
            TestAssertions.True(bare.ReadOnly == true, "A bare --read-only means true.");
            SampleServerCommandLineOptions followed = SampleServerCommandLineParser.Parse(new string[] { "--read-only", "--allow-guest", "true" });
            TestAssertions.True(followed.ReadOnly == true && followed.AllowGuest == true, "--read-only followed by another option means true and leaves the next option alone.");
            TestAssertions.True(SampleServerCommandLineParser.Parse(new string[] { "--read-only", "false" }).ReadOnly == false, "--read-only false is false.");

            SampleServerCommandLineOptions options = SampleServerCommandLineParser.Parse(new string[] { "--read-only", "true", "--allow-guest", "true", "--map-unknown-users-to-guest", "true", "--guest-access", "read-write", "--anonymous-access", "read-write" });
            SampleServerConfiguration effective = defaults.ApplyCommandLineOptions(options);
            OpenCifsServerOptions serverOptions = effective.ToServerOptions(configurationPath);
            TestAssertions.True(serverOptions.AllowGuest, "--allow-guest reaches OpenCifsServerOptions.AllowGuest.");
            TestAssertions.True(serverOptions.MapUnknownUsersToGuest, "--map-unknown-users-to-guest reaches OpenCifsServerOptions.MapUnknownUsersToGuest.");
            OpenCifsShareAccessPolicy policy = (OpenCifsShareAccessPolicy)serverOptions.ShareAuthorizer;
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadOnly, policy.AuthenticatedAccess, "--read-only makes authenticated users read-only.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadOnly, policy.GuestAccess, "--read-only limits --guest-access read-write to read-only.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadOnly, policy.AnonymousAccess, "--read-only limits --anonymous-access read-write to read-only.");

            SampleServerConfiguration open = defaults.ApplyCommandLineOptions(SampleServerCommandLineParser.Parse(new string[] { "--guest-access", "none", "--anonymous-access", "read-only" }));
            OpenCifsShareAccessPolicy openPolicy = open.CreateShareAuthorizer();
            TestAssertions.Equal(OpenCifsShareAccessLevel.None, openPolicy.GuestAccess, "--guest-access none denies guests.");
            TestAssertions.Equal(OpenCifsShareAccessLevel.ReadOnly, openPolicy.AnonymousAccess, "--anonymous-access read-only grants anonymous read-only.");

            string[][] rejected = new string[][]
            {
                new string[] { "--guest-access", "write" },
                new string[] { "--anonymous-access" },
                new string[] { "--allow-guest", "maybe" },
                new string[] { "--map-unknown-users-to-guest" }
            };

            for (int index = 0; index < rejected.Length; index++)
            {
                bool threw = false;

                try
                {
                    SampleServerCommandLineParser.Parse(rejected[index]);
                }
                catch (ArgumentException)
                {
                    threw = true;
                }

                TestAssertions.True(threw, string.Join(" ", rejected[index]) + " is rejected.");
            }

            return Task.CompletedTask;
        }
    }
}
