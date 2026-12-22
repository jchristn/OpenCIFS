namespace OpenCIFS.Server
{
    using System;
    using OpenCIFS.Protocol;

    /// <summary>
    /// Result of a break request (<see cref="OpenCifsSharedBreakRequest" />).
    /// </summary>
    /// <remarks>Instances are immutable and safe to share between threads.</remarks>
    public sealed class OpenCifsSharedBreakResult
    {
        /// <summary>
        /// Initialize a break result.
        /// </summary>
        /// <param name="targetOpenId">Open the break targeted.</param>
        /// <param name="outcome">How the break ended.</param>
        /// <param name="remainingCaching">Caching the open holds afterwards, as lease-state bits.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="targetOpenId" /> is null or whitespace.</exception>
        public OpenCifsSharedBreakResult(string targetOpenId, OpenCifsSharedBreakOutcome outcome, Smb2LeaseState remainingCaching)
        {
            OpenCifsSharedOpen.ValidateIdentifier(targetOpenId, nameof(targetOpenId));
            TargetOpenId = targetOpenId;
            Outcome = outcome;
            RemainingCaching = remainingCaching & (Smb2LeaseState.ReadCaching | Smb2LeaseState.HandleCaching | Smb2LeaseState.WriteCaching);
        }

        /// <summary>
        /// Open the break targeted.
        /// </summary>
        public string TargetOpenId { get; }

        /// <summary>
        /// How the break ended.
        /// </summary>
        public OpenCifsSharedBreakOutcome Outcome { get; }

        /// <summary>
        /// Caching the open holds afterwards.
        /// </summary>
        public Smb2LeaseState RemainingCaching { get; }
    }
}
