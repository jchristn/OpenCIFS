namespace OpenCIFS.Transport
{
    using System;

    /// <summary>
    /// Options for a framed pipe transport connection.
    /// </summary>
    public sealed class FramedPipeConnectionOptions
    {
        /// <summary>
        /// Inbound frame channel capacity.
        /// Default value: <c>64</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>4096</c>.
        /// </summary>
        public int InboundFrameCapacity
        {
            get
            {
                return _InboundFrameCapacity;
            }
            set
            {
                _InboundFrameCapacity = Math.Clamp(value, 1, 4096);
            }
        }

        /// <summary>
        /// Outbound frame channel capacity.
        /// Default value: <c>64</c>.
        /// Minimum value: <c>1</c>.
        /// Maximum value: <c>4096</c>.
        /// </summary>
        public int OutboundFrameCapacity
        {
            get
            {
                return _OutboundFrameCapacity;
            }
            set
            {
                _OutboundFrameCapacity = Math.Clamp(value, 1, 4096);
            }
        }

        /// <summary>
        /// Longest time a frame may take to arrive once its first byte has been received. A peer that starts a frame
        /// and then sends the rest too slowly (or never) faults the connection with a <see cref="TimeoutException" />
        /// instead of holding it and its buffer open. The time between frames is not limited.
        /// Default value: <see cref="System.Threading.Timeout.InfiniteTimeSpan" /> (no limit).
        /// Minimum value: 1 millisecond.
        /// Maximum value: 1 day, or <see cref="System.Threading.Timeout.InfiniteTimeSpan" />.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when the value is outside the allowed range.</exception>
        public TimeSpan FrameReceiveTimeout
        {
            get
            {
                return _FrameReceiveTimeout;
            }
            set
            {
                if (value != System.Threading.Timeout.InfiniteTimeSpan && (value < TimeSpan.FromMilliseconds(1) || value > TimeSpan.FromDays(1)))
                {
                    throw new ArgumentOutOfRangeException(nameof(FrameReceiveTimeout), "FrameReceiveTimeout must be between 1 millisecond and 1 day, or infinite.");
                }

                _FrameReceiveTimeout = value;
            }
        }

        private TimeSpan _FrameReceiveTimeout = System.Threading.Timeout.InfiniteTimeSpan;
        private int _InboundFrameCapacity = 64;
        private int _OutboundFrameCapacity = 64;
    }
}

