namespace OpenCIFS.Client.Tests.Shared
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using OpenCIFS.Client;

    /// <summary>
    /// Checks that a client operation facing a misbehaving server ends on its own: it returns, or fails with one of the
    /// client's documented exceptions (<see cref="OpenCifsClientException" /> and its subclasses, or
    /// <see cref="OperationCanceledException" /> when the caller's token was cancelled), and never outlives its
    /// cancellation by more than a short grace period.
    /// </summary>
    internal static class ClientRobustnessAssert
    {
        /// <summary>
        /// Time an operation gets after its token is cancelled before it counts as hung.
        /// </summary>
        internal static readonly TimeSpan CancellationGrace = TimeSpan.FromSeconds(5);

        /// <summary>
        /// Whether <paramref name="exception" /> is one the client documents for a failed operation.
        /// </summary>
        internal static bool IsDocumented(Exception exception)
        {
            return exception is OpenCifsClientException || exception is OperationCanceledException;
        }

        /// <summary>
        /// Run <paramref name="operation" /> with a token cancelled after <paramref name="cancelAfter" />. Returns the
        /// exception it failed with (null when it succeeded). Throws <see cref="InvalidOperationException" /> when the
        /// operation hangs past its cancellation or fails with an undocumented exception type.
        /// </summary>
        internal static async Task<Exception?> RunAsync(string what, TimeSpan cancelAfter, Func<CancellationToken, Task> operation, CancellationToken token)
        {
            using CancellationTokenSource cancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            cancellation.CancelAfter(cancelAfter);
            Task run;

            try
            {
                run = operation(cancellation.Token);
            }
            catch (Exception exception)
            {
                run = Task.FromException(exception);
            }

            Task finished = await Task.WhenAny(run, Task.Delay(cancelAfter + CancellationGrace, token)).ConfigureAwait(false);

            if (finished != run)
            {
                token.ThrowIfCancellationRequested();
                throw new InvalidOperationException(what + " did not finish within " + (cancelAfter + CancellationGrace).TotalSeconds + " s although its token was cancelled after " + cancelAfter.TotalSeconds + " s: the client hung.");
            }

            try
            {
                await run.ConfigureAwait(false);
                return null;
            }
            catch (Exception exception) when (IsDocumented(exception))
            {
                return exception;
            }
            catch (Exception exception)
            {
                throw new InvalidOperationException(what + " failed with the undocumented exception " + exception.GetType().FullName + ": " + exception.Message + Environment.NewLine + exception.StackTrace, exception);
            }
        }

        /// <summary>
        /// As <see cref="RunAsync" />, and require a failure of type <typeparamref name="TException" /> (a subclass counts).
        /// </summary>
        internal static async Task<TException> FailsWithAsync<TException>(string what, TimeSpan cancelAfter, Func<CancellationToken, Task> operation, CancellationToken token)
            where TException : Exception
        {
            Exception? exception = await RunAsync(what, cancelAfter, operation, token).ConfigureAwait(false);

            if (exception == null)
            {
                throw new InvalidOperationException(what + " succeeded; a " + typeof(TException).Name + " was expected.");
            }

            if (exception is TException typed)
            {
                return typed;
            }

            throw new InvalidOperationException(what + " failed with " + exception.GetType().Name + " (" + exception.Message + "); a " + typeof(TException).Name + " was expected.", exception);
        }
    }
}
