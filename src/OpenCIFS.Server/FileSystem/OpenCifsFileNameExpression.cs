namespace OpenCIFS.Server
{
    using System;
    using System.IO.Enumeration;

    /// <summary>
    /// The [MS-FSA] 2.1.4.4 algorithm that decides whether a file name matches a search expression. The server uses it
    /// for QUERY_DIRECTORY; it is public so file systems and tests can apply identical rules.
    /// </summary>
    /// <remarks>
    /// Wildcards: <c>*</c> matches zero or more characters, <c>?</c> matches one character, <c>&lt;</c> (DOS_STAR)
    /// matches zero or more characters up to and including the final period, <c>&gt;</c> (DOS_QM) matches one character
    /// or, at a period or the end of the name, nothing, and <c>"</c> (DOS_DOT) matches a period or zero characters at the
    /// end of the name. Thread safety: stateless and safe for concurrent use.
    /// </remarks>
    public static class OpenCifsFileNameExpression
    {
        /// <summary>
        /// Whether a search expression contains any wildcard character ([MS-FSA] 2.1.4.3).
        /// </summary>
        /// <param name="expression">Search expression.</param>
        /// <returns><c>true</c> when the expression contains <c>*</c>, <c>?</c>, <c>&lt;</c>, <c>&gt;</c>, or <c>"</c>.</returns>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="expression" /> is null.</exception>
        public static bool ContainsWildcards(string expression)
        {
            ArgumentNullException.ThrowIfNull(expression);
            return expression.IndexOfAny(_Wildcards) >= 0;
        }

        /// <summary>
        /// Determine whether <paramref name="fileName" /> matches <paramref name="expression" /> per [MS-FSA] 2.1.4.4.
        /// </summary>
        /// <param name="fileName">File name without wildcards.</param>
        /// <param name="expression">Search expression.</param>
        /// <param name="ignoreCase">Whether the comparison is case-insensitive.</param>
        /// <returns><c>true</c> when the name matches.</returns>
        /// <exception cref="ArgumentNullException">Thrown when an argument is null.</exception>
        public static bool IsMatch(string fileName, string expression, bool ignoreCase)
        {
            ArgumentNullException.ThrowIfNull(fileName);
            ArgumentNullException.ThrowIfNull(expression);

            // Part 1: special-case optimizations.
            if (fileName.Length == 0 && expression.Length != 0)
            {
                return false;
            }

            if (expression.Length == 0 && fileName.Length != 0)
            {
                return false;
            }

            if (expression.Length == 0 && fileName.Length == 0)
            {
                return true;
            }

            if (string.Equals(expression, "*", StringComparison.Ordinal) || string.Equals(expression, "*.*", StringComparison.Ordinal))
            {
                return true;
            }

            if (expression[0] == '*' && expression.IndexOfAny(_Wildcards, 1) < 0)
            {
                return fileName.EndsWith(expression.Substring(1), ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
            }

            if (!ContainsWildcards(expression))
            {
                return string.Equals(fileName, expression, ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
            }

            // Part 2: the wildcard rules, including DOS_STAR, DOS_QM, and DOS_DOT. FileSystemName.MatchesWin32Expression
            // is the managed port of the same object-store algorithm (FsRtlIsNameInExpression).
            return FileSystemName.MatchesWin32Expression(expression, fileName, ignoreCase);
        }

        private static readonly char[] _Wildcards = new char[] { '*', '?', '<', '>', '"' };
    }
}
