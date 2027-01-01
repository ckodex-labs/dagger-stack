#nullable enable

using System;
using System.Globalization;

namespace Ckodex.Dagger
{
    /// <summary>
    /// Configuration for connecting to a local Dagger session (strictly offline; never downloads binaries).
    /// </summary>
    public sealed class SessionConfig
    {
        public string? WorkdirPath { get; init; }
        public string? ConfigPath { get; init; }
        public bool LoadWorkspaceModules { get; init; }
        public string? CliPath { get; init; }
        public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);
        public TimeSpan? ExecuteTimeout { get; init; }

        /// <summary>
        /// Parses a <c>DAGGER_SESSION_PORT</c> value (<c>1..=65535</c>) into a strict loopback HTTP session URI.
        /// </summary>
        public static string ParseSessionPortUri(string raw)
        {
            if (raw is null)
            {
                throw new DaggerException(
                    DaggerStatus.ErrInvalidArg,
                    "invalid DAGGER_SESSION_PORT: value is null");
            }

            string trimmed = raw.Trim();
            if (trimmed.Length == 0 ||
                !ushort.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) ||
                port == 0)
            {
                throw new DaggerException(
                    DaggerStatus.ErrInvalidArg,
                    $"invalid DAGGER_SESSION_PORT '{trimmed}': expected integer 1..=65535");
            }

            return $"http://127.0.0.1:{port}/query";
        }
    }
}
