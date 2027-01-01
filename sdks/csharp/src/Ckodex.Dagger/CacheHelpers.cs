#nullable enable

using System;
using System.Collections.Generic;
using System.Text;

namespace Ckodex.Dagger
{
    public sealed class CacheKeyBuilder
    {
        public const int MaxLength = 128;

        private readonly List<string> _segments = new();

        public CacheKeyBuilder Segment(string value)
        {
            ArgumentException.ThrowIfNullOrEmpty(value);
            ValidateCharacters(value, nameof(value));
            _segments.Add(value);
            return this;
        }

        public string Build()
        {
            if (_segments.Count == 0)
            {
                throw new InvalidOperationException("cache key must contain at least one segment");
            }

            var sb = new StringBuilder();
            for (int i = 0; i < _segments.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append(':');
                }
                sb.Append(_segments[i]);
            }

            return Validate(sb.ToString());
        }

        public static string Validate(string key)
        {
            if (string.IsNullOrEmpty(key))
            {
                throw new ArgumentException("cache key must not be empty", nameof(key));
            }
            if (key.Length > MaxLength)
            {
                throw new ArgumentException($"cache key length {key.Length} exceeds maximum {MaxLength}", nameof(key));
            }
            ValidateCharacters(key, nameof(key));
            return key;
        }

        private static void ValidateCharacters(string value, string paramName)
        {
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool allowed = (c >= 'a' && c <= 'z') ||
                               (c >= 'A' && c <= 'Z') ||
                               (c >= '0' && c <= '9') ||
                               c == '.' || c == '_' || c == ':' || c == '-';
                if (!allowed)
                {
                    throw new ArgumentException(
                        $"cache key contains invalid character U+{((int)c):X4}; allowed set is [a-zA-Z0-9._:-]",
                        paramName);
                }
            }
        }
    }

    public sealed record CacheMountSpec
    {
        public string Path { get; }
        public string CacheKey { get; }
        public CacheSharingMode Sharing { get; }
        public string? Source { get; }
        public string? Owner { get; }

        public CacheMountSpec(
            string path,
            string cacheKey,
            CacheSharingMode sharing = CacheSharingMode.LOCKED,
            string? source = null,
            string? owner = null)
        {
            Path = ValidateMountPath(path);
            CacheKey = CacheKeyBuilder.Validate(cacheKey);
            Sharing = sharing;
            Source = source;
            Owner = owner;
        }

        public static string ValidateMountPath(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                throw new ArgumentException("cache mount path must not be empty", nameof(path));
            }
            if (!path.StartsWith('/'))
            {
                throw new ArgumentException($"cache mount path '{path}' must be an absolute POSIX path", nameof(path));
            }
            for (int i = 0; i < path.Length; i++)
            {
                char c = path[i];
                if (c < 0x20 || c == 0x7F)
                {
                    throw new ArgumentException($"cache mount path contains control character U+{((int)c):X4}", nameof(path));
                }
            }

            string[] segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < segments.Length; i++)
            {
                if (string.Equals(segments[i], "..", StringComparison.Ordinal))
                {
                    throw new ArgumentException($"cache mount path '{path}' must not contain '..' traversal segments", nameof(path));
                }
            }

            return path;
        }
    }

    public static class CachePresets
    {
        public static CacheMountSpec CargoRegistry(string scope = "default") =>
            new("/root/.cargo/registry", new CacheKeyBuilder().Segment("cargo").Segment("registry").Segment(scope).Build(), CacheSharingMode.LOCKED);

        public static CacheMountSpec CargoGit(string scope = "default") =>
            new("/root/.cargo/git", new CacheKeyBuilder().Segment("cargo").Segment("git").Segment(scope).Build(), CacheSharingMode.LOCKED);

        public static CacheMountSpec GoMod(string scope = "default") =>
            new("/go/pkg/mod", new CacheKeyBuilder().Segment("go").Segment("mod").Segment(scope).Build(), CacheSharingMode.LOCKED);

        public static CacheMountSpec GoBuild(string scope = "default") =>
            new("/root/.cache/go-build", new CacheKeyBuilder().Segment("go").Segment("build").Segment(scope).Build(), CacheSharingMode.SHARED);

        public static CacheMountSpec ZigGlobal(string scope = "default") =>
            new("/root/.cache/zig", new CacheKeyBuilder().Segment("zig").Segment("global").Segment(scope).Build(), CacheSharingMode.LOCKED);

        public static CacheMountSpec DotnetNuget(string scope = "default") =>
            new("/root/.nuget/packages", new CacheKeyBuilder().Segment("dotnet").Segment("nuget").Segment(scope).Build(), CacheSharingMode.LOCKED);

        public static CacheMountSpec SwiftPm(string scope = "default") =>
            new("/root/.cache/org.swift.swiftpm", new CacheKeyBuilder().Segment("swift").Segment("pm").Segment(scope).Build(), CacheSharingMode.LOCKED);

        public static CacheMountSpec Pip(string scope = "default") =>
            new("/root/.cache/pip", new CacheKeyBuilder().Segment("pip").Segment("cache").Segment(scope).Build(), CacheSharingMode.LOCKED);
    }

    public static class CacheExtensions
    {
        public static CacheVolume CacheVolume(this Query query, CacheMountSpec spec)
        {
            ArgumentNullException.ThrowIfNull(query);
            ArgumentNullException.ThrowIfNull(spec);
            return query.CacheVolume(spec.CacheKey, spec.Source, spec.Sharing, spec.Owner);
        }

        public static Container WithMountedCache(
            this Container container,
            CacheMountSpec spec,
            string cacheVolumeId,
            bool? inheritOwner = null,
            bool? expand = null)
        {
            ArgumentNullException.ThrowIfNull(container);
            ArgumentNullException.ThrowIfNull(spec);
            ArgumentException.ThrowIfNullOrEmpty(cacheVolumeId);
            return container.WithMountedCache(
                spec.Path,
                cacheVolumeId,
                spec.Source,
                spec.Sharing,
                spec.Owner,
                inheritOwner,
                expand);
        }
    }
}
