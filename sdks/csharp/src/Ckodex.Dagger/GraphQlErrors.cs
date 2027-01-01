#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace Ckodex.Dagger
{
    public sealed record GraphQlErrorLocation(uint Line, uint Column);

    public sealed record GraphQlExecError(
        IReadOnlyList<string> Cmd,
        int ExitCode,
        string Stdout,
        string Stderr);

    public sealed record GraphQlPathSegment
    {
        public bool IsField { get; }
        public string? FieldName { get; }
        public uint? ElementIndex { get; }

        private GraphQlPathSegment(bool isField, string? fieldName, uint? elementIndex)
        {
            IsField = isField;
            FieldName = fieldName;
            ElementIndex = elementIndex;
        }

        public static GraphQlPathSegment Field(string name)
        {
            ArgumentNullException.ThrowIfNull(name);
            return new GraphQlPathSegment(true, name, null);
        }

        public static GraphQlPathSegment Index(uint index) =>
            new GraphQlPathSegment(false, null, index);

        public override string ToString() =>
            IsField ? (FieldName ?? string.Empty) : (ElementIndex?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "0");
    }

    public abstract record GraphQlExtension
    {
        public sealed record Exec(GraphQlExecError ExecError) : GraphQlExtension;
        public sealed record Other(string? Kind) : GraphQlExtension;
    }

    public sealed record GraphQlErrorMessage(
        string Message,
        IReadOnlyList<GraphQlErrorLocation> Locations,
        IReadOnlyList<GraphQlPathSegment> Path,
        GraphQlExtension? Extensions);

    public sealed class GraphQlDomainException : Exception
    {
        public IReadOnlyList<GraphQlErrorMessage> Errors { get; }

        public GraphQlExecError? ExecError =>
            Errors
                .Select(static e => e.Extensions as GraphQlExtension.Exec)
                .FirstOrDefault(static ex => ex is not null)?
                .ExecError;

        public GraphQlDomainException(
            string message,
            IReadOnlyList<GraphQlErrorMessage> errors,
            Exception? innerException = null)
            : base(message, innerException)
        {
            Errors = errors ?? Array.Empty<GraphQlErrorMessage>();
        }
    }

    public static class GraphQlErrorParser
    {
        public static IReadOnlyList<GraphQlErrorMessage> Parse(string json)
        {
            if (string.IsNullOrWhiteSpace(json))
            {
                return Array.Empty<GraphQlErrorMessage>();
            }

            try
            {
                using JsonDocument doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return Array.Empty<GraphQlErrorMessage>();
                }
                if (!doc.RootElement.TryGetProperty("errors", out JsonElement errorsEl) ||
                    errorsEl.ValueKind != JsonValueKind.Array)
                {
                    return Array.Empty<GraphQlErrorMessage>();
                }

                var result = new List<GraphQlErrorMessage>();
                foreach (JsonElement item in errorsEl.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    string message = item.TryGetProperty("message", out JsonElement msgEl) &&
                                     msgEl.ValueKind == JsonValueKind.String
                        ? (msgEl.GetString() ?? string.Empty)
                        : string.Empty;

                    List<GraphQlErrorLocation> locations = ParseLocations(item);
                    List<GraphQlPathSegment> path = ParsePath(item);
                    GraphQlExtension? ext = ParseExtensions(item);

                    result.Add(new GraphQlErrorMessage(message, locations, path, ext));
                }

                return result;
            }
            catch (JsonException)
            {
                return Array.Empty<GraphQlErrorMessage>();
            }
        }

        private static List<GraphQlErrorLocation> ParseLocations(JsonElement item)
        {
            var locations = new List<GraphQlErrorLocation>();
            if (!item.TryGetProperty("locations", out JsonElement locEl) ||
                locEl.ValueKind != JsonValueKind.Array)
            {
                return locations;
            }

            foreach (JsonElement loc in locEl.EnumerateArray())
            {
                if (loc.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }
                uint line = 0;
                uint column = 0;
                if (loc.TryGetProperty("line", out JsonElement lineEl) && lineEl.TryGetUInt32(out uint parsedLine))
                {
                    line = parsedLine;
                }
                if (loc.TryGetProperty("column", out JsonElement colEl) && colEl.TryGetUInt32(out uint parsedCol))
                {
                    column = parsedCol;
                }
                locations.Add(new GraphQlErrorLocation(line, column));
            }

            return locations;
        }

        private static List<GraphQlPathSegment> ParsePath(JsonElement item)
        {
            var path = new List<GraphQlPathSegment>();
            if (!item.TryGetProperty("path", out JsonElement pathEl) ||
                pathEl.ValueKind != JsonValueKind.Array)
            {
                return path;
            }

            foreach (JsonElement seg in pathEl.EnumerateArray())
            {
                if (seg.ValueKind == JsonValueKind.String)
                {
                    path.Add(GraphQlPathSegment.Field(seg.GetString() ?? string.Empty));
                }
                else if (seg.ValueKind == JsonValueKind.Number && seg.TryGetUInt32(out uint idx))
                {
                    path.Add(GraphQlPathSegment.Index(idx));
                }
            }

            return path;
        }

        private static GraphQlExtension? ParseExtensions(JsonElement item)
        {
            if (!item.TryGetProperty("extensions", out JsonElement extEl) ||
                extEl.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            string? kind = null;
            if (extEl.TryGetProperty("_type", out JsonElement typeEl) && typeEl.ValueKind == JsonValueKind.String)
            {
                kind = typeEl.GetString();
            }

            bool isExecError = string.Equals(kind, "EXEC_ERROR", StringComparison.Ordinal) ||
                               extEl.TryGetProperty("exitCode", out _);

            if (isExecError)
            {
                var cmd = new List<string>();
                if (extEl.TryGetProperty("cmd", out JsonElement cmdEl) && cmdEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement arg in cmdEl.EnumerateArray())
                    {
                        if (arg.ValueKind == JsonValueKind.String)
                        {
                            cmd.Add(arg.GetString() ?? string.Empty);
                        }
                    }
                }

                int exitCode = 0;
                if (extEl.TryGetProperty("exitCode", out JsonElement ecEl) && ecEl.TryGetInt32(out int parsedEc))
                {
                    exitCode = parsedEc;
                }

                string stdout = extEl.TryGetProperty("stdout", out JsonElement outEl) && outEl.ValueKind == JsonValueKind.String
                    ? (outEl.GetString() ?? string.Empty)
                    : string.Empty;

                string stderr = extEl.TryGetProperty("stderr", out JsonElement errEl) && errEl.ValueKind == JsonValueKind.String
                    ? (errEl.GetString() ?? string.Empty)
                    : string.Empty;

                return new GraphQlExtension.Exec(new GraphQlExecError(cmd, exitCode, stdout, stderr));
            }

            return new GraphQlExtension.Other(kind);
        }
    }
}
