#nullable enable

using System;

namespace Ckodex.Dagger
{
    public static class DaggerConstants
    {
        public const uint AbiMajor = 1u;
        public const uint AbiMinor = 2u;
        public const uint AbiPatch = 0u;
        public const uint ExpectedAbiVersion = (AbiMajor << 16) | (AbiMinor << 8) | AbiPatch;
        public const int SecretMaxBytes = 128000;
    }

    public enum DaggerStatus : int
    {
        Ok = 0,
        ErrInvalidArg = 1,
        ErrStructSize = 2,
        ErrUnknownFlags = 3,
        ErrFipsPostFailed = 4,
        ErrCryptoPolicyViolation = 5,
        ErrSecretTooLarge = 6,
        ErrSecretUriInvalid = 7,
        ErrSpiffeUnavailable = 8,
        ErrOidcForbidden = 9,
        ErrSlsaUnverified = 10,
        ErrCancelled = 11,
        ErrIo = 12,
        ErrInternal = 13,
        ErrScopeDraining = 14,
        ErrScopeBudgetExhausted = 15,
        ErrScopeQuarantined = 16,
        ErrScopeAuthorityViolation = 17,
    }

    public enum DaggerCryptoProfile : int
    {
        Cnsa2Strict = 1,
        Cnsa2TransitionalX509 = 2,
    }

    public enum DaggerScopePhase : int
    {
        Declared = 0,
        Resolving = 1,
        Verified = 2,
        Ready = 3,
        Serving = 4,
        Draining = 5,
        Closed = 6,
    }

    public enum DaggerCancelCause : int
    {
        None = 0,
        Deadline = 1,
        ParentCancelled = 2,
        Shutdown = 3,
        BudgetExhausted = 4,
        Drift = 5,
        Revoked = 6,
        Quarantine = 7,
    }

    public enum DaggerCancelLevel : int
    {
        Soft = 1,
        Hard = 2,
    }

    public enum DaggerPoolTier : int
    {
        IsolatedPrRo = 0,
        ProtectedRw = 1,
    }

    public enum DaggerBackendKind
    {
        RustFfi,
        ZigCabi,
    }

    public sealed record DaggerFipsInfo(
        uint FipsVersion,
        bool PostVerified,
        DaggerCryptoProfile ActiveProfile,
        string ModuleName);

    public sealed record DaggerEvent(
        ulong RequestId,
        DaggerStatus Status,
        string Payload);

    public sealed record DaggerScopeStatus(
        DaggerScopePhase Phase,
        DaggerCancelCause FirstCause,
        DaggerCancelCause EffectiveCause,
        DaggerCancelLevel CancelLevel,
        ulong DeadlineRemainingMs,
        ulong BudgetWallMsRemaining,
        ulong BudgetOutputBytesRemaining,
        uint BudgetStepsRemaining,
        uint HeartbeatMissed,
        uint OpenChildren,
        bool Cancelled);

    public sealed class DaggerScopeBootOptions
    {
        public string LeaseId { get; init; } = string.Empty;
        public string ScopeUrn { get; init; } = string.Empty;
        public string? CapabilityLockSha384 { get; init; }
        public string? PolicyBundleSha384 { get; init; }
        public string? ResetEvidenceJson { get; init; }
        public ulong DeadlineMs { get; init; } = 5000;
        public ulong EvidenceDeadlineMs { get; init; } = 500;
        public ulong HeartbeatIntervalMs { get; init; } = 500;
        public ulong BudgetWallMs { get; init; } = 5000;
        public ulong BudgetOutputBytes { get; init; } = 4096;
        public uint BudgetSteps { get; init; } = 10;
        public uint BudgetCheckpoints { get; init; } = 4;
        public uint BudgetBranches { get; init; } = 2;
        public DaggerPoolTier AllowedPool { get; init; } = DaggerPoolTier.IsolatedPrRo;
        public DaggerCancelCause LastShutdownCause { get; init; } = DaggerCancelCause.None;
        public bool AllowNetwork { get; init; }
    }

    public sealed class DaggerScopeDeriveOptions
    {
        public string ChildLeaseId { get; init; } = string.Empty;
        public string ChildScopeUrn { get; init; } = string.Empty;
        public ulong DeadlineMs { get; init; } = 2000;
        public ulong EvidenceDeadlineMs { get; init; } = 250;
        public ulong BudgetWallMs { get; init; } = 2000;
        public ulong BudgetOutputBytes { get; init; } = 1024;
        public uint BudgetSteps { get; init; } = 4;
        public uint BudgetCheckpoints { get; init; } = 2;
        public uint BudgetBranches { get; init; } = 1;
        public DaggerPoolTier AllowedPool { get; init; } = DaggerPoolTier.IsolatedPrRo;
        public bool AllowNetwork { get; init; }
    }

    public sealed class DaggerScopeShutdownOptions
    {
        public ulong ShutdownDeadlineMs { get; init; } = 1000;
        public ulong SettleMs { get; init; } = 300;
        public ulong CancelMs { get; init; } = 200;
        public ulong AbortMs { get; init; } = 200;
        public ulong FinalizeMs { get; init; } = 200;
        public ulong ReleaseMs { get; init; } = 100;
    }

    public sealed class DaggerException : Exception
    {
        public DaggerStatus Status { get; }
        public string? ReceiptJson { get; }

        public DaggerException(
            DaggerStatus status,
            string message,
            string? receiptJson = null,
            Exception? innerException = null)
            : base(message, innerException)
        {
            Status = status;
            ReceiptJson = receiptJson;
        }
    }
}
