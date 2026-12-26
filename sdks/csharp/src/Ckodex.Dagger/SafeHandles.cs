#nullable enable

using System;
using Microsoft.Win32.SafeHandles;

namespace Ckodex.Dagger
{
    internal sealed unsafe class DaggerClientSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private readonly NativeFunctionTable _fn;

        internal DaggerClientSafeHandle(NativeFunctionTable fn, nint handle) : base(true)
        {
            _fn = fn;
            _fn.AddRef();
            SetHandle(handle);
        }

        protected override bool ReleaseHandle()
        {
            _fn.ClientClose(handle);
            _fn.ReleaseRef();
            return true;
        }
    }

    internal sealed unsafe class DaggerQueryBuilderSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private readonly NativeFunctionTable _fn;

        internal DaggerQueryBuilderSafeHandle(NativeFunctionTable fn, nint handle) : base(true)
        {
            _fn = fn;
            _fn.AddRef();
            SetHandle(handle);
        }

        protected override bool ReleaseHandle()
        {
            _fn.QueryBuilderFree(handle);
            _fn.ReleaseRef();
            return true;
        }
    }

    internal sealed unsafe class DaggerCancelTokenSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private readonly NativeFunctionTable _fn;

        internal DaggerCancelTokenSafeHandle(NativeFunctionTable fn, nint handle) : base(true)
        {
            _fn = fn;
            _fn.AddRef();
            SetHandle(handle);
        }

        protected override bool ReleaseHandle()
        {
            _fn.CancelTokenFree(handle);
            _fn.ReleaseRef();
            return true;
        }
    }

    internal sealed unsafe class DaggerSecretSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private readonly NativeFunctionTable _fn;

        internal DaggerSecretSafeHandle(NativeFunctionTable fn, nint handle) : base(true)
        {
            _fn = fn;
            _fn.AddRef();
            SetHandle(handle);
        }

        protected override bool ReleaseHandle()
        {
            _fn.HandleRelease(handle);
            _fn.ReleaseRef();
            return true;
        }
    }

    internal sealed unsafe class DaggerScopeSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private readonly NativeFunctionTable _fn;

        internal DaggerScopeSafeHandle(NativeFunctionTable fn, nint handle) : base(true)
        {
            _fn = fn;
            _fn.AddRef();
            SetHandle(handle);
        }

        protected override bool ReleaseHandle()
        {
            _fn.ScopeFree(handle);
            _fn.ReleaseRef();
            return true;
        }
    }
}
