# Offline Zig Package Store (`third_party/vendor-zig/`)

On the DMZ staging host running the exact pinned Zig compiler (`0.17.1`):

```sh
export ZIG_GLOBAL_CACHE_DIR="$(pwd)/.staged-zig-cache"
zig build --fetch
```

Transfer `.staged-zig-cache/p/` across the air gap and pass `--system` / mount into `/var/cache/zig/global/p` during enclave builds.
