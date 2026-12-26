# dagger-cabi-gen

Ahead-of-time code generator reading Dagger 1.0 `clientSchemaIntrospectionJson` (from `dagger generate` or engineless `cmd/introspect`) and emitting typed bindings over `specs/abi/dagger.h` for C, C++, Zig, Rust, Python CFFI, and `go-purego`.
