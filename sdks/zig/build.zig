const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const default_prefix = if (b.graph.host.result.os.tag == .macos)
        "/opt/homebrew/opt/openssl@3"
    else if (b.graph.host.result.os.tag == .linux and std.os.linux.access("/home/linuxbrew/.linuxbrew/opt/openssl@4/lib", 0) == 0)
        "/home/linuxbrew/.linuxbrew/opt/openssl@4"
    else if (b.graph.host.result.os.tag == .linux and std.os.linux.access("/home/linuxbrew/.linuxbrew/opt/openssl@3/lib", 0) == 0)
        "/home/linuxbrew/.linuxbrew/opt/openssl@3"
    else
        "/usr";
    const crypto_prefix = b.option(
        []const u8,
        "crypto-prefix",
        "Prefix containing OpenSSL 3.5+ / AWS-LC FIPS lib/",
    ) orelse default_prefix;
    const fips_mode = b.option(
        bool,
        "fips",
        "Enforce live EVP_default_properties_is_fips_enabled check on init",
    ) orelse false;
    const lib_dir = b.fmt("{s}/lib", .{crypto_prefix});

    const core_dep = b.dependency("libdagger_zig", .{
        .target = target,
        .optimize = optimize,
        .@"crypto-prefix" = crypto_prefix,
        .fips = fips_mode,
    });

    const core_static = b.addLibrary(.{
        .name = "dagger_zig_core",
        .linkage = .static,
        .root_module = core_dep.module("libdagger_zig"),
    });

    const sdk_opts = b.addOptions();
    sdk_opts.addOption(bool, "fips_enabled", fips_mode);
    sdk_opts.addOptionPath(
        "fixture_bundle_path",
        b.path("../../specs/conformance/airgap-fixtures/signed-bundle-mldsa87.json"),
    );
    sdk_opts.addOptionPath(
        "fixture_trusted_root_path",
        b.path("../../specs/conformance/airgap-fixtures/trusted-root.json"),
    );

    const sdk_mod = b.addModule("dagger", .{
        .root_source_file = b.path("src/dagger.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sdk_mod.addOptions("build_options", sdk_opts);
    sdk_mod.linkLibrary(core_static);
    sdk_mod.addLibraryPath(.{ .cwd_relative = lib_dir });
    sdk_mod.addRPath(.{ .cwd_relative = lib_dir });

    const tests = b.addTest(.{
        .root_module = sdk_mod,
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run standalone Zig SDK tests against Zone Z2 libdagger_zig");
    test_step.dependOn(&run_tests.step);

    const bench_opts = b.addOptions();
    bench_opts.addOption(bool, "fips_enabled", fips_mode);
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("src/bench.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    bench_mod.addImport("dagger", sdk_mod);
    bench_mod.addOptions("build_options", bench_opts);

    const bench_exe = b.addExecutable(.{
        .name = "dagger-zig-bench",
        .root_module = bench_mod,
    });
    const bench_warmup = b.option(usize, "bench-warmup", "Warmup iterations for bench") orelse 100;
    const bench_samples = b.option(usize, "bench-samples", "Measured iterations for bench") orelse 1000;
    const run_bench = b.addRunArtifact(bench_exe);
    run_bench.addArg("--warmup");
    run_bench.addArg(b.fmt("{d}", .{bench_warmup}));
    run_bench.addArg("--samples");
    run_bench.addArg(b.fmt("{d}", .{bench_samples}));
    const bench_step = b.step("bench", "Run standalone Zig SDK micro-benchmarks");
    bench_step.dependOn(&run_bench.step);
}
