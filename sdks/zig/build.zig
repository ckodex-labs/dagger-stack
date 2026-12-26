const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const default_prefix = if (b.graph.host.result.os.tag == .macos)
        "/opt/homebrew/opt/openssl@3"
    else if (b.graph.host.result.os.tag == .linux and std.os.linux.access("/home/linuxbrew/.linuxbrew/opt/openssl@4/lib", 0) == 0)
        "/home/linuxbrew/.linuxbrew/opt/openssl@4"
    else
        "/usr";
    const crypto_prefix = b.option(
        []const u8,
        "crypto-prefix",
        "Prefix containing OpenSSL 3.5+ / AWS-LC FIPS lib/",
    ) orelse default_prefix;
    const lib_dir = b.fmt("{s}/lib", .{crypto_prefix});

    const core_dep = b.dependency("libdagger_zig", .{
        .target = target,
        .optimize = optimize,
        .@"crypto-prefix" = crypto_prefix,
    });
    const sdk_dep = b.dependency("dagger_sdk", .{
        .target = target,
        .optimize = optimize,
    });

    const core_static = b.addLibrary(.{
        .name = "dagger_zig_core",
        .linkage = .static,
        .root_module = core_dep.module("libdagger_zig"),
    });

    const sdk_mod = b.addModule("dagger", .{
        .root_source_file = b.path("src/dagger.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sdk_mod.addImport("dagger_sdk", sdk_dep.module("dagger_sdk"));
    sdk_mod.linkLibrary(core_static);
    sdk_mod.addLibraryPath(.{ .cwd_relative = lib_dir });
    sdk_mod.addRPath(.{ .cwd_relative = lib_dir });

    const tests = b.addTest(.{
        .root_module = sdk_mod,
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run thin Zig SDK tests against Zone Z2 libdagger_zig");
    test_step.dependOn(&run_tests.step);
}
