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
        "Prefix containing OpenSSL 3.5+ / AWS-LC FIPS include/ and lib/",
    ) orelse default_prefix;
    const fips_mode = b.option(
        bool,
        "fips",
        "Enforce live EVP_default_properties_is_fips_enabled check on init",
    ) orelse false;

    const opts = b.addOptions();
    opts.addOption(bool, "fips_enabled", fips_mode);

    const lib_dir = b.fmt("{s}/lib", .{crypto_prefix});

    const cnsa2_mod = b.createModule(.{
        .root_source_file = b.path("../../client-core/zig/libdagger-zig/src/cnsa2_crypto.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    cnsa2_mod.addLibraryPath(.{ .cwd_relative = lib_dir });
    cnsa2_mod.addRPath(.{ .cwd_relative = lib_dir });
    cnsa2_mod.linkSystemLibrary("ssl", .{ .use_pkg_config = .no });
    cnsa2_mod.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });

    const mod = b.addModule("dagger_lb_zig", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addOptions("build_options", opts);
    mod.addImport("cnsa2_crypto", cnsa2_mod);
    mod.addLibraryPath(.{ .cwd_relative = lib_dir });
    mod.addRPath(.{ .cwd_relative = lib_dir });
    mod.linkSystemLibrary("ssl", .{ .use_pkg_config = .no });
    mod.linkSystemLibrary("crypto", .{ .use_pkg_config = .no });

    const exe = b.addExecutable(.{
        .name = "dagger-lb-zig",
        .root_module = mod,
    });
    b.installArtifact(exe);

    const unit_tests = b.addTest(.{
        .root_module = mod,
    });

    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run dagger-lb-zig unit tests");
    test_step.dependOn(&run_unit_tests.step);
}
