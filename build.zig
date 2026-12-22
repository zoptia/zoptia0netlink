const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const netlink = b.addModule("netlink", .{
        .root_source_file = b.path("src/netlink.zig"),
        .target = target,
        .optimize = optimize,
    });

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/tests.zig"),
        .target = target,
        .optimize = optimize,
    });

    const tests = b.addTest(.{
        .root_module = test_mod,
    });

    const run_tests = b.addRunArtifact(tests);
    // The result depends on privileges and on the kernel, which the build
    // cache does not know about: a cached unprivileged run must not stand in
    // for a run as root.
    run_tests.has_side_effects = true;
    const test_step = b.step("test", "Run netlink tests");
    test_step.dependOn(&run_tests.step);

    const examples_step = b.step("examples", "Build the example programs");
    for ([_][]const u8{
        "create_bridge",
        "list_interfaces",
        "manage_addresses",
        "manage_neighbors",
        "manage_routes",
    }) |name| {
        const exe = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(b.fmt("examples/{s}.zig", .{name})),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "netlink", .module = netlink }},
            }),
        });
        examples_step.dependOn(&b.addInstallArtifact(exe, .{}).step);
    }
}
