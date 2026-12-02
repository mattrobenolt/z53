const std = @import("std");

const benchmark = @import("src/build/benchmark.zig");
const config = @import("src/build/config.zig");
const resolver = @import("src/build/resolver.zig");
const runtime = @import("src/build/runtime.zig");
const wire = @import("src/build/wire.zig");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const tls = b.dependency("tls", .{
        .target = target,
        .optimize = optimize,
    }).module("tls");
    const stdx = b.dependency("stdx", .{
        .target = target,
        .optimize = optimize,
    }).module("stdx");
    // Zig keeps the first library entry, so update it rather than append a duplicate.
    for (tls.link_objects.items) |*object| {
        switch (object.*) {
            .system_lib => |*library| {
                if (std.mem.eql(u8, library.name, "crypto")) library.use_pkg_config = .force;
            },
            else => {},
        }
    }
    const executable_options: std.Build.ExecutableOptions = .{
        .name = "z53",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "tls", .module = tls },
                .{ .name = "stdx", .module = stdx },
            },
        }),
    };
    const executable = b.addExecutable(executable_options);
    // Emit an rpath for each library search path. Zig stops doing this once a
    // target is named explicitly, which a Nix build must do.
    executable.each_lib_rpath = true;
    b.installArtifact(executable);
    const run = b.addRunArtifact(executable);
    run.addPassthruArgs();
    b.step("run", "Run z53 with a configuration file").dependOn(&run.step);
    b.step("check", "Check compilation without linking").dependOn(
        &b.addExecutable(executable_options).step,
    );
    addTests(b, executable, tls, stdx);
}

fn addTests(
    b: *std.Build,
    executable: *std.Build.Step.Compile,
    tls: *std.Build.Module,
    stdx: *std.Build.Module,
) void {
    const test_step = b.step("test", "Run every unit test suite");
    const test_compile = b.step("test-compile", "Check unit test compilation without linking");
    const testingx = b.dependencyLazy("testingx", .{}) catch return;
    const target = executable.root_module.resolved_target.?;
    const unit_step = b.step("test-unit", "Run dependency API and startup tests");
    test_step.dependOn(unit_step);
    // SPEC §8.1: sandbox checks select TLS APIs without a host trust-store dependency.
    const filter = b.option([]const u8, "unit-filter", "Select a foundation test");
    const options: std.Build.TestOptions = .{
        .filters = if (filter) |value| &.{value} else &.{},
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/foundation.zig"),
            .target = target,
            .optimize = executable.root_module.optimize,
            .imports = &.{.{ .name = "tls", .module = tls }},
        }),
        .test_runner = .{ .path = testingx.path("src/runner.zig"), .mode = .simple },
    };
    options.root_module.link_libc = true;
    test_compile.dependOn(&b.addTest(options).step);
    const run_tests = b.addRunArtifact(b.addTest(options));
    run_tests.has_side_effects = true;
    unit_step.dependOn(&run_tests.step);
    addSupportTests(b, executable, testingx, test_step, test_compile);
    runtime.add(b, executable, stdx, testingx, test_step, test_compile);
    config.add(b, executable, stdx, testingx, test_step, test_compile);
    resolver.add(b, executable, stdx, testingx, test_step, test_compile);
    benchmark.addSmoke(b, &target, tls, stdx, testingx, test_step, test_compile);
    wire.add(
        b,
        &target,
        executable.root_module.optimize.?,
        stdx,
        testingx,
        test_step,
        test_compile,
    );
}

fn addSupportTests(
    b: *std.Build,
    executable: *std.Build.Step.Compile,
    testingx: *std.Build.Dependency,
    all: *std.Build.Step,
    compile: *std.Build.Step,
) void {
    const suites = .{
        .{ "test-diagnostics", "src/runtime/failure.zig", "Run inline diagnostic tests" },
    };
    inline for (suites) |suite| {
        const options: std.Build.TestOptions = .{
            .root_module = b.createModule(.{
                .root_source_file = b.path(suite[1]),
                .target = executable.root_module.resolved_target.?,
                .optimize = executable.root_module.optimize,
                .imports = &.{.{
                    .name = "tls",
                    .module = executable.root_module.import_table.get("tls").?,
                }},
                .link_libc = true,
            }),
            .test_runner = .{ .path = testingx.path("src/runner.zig"), .mode = .simple },
        };
        compile.dependOn(&b.addTest(options).step);
        const run = b.addRunArtifact(b.addTest(options));
        run.has_side_effects = true;
        const step = b.step(suite[0], suite[2]);
        step.dependOn(&run.step);
        all.dependOn(step);
    }
}
