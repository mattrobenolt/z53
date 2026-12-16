const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const builtin = @import("builtin");

const validation = @import("config/validation.zig");
const RecordType = @import("wire.zig").RecordType;
const names = @import("wire/name.zig");

pub const Endpoint = @import("config/endpoint.zig").Endpoint;
pub const Name = names.Name;

const test_config = @This();

pub const dns_port: u16 = 53;
pub const dot_port: u16 = 853;
pub const denial_ttl_s_min: u32 = 5;

pub const default_path = "/etc/z53/z53.zon";
pub const source_bytes_max = 65536;
pub const workspace_bytes_max = 4 * 1024 * 1024;
pub const zones_max = 64;
pub const listeners_max = 16;
pub const upstreams_max = 16;
pub const depth_labels_max = 16;
pub const cache_capacity_max = 100000;
pub const cache_entries_max = 1000000;
pub const cache_packet_bytes_min = 64 * 1024;
pub const cache_packet_bytes_max = 256 * 1024 * 1024;
pub const cache_packet_bytes_total_max = 512 * 1024 * 1024;

pub const Error = error{InvalidConfig};

pub const QueryType = union(enum(u16)) {
    number: u16 = 0,
    A: void = @backingInt(RecordType.a),
    NS: void = @backingInt(RecordType.ns),
    CNAME: void = @backingInt(RecordType.cname),
    SOA: void = @backingInt(RecordType.soa),
    PTR: void = @backingInt(RecordType.ptr),
    MX: void = @backingInt(RecordType.mx),
    TXT: void = @backingInt(RecordType.txt),
    AAAA: void = @backingInt(RecordType.aaaa),
    SRV: void = @backingInt(RecordType.srv),
    NAPTR: void = @backingInt(RecordType.naptr),
    DS: void = @backingInt(RecordType.ds),
    RRSIG: void = @backingInt(RecordType.rrsig),
    NSEC: void = @backingInt(RecordType.nsec),
    DNSKEY: void = @backingInt(RecordType.dnskey),
    NSEC3: void = @backingInt(RecordType.nsec3),
    TLSA: void = @backingInt(RecordType.tlsa),
    SVCB: void = @backingInt(RecordType.svcb),
    HTTPS: void = @backingInt(RecordType.https),
    ANY: void = @backingInt(RecordType.any),

    pub fn code(self: QueryType) RecordType {
        return switch (self) {
            .number => |number| @fromBackingInt(@intCast(number)),
            else => @fromBackingInt(@intCast(@backingInt(self))),
        };
    }
};

pub const Hosts = struct {
    path: []const u8 = "/etc/hosts",
    ttl: u32 = 30,
    reload_s: u32 = 5,
};

pub const Tls = struct {
    server_name: []const u8,
};

pub const Upstream = struct {
    address: []const u8,
    tls: ?Tls = null,
    // Queries this upstream over TCP regardless of client transport.
    force_tcp: bool = false,

    pub fn endpoint(self: *const Upstream, target: *Endpoint) void {
        target.parse(self.address, if (self.tls != null) dot_port else dns_port) catch unreachable;
    }
};

pub const Cache = struct {
    max_ttl_s: u32 = 3600,
    min_ttl_s: u32 = 5,
    neg_max_ttl_s: u32 = 1800,
    capacity: u32 = 10000,
    packet_bytes_max: u32 = 8 * 1024 * 1024,

    pub fn denialMaximum(self: *const Cache) u32 {
        return @min(self.max_ttl_s, self.neg_max_ttl_s);
    }
};

pub const Zone = struct {
    suffix: []const u8,
    hosts: ?Hosts = null,
    nodata: []const QueryType = &.{},
    max_depth: ?u16 = null,
    upstreams: []const Upstream,
    max_fails: u32 = 2,
    health_check_interval_s: f64 = 0.5,
    read_timeout_s: f64 = 2,
    conn_expire_s: f64 = 10,
    cache: ?Cache = .{},
    serve_stale_s: u32 = 0,
    rotate: bool = false,
};

pub const Config = struct {
    listen: []const []const u8 = &.{"127.0.0.1:53"},
    zones: []Zone,
    /// Wire names parsed from the canonical zone suffixes, parallel to zones.
    /// parse builds them once; a hand-built Config leaves them absent.
    routes: ?[]const Name = null,
};

pub const Diagnostic = struct {
    path: []const u8,
    line: u32 = 1,
    column: u32 = 1,
    reason: [512]u8 = undefined,
    length: u16 = 0,

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.reason[0..self.length];
    }

    pub fn set(self: *Diagnostic, reason: []const u8) Error {
        self.length = @intCast(@min(reason.len, self.reason.len));
        @memcpy(self.reason[0..self.length], reason[0..self.length]);
        return error.InvalidConfig;
    }

    pub fn position(self: *Diagnostic, source: []const u8, offset: usize) void {
        self.line = 1;
        self.column = 1;
        for (source[0..offset]) |byte| {
            if (byte == '\n') {
                self.line += 1;
                self.column = 1;
            } else self.column += 1;
        }
    }

    pub fn format(self: *const Diagnostic, writer: *Io.Writer) Io.Writer.Error!void {
        try writer.print("{s}:{d}:{d}: error: {s}\n", .{
            self.path, self.line, self.column, self.message(),
        });
    }
};

/// Parsed storage borrows workspace; reusing it invalidates the previous Config.
/// Source and workspace must not overlap. Source is borrowed only during this call.
/// Diagnostic owns its reason and borrows its path. Failure invalidates target.
pub fn parse(
    target: *Config,
    source: [:0]const u8,
    workspace: []u8,
    diagnostic: *Diagnostic,
) Error!void {
    errdefer target.* = undefined;
    diagnostic.line = 1;
    diagnostic.column = 1;
    diagnostic.length = 0;
    try preflight(source, diagnostic);
    const memory = workspace[0..@min(workspace.len, workspace_bytes_max)];
    var fixed: std.heap.FixedBufferAllocator = .init(memory);
    const allocator = fixed.allocator();
    // Ast and Zoir stay alive for the whole call because validation reads their
    // node positions. The parse results outlive them only as workspace bytes.
    var ast = std.zig.Ast.parse(allocator, source, .{ .mode = .zon }) catch {
        return diagnostic.set("configuration workspace exhausted");
    };
    defer ast.deinit(allocator);
    var zoir = std.zig.ZonGen.generate(allocator, ast, .{ .parse_str_lits = false }) catch {
        return diagnostic.set("configuration workspace exhausted");
    };
    defer zoir.deinit(allocator);
    var diagnostics: std.zon.parse.Diagnostics = undefined;
    target.* = std.zon.parse.fromZoir(Config, .{
        .arena = allocator,
        .ast = &ast,
        .zoir = &zoir,
        .diagnostics = &diagnostics,
    }) catch |err| {
        if (err == error.OutOfMemory) return diagnostic.set("configuration workspace exhausted");
        if (diagnostics.errors.len > 0) {
            const failure = diagnostics.errors[0];
            diagnostic.line = @intCast(failure.loc.line + 1);
            diagnostic.column = @intCast(failure.loc.column + 1);
            var writer: Io.Writer = .fixed(&diagnostic.reason);
            writer.print("{s}", .{failure.msg}) catch {
                // The fixed diagnostic retains the available prefix of an oversized message.
                assert(writer.end <= diagnostic.reason.len);
            };
            diagnostic.length = @intCast(writer.end);
        }
        return error.InvalidConfig;
    };
    var context: validation.Context = .{
        .ast = &ast,
        .zoir = &zoir,
        .diagnostic = diagnostic,
    };
    try context.validate(allocator, target);
    // Validation leaves every suffix canonical, so route() can compare wire
    // names instead of reparsing the text for each query.
    const routes = allocator.alloc(Name, target.zones.len) catch {
        return diagnostic.set("configuration workspace exhausted");
    };
    for (target.zones, routes) |*zone, *route_name| {
        route_name.* = .{};
        route_name.fromText(zone.suffix) catch unreachable;
    }
    target.routes = routes;
}

/// Caller provides source_bytes_max + 2 bytes for the oversize check and sentinel.
pub fn load(
    target: *Config,
    io: Io,
    source_buffer: []u8,
    workspace: []u8,
    diagnostic: *Diagnostic,
) Error!void {
    assert(source_buffer.len >= source_bytes_max + 2);
    diagnostic.line = 1;
    diagnostic.column = 1;
    const source = Io.Dir.cwd().readFile(
        io,
        diagnostic.path,
        source_buffer[0 .. source_bytes_max + 1],
    ) catch |err| {
        return diagnostic.set(@errorName(err));
    };
    source_buffer[source.len] = 0;
    try parse(target, source_buffer[0..source.len :0], workspace, diagnostic);
}

fn preflight(source: [:0]const u8, diagnostic: *Diagnostic) Error!void {
    if (source.len > source_bytes_max) {
        diagnostic.position(source, source_bytes_max);
        return diagnostic.set("configuration exceeds 65536 bytes");
    }
    var tokenizer: std.zig.Tokenizer = .init(source);
    var depth: u16 = 0;
    var tokens: u32 = 0;
    var previous: std.zig.Token.Tag = .eof;
    while (tokens < 8192) : (tokens += 1) {
        const token = tokenizer.next();
        switch (token.tag) {
            .eof => return,
            .l_brace, .l_bracket, .l_paren => {
                depth += 1;
                if (depth > 16) {
                    diagnostic.position(source, token.loc.start);
                    return diagnostic.set("configuration nesting exceeds 16");
                }
            },
            .r_brace, .r_bracket, .r_paren => depth -|= 1,
            .minus => {
                if (previous == .minus) {
                    diagnostic.position(source, token.loc.start);
                    return diagnostic.set("repeated negation is not valid ZON");
                }
            },
            .period,
            .comma,
            .equal,
            .identifier,
            .string_literal,
            .multiline_string_literal_line,
            .char_literal,
            .number_literal,
            => {},
            else => {
                // std's AST parser also accepts Zig; exclude its recursive prefix grammar.
                diagnostic.position(source, token.loc.start);
                return diagnostic.set("token is not valid in ZON");
            },
        }
        previous = token.tag;
    }
    const extra = tokenizer.next();
    if (extra.tag == .eof) return;
    diagnostic.position(source, extra.loc.start);
    return diagnostic.set("configuration exceeds 8192 tokens");
}

/// Query names retain wire label framing, including literal dots inside labels.
/// Routing does not allocate and returns null when the resolver must answer REFUSED.
pub fn route(config: *const Config, name: *const Name) ?u16 {
    name.validate() catch return null;
    if (config.routes) |routes| {
        assert(config.zones.len <= routes.len);
        return routeSelected(config, name, true);
    }
    return routeSelected(config, name, false);
}

fn routeSelected(config: *const Config, name: *const Name, comptime parsed: bool) ?u16 {
    var selected: ?u16 = null;
    var length: usize = 0;
    for (config.zones, 0..) |*zone, index| {
        if (zone.suffix.len <= length) continue;
        var suffix: Name = .{};
        const target = if (parsed) &config.routes.?[index] else suffix: {
            suffix.fromText(zone.suffix) catch unreachable;
            break :suffix &suffix;
        };
        if (matches(name, target)) {
            selected = @intCast(index);
            length = zone.suffix.len;
        }
    }
    return selected;
}

fn matches(name: *const Name, suffix: *const Name) bool {
    var offset: usize = 0;
    while (offset < name.length) {
        if (std.ascii.eqlIgnoreCase(name.wire()[offset..], suffix.wire())) return true;
        offset += @as(usize, name.bytes[offset]) + 1;
    }
    return false;
}

/// The slice excludes argv[0]. Reject ambiguous or repeated overrides.
pub fn configPath(arguments: []const []const u8) error{InvalidArguments}![]const u8 {
    if (arguments.len == 0) return default_path;
    if (arguments.len != 2) return error.InvalidArguments;
    if (!std.mem.eql(u8, arguments[0], "-c")) return error.InvalidArguments;
    if (arguments[1].len == 0) return error.InvalidArguments;
    return arguments[1];
}

comptime {
    if (builtin.is_test) _ = ConfigTests;
}

const ConfigTests = struct {
    const testing = std.testing;
    const expect = testing.expect;
    const equal = testing.expectEqual;
    const strings = testing.expectEqualStrings;

    const upstream = ".{ .address = \"127.0.0.1:1053\" }";
    const zone_start = ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{" ++ upstream ++ "}, ";
    const zone_end = " } } }";
    const minimal = ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{" ++ upstream ++ "} } } }";

    const Harness = struct {
        workspace: []u8,
        parsed: test_config.Config = undefined,
        diagnostic: test_config.Diagnostic = .{ .path = "test.zon" },

        fn init(self: *Harness) !void {
            self.* = .{ .workspace = try testing.allocator.alloc(
                u8,
                test_config.workspace_bytes_max,
            ) };
        }

        fn deinit(self: *Harness) void {
            testing.allocator.free(self.workspace);
            self.* = undefined;
        }

        fn parse(self: *Harness, source: [:0]const u8) test_config.Error!void {
            try test_config.parse(&self.parsed, source, self.workspace, &self.diagnostic);
        }

        fn rejects(self: *Harness, source: [:0]const u8, reason: []const u8) !void {
            try testing.expectError(error.InvalidConfig, self.parse(source));
            if (std.mem.find(u8, self.diagnostic.message(), reason) == null) {
                std.debug.print("expected reason containing '{s}', got: {f}", .{
                    reason, &self.diagnostic,
                });
                return error.TestUnexpectedResult;
            }
            try expect(self.diagnostic.line > 0);
            try expect(self.diagnostic.column > 0);
        }
    };

    // SPEC §5 and §7: omitted settings retain every reference default.
    test "typed configuration defaults" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        try harness.parse(minimal);
        try strings("127.0.0.1:53", harness.parsed.listen[0]);
        const zone = &harness.parsed.zones[0];
        try strings(".", zone.suffix);
        try equal(null, zone.hosts);
        try equal(0, zone.nodata.len);
        try equal(2, zone.max_fails);
        try equal(0.5, zone.health_check_interval_s);
        try equal(2, zone.read_timeout_s);
        try equal(10, zone.conn_expire_s);
        try equal(0, zone.serve_stale_s);
        try equal(false, zone.rotate);
        try equal(false, zone.upstreams[0].force_tcp);
        try equal(null, zone.upstreams[0].tls);
        try testing.expectEqualDeep(test_config.Cache{}, zone.cache.?);
    }

    // SPEC §6: parse actual shipped files, preserving the deployment differences.
    test "both reference configuration files parse and validate" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        var source: [test_config.source_bytes_max + 2]u8 = undefined;
        const paths = [_][]const u8{ "examples/launchpad.zon", "examples/darwin.zon" };
        for (paths, 0..) |path, index| {
            harness.diagnostic.path = path;
            try test_config.load(
                &harness.parsed,
                testing.io,
                &source,
                harness.workspace,
                &harness.diagnostic,
            );
            try equal(@as(usize, 2) + index, harness.parsed.zones.len);
            try strings("127.0.0.1:53", harness.parsed.listen[0]);
            const root = &harness.parsed.zones[0];
            try strings(".", root.suffix);
            try strings(
                if (index == 0) "169.254.169.253:53" else "192.168.2.100:53",
                root.upstreams[0].address,
            );
            try equal(3, root.upstreams.len);
            try strings("1.1.1.1:853", root.upstreams[1].address);
            try strings("1.0.0.1:853", root.upstreams[2].address);
            for (root.upstreams[1..]) |*item| {
                try strings("one.one.one.one", item.tls.?.server_name);
                var endpoint: test_config.Endpoint = undefined;
                item.endpoint(&endpoint);
                try equal(853, endpoint.port);
            }
            try testing.expectEqualDeep(test_config.Hosts{}, root.hosts.?);
            try equal(28, @backingInt(root.nodata[0].code()));
            try equal(1, root.nodata.len);
            try equal(1, root.max_fails);
            try equal(5, root.health_check_interval_s);
            try equal(true, root.rotate);
            const tailscale = &harness.parsed.zones[1];
            if (index == 0) {
                try strings("tail45c3.ts.net.", tailscale.suffix);
                try equal(1, tailscale.nodata.len);
                try equal(1, tailscale.max_depth.?);
            } else {
                try strings("ts.net.", tailscale.suffix);
                try equal(0, tailscale.nodata.len);
                try equal(null, tailscale.max_depth);
            }
            try strings("100.100.100.100:53", tailscale.upstreams[0].address);
            try equal(1, tailscale.upstreams.len);
            try equal(@as(u32, 1) + @as(u32, @intCast(index)), tailscale.max_fails);
            try equal(30, tailscale.cache.?.max_ttl_s);
            try equal(30, tailscale.cache.?.denialMaximum());
            try testing.expectEqualDeep(test_config.Hosts{}, tailscale.hosts.?);
            if (index == 1) {
                const cluster = &harness.parsed.zones[2];
                try strings("svc.cluster.local.", cluster.suffix);
                try strings("192.168.194.138:53", cluster.upstreams[0].address);
                try equal(true, cluster.upstreams[0].force_tcp);
                try equal(60, cluster.health_check_interval_s);
                try equal(true, cluster.rotate);
            }
        }
    }

    // SPEC §5: optional hosts/cache settings and TLS default port remain expressible.
    test "explicit optional settings and transport ports" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        try harness.parse(
            \\.{ .zones = .{ .{
            \\ .suffix = "Ts.NET", .hosts = .{ .path = "/tmp/hosts", .ttl = 42, .reload_s = 0 },
            \\ .cache = null, .serve_stale_s = 300, .max_fails = 0,
            \\ .upstreams = .{ .{
            \\  .address = "[::1]", .tls = .{ .server_name = "localhost" }, .force_tcp = true,
            \\ } },
            \\ .nodata = .{ .A, .AAAA, .{ .number = 65280 } },
            \\ .max_depth = 1,
            \\} } }
        );
        const zone = &harness.parsed.zones[0];
        try strings("ts.net.", zone.suffix);
        try equal(null, zone.cache);
        try equal(300, zone.serve_stale_s);
        try equal(0, zone.max_fails);
        try strings("/tmp/hosts", zone.hosts.?.path);
        try equal(42, zone.hosts.?.ttl);
        try equal(0, zone.hosts.?.reload_s);
        try equal(65280, @backingInt(zone.nodata[2].code()));
        try equal(1, zone.max_depth.?);
        var endpoint: test_config.Endpoint = undefined;
        zone.upstreams[0].endpoint(&endpoint);
        try equal(853, endpoint.port);
        try strings("::1", endpoint.host);
        try endpoint.parse("localhost", 53);
        try equal(53, endpoint.port);
        try endpoint.parse("[::1]:1053", 53);
        try equal(1053, endpoint.port);
    }

    // SPEC §5: unknown fields and missing required fields fail typed std.zon parsing.
    test "typed schema rejects unknown missing and mistyped fields" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        const cases = .{
            .{ ".{ .zones = .{}, .typo = 1 }", "unexpected field" },
            .{
                ".{}",
                "missing required field",
            },
            .{
                ".{ .zones = .{ .{ .suffix = \".\" } } }",
                "missing required field",
            },
            .{
                ".{ .zones = .{ .{ .upstreams = .{" ++ upstream ++ "} } } }",
                "missing required field",
            },
            .{
                ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{ .{} } } } }",
                "missing required field",
            },
            .{
                ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{ " ++
                    ".{ .address = \"127.0.0.1\", .tls = .{} } } } } }",
                "missing required field",
            },
            .{ zone_start ++ ".rotate = 1" ++ zone_end, "expected type 'bool'" },
            .{ zone_start ++ ".cache = .{ .typo = 1 }" ++ zone_end, "unexpected field" },
            .{ zone_start ++ ".hosts = .{ .typo = 1 }" ++ zone_end, "unexpected field" },
            .{
                ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{ " ++
                    ".{ .address = \"127.0.0.1\", " ++
                    ".tls = .{ .server_name = \"localhost\", .typo = 1 } } } } } }",
                "unexpected field",
            },
            .{ ".{ .zones = ", "expected expression" },
        };
        inline for (cases) |case| try harness.rejects(case[0], case[1]);
    }

    // SPEC §5: every semantic validation rejects the offending configuration.
    test "zone and TTL validation errors" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        try harness.rejects(
            ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{} } } }",
            "at least one upstream",
        );
        try harness.rejects(
            ".{ .zones = .{ .{ .suffix = \"Ts.NET\", .upstreams = .{" ++ upstream ++
                "} }, .{ .suffix = \"ts.net.\", .upstreams = .{" ++ upstream ++ "} } } }",
            "duplicate zone suffix",
        );
        const cases = .{
            .{ ".cache = .{ .min_ttl_s = 31, .max_ttl_s = 30 }", "min_ttl_s exceeds" },
            .{ ".cache = .{ .neg_max_ttl_s = 4 }", "denial maximum" },
            .{ ".cache = .{ .min_ttl_s = 0, .max_ttl_s = 4 }", "denial maximum" },
            .{ ".cache = .{ .capacity = 0 }", "capacity must be positive" },
            .{ ".cache = .{ .capacity = 100001 }", "exceeds 100000" },
            .{ ".read_timeout_s = nan", "finite" },
            .{ ".health_check_interval_s = inf", "finite" },
            .{ ".conn_expire_s = -1", "at least 0.001" },
            .{ ".read_timeout_s = 0", "at least 0.001" },
            .{ ".health_check_interval_s = 86401", "exceeds 86400" },
            .{ ".hosts = .{ .path = \"\" }", "must not be empty" },
            .{ ".hosts = .{ .path = \"a\\x00b\" }", "contains NUL" },
            .{ ".max_depth = 17", "max_depth exceeds" },
        };
        inline for (cases) |case| {
            try harness.rejects(zone_start ++ case[0] ++ zone_end, case[1]);
        }
        try harness.parse(zone_start ++
            ".cache = .{ .min_ttl_s = 5, .max_ttl_s = 5, .neg_max_ttl_s = 5 }" ++ zone_end);
        try equal(5, harness.parsed.zones[0].cache.?.denialMaximum());
    }

    // SPEC §4–5: semantic errors use actual AST positions, not searched text or line 1.
    test "semantic and typed diagnostics report exact source positions" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        try harness.rejects(
            \\.{
            \\ .zones = .{
            \\  .{ .suffix = ".", // .upstreams = .{} is a decoy.
            \\     .upstreams = .{},
            \\  },
            \\ },
            \\}
        , "at least one upstream");
        try equal(4, harness.diagnostic.line);
        try equal(19, harness.diagnostic.column);
        try testing.expectFmt(
            "test.zon:4:19: error: zone requires at least one upstream\n",
            "{f}",
            .{&harness.diagnostic},
        );
        try harness.rejects(".{\n .zones = .{},\n .typo = 1,\n}", "unexpected field");
        try equal(3, harness.diagnostic.line);
        try equal(3, harness.diagnostic.column);
        try harness.rejects(
            ".{\n .zones = .{ .{ .suffix = \".\",\n .upstreams = .{ " ++
                ".{ .address = \"127.0.0.1\", .tls = .{} } } } } }",
            "server_name",
        );
        try equal(3, harness.diagnostic.line);
        try expect(harness.diagnostic.column > 40);
    }

    // SPEC §3.1, §5; RFC 1035 §2.3.4: longest case-insensitive label-boundary routing.
    test "canonical suffix routing including binary label boundaries" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        try harness.parse(".{ .zones = .{ " ++
            ".{ .suffix = \"TS.NET\", .upstreams = .{" ++ upstream ++ "} }, " ++
            ".{ .suffix = \".\", .upstreams = .{" ++ upstream ++ "} }, " ++
            ".{ .suffix = \"deep.ts.net.\", .upstreams = .{" ++ upstream ++ "} } } }");
        try strings("ts.net.", harness.parsed.zones[0].suffix);
        var name: test_config.Name = .{};
        const cases = .{
            .{ "Ts.NeT.", 0 },   .{ "x.ts.net", 0 }, .{ "X.DEEP.TS.NET.", 2 },
            .{ "nots.net.", 1 }, .{ "xts.net.", 1 }, .{ "ts.net.evil.", 1 },
            .{ ".", 1 },
        };
        // The suffix text fallback selects the same zone as the parsed table.
        const routes = harness.parsed.routes;
        harness.parsed.routes = null;
        inline for (cases) |case| {
            try name.fromText(case[0]);
            try equal(@as(?u16, case[1]), test_config.route(&harness.parsed, &name));
        }
        harness.parsed.routes = routes;
        inline for (cases) |case| {
            try name.fromText(case[0]);
            try equal(@as(?u16, case[1]), test_config.route(&harness.parsed, &name));
        }
        name.length = 12;
        @memcpy(name.bytes[0..12], &[_]u8{ 6, 'x', '.', 'd', 'e', 'e', 'p', 2, 't', 's', 0, 0 });
        // Invalid wire names do not reach suffix matching.
        try equal(null, test_config.route(&harness.parsed, &name));
        name.length = 10;
        @memcpy(name.bytes[0..10], &[_]u8{ 8, 'x', '.', 't', 's', '.', 'n', 'e', 't', 0 });
        try equal(@as(?u16, 1), test_config.route(&harness.parsed, &name));
        harness.parsed.zones = harness.parsed.zones[0..1];
        try name.fromText("other.net.");
        try equal(null, test_config.route(&harness.parsed, &name));
    }

    // SPEC §1.7 and §5: startup path defaults and override have no socket dependency.
    test "configuration path arguments" {
        try strings("/etc/z53/z53.zon", try test_config.configPath(&.{}));
        try strings("/tmp/test.zon", try test_config.configPath(&.{ "-c", "/tmp/test.zon" }));
        try testing.expectError(error.InvalidArguments, test_config.configPath(&.{"-c"}));
        try testing.expectError(error.InvalidArguments, test_config.configPath(&.{ "-c", "" }));
        try testing.expectError(
            error.InvalidArguments,
            test_config.configPath(&.{ "--config", "test.zon" }),
        );
        try testing.expectError(
            error.InvalidArguments,
            test_config.configPath(&.{ "-c", "a", "-c", "b" }),
        );
    }

    // SPEC §1.11 and §5: parser memory, source, token count and nesting are bounded.
    test "configuration parser resource limits" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        var bytes: [test_config.source_bytes_max + 2]u8 = @splat(' ');
        bytes[test_config.source_bytes_max + 1] = 0;
        try harness.rejects(bytes[0 .. test_config.source_bytes_max + 1 :0], "exceeds 65536 bytes");
        try equal(65537, harness.diagnostic.column);
        @memcpy(bytes[0..minimal.len], minimal);
        bytes[test_config.source_bytes_max] = 0;
        try harness.parse(bytes[0..test_config.source_bytes_max :0]);
        try testing.expectError(error.InvalidConfig, test_config.parse(
            &harness.parsed,
            minimal,
            &.{},
            &harness.diagnostic,
        ));
        try strings("configuration workspace exhausted", harness.diagnostic.message());
        try harness.rejects(repeat(".{", 17) ++ repeat("}", 17), "nesting exceeds 16");
        try harness.rejects(" " ++ repeat("0,", 4097), "exceeds 8192 tokens");
        try harness.rejects(repeat("- ", 8190) ++ "1", "repeated negation");
        try harness.rejects(repeat("!", 8190) ++ "true", "token is not valid in ZON");
    }

    /// Zig 0.17 removed array multiplication, so a fixture that repeats a whole
    /// pattern names the count here instead of spelling the bytes twice. The
    /// sentinel keeps the result usable where the parser wants a terminated source.
    fn repeat(
        comptime pattern: []const u8,
        comptime count: usize,
    ) *const [pattern.len * count:0]u8 {
        const result: [pattern.len * count:0]u8 = comptime blk: {
            @setEvalBranchQuota(count + 1000);
            var bytes: [pattern.len * count:0]u8 = undefined;
            for (0..count) |index| @memcpy(bytes[index * pattern.len ..][0..pattern.len], pattern);
            bytes[pattern.len * count] = 0;
            break :blk bytes;
        };
        return &result;
    }

    fn listSource(
        buffer: []u8,
        prefix: []const u8,
        item: []const u8,
        count: u16,
        suffix: []const u8,
    ) ![:0]const u8 {
        var writer: Io.Writer = .fixed(buffer);
        try writer.writeAll(prefix);
        for (0..count) |_| try writer.writeAll(item);
        try writer.writeAll(suffix);
        try writer.writeByte(0);
        return buffer[0 .. writer.end - 1 :0];
    }

    // SPEC §1.11 and §5: collection limits reject one above each permitted maximum.
    test "listener upstream and nodata count boundaries" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        var buffer: [8192]u8 = undefined;
        try harness.rejects(".{ .listen = .{}, .zones = .{} }", "listen must not be empty");
        const cases = .{
            .{
                ".{ .zones = .{}, .listen = .{",
                "\"127.0.0.1:1053\",",
                16,
                "} }",
                "listen exceeds",
            },
            .{
                ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{",
                upstream ++ ",",
                16,
                "} } } }",
                "upstreams exceeds",
            },
            .{ zone_start ++ ".nodata = .{", ".AAAA,", 256, "}" ++ zone_end, "nodata exceeds" },
        };
        inline for (cases) |case| {
            try harness.parse(try listSource(&buffer, case[0], case[1], case[2], case[3]));
            try harness.rejects(
                try listSource(&buffer, case[0], case[1], case[2] + 1, case[3]),
                case[4],
            );
        }
    }

    fn zonesSource(buffer: []u8, count: u16, cache: []const u8) ![:0]const u8 {
        var writer: Io.Writer = .fixed(buffer);
        try writer.writeAll(".{ .zones = .{");
        for (0..count) |index| {
            try writer.print(".{{ .suffix = \"z{d}\", .cache = {s}, .upstreams = .{{{s}}} }},", .{
                index, cache, upstream,
            });
        }
        try writer.writeAll("} }");
        try writer.writeByte(0);
        return buffer[0 .. writer.end - 1 :0];
    }

    // SPEC §1.11 and §5: cache capacity counts both classes and all zones without overflow.
    test "zone and aggregate cache capacity boundaries" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        var buffer: [16384]u8 = undefined;
        try harness.parse(try zonesSource(&buffer, 64, "null"));
        try equal(64, harness.parsed.zones.len);
        try harness.rejects(try zonesSource(&buffer, 65, "null"), "zones exceeds 64");
        const cache = ".{ .capacity = 100000 }";
        try harness.parse(try zonesSource(&buffer, 5, cache));
        try harness.rejects(try zonesSource(&buffer, 6, cache), "capacity exceeds 1000000");
        try harness.parse(".{ .zones = .{} }");
        var name: test_config.Name = .{};
        try name.fromText("example.org.");
        try equal(null, test_config.route(&harness.parsed, &name));
    }

    // SPEC §5.1: packet budgets count both banks together and all enabled zones.
    test "cache packet budget defaults boundaries and aggregate validation" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        try harness.parse(minimal);
        try equal(8 * 1024 * 1024, harness.parsed.zones[0].cache.?.packet_bytes_max);
        try harness.parse(zone_start ++ ".cache = .{ .packet_bytes_max = 65536 }" ++ zone_end);
        try harness.parse(zone_start ++ ".cache = .{ .packet_bytes_max = 268435456 }" ++ zone_end);
        try harness.rejects(
            zone_start ++ ".cache = .{ .packet_bytes_max = 65535 }" ++ zone_end,
            "at least 64 KiB",
        );
        try harness.rejects(
            zone_start ++ ".cache = .{ .packet_bytes_max = 268435457 }" ++ zone_end,
            "exceeds 256 MiB",
        );
        var buffer: [16384]u8 = undefined;
        const cache = ".{ .capacity = 1, .packet_bytes_max = 268435456 }";
        try harness.parse(try zonesSource(&buffer, 2, cache));
        try harness.rejects(try zonesSource(&buffer, 3, cache), "exceeds 512 MiB");
        try harness.parse(try zonesSource(&buffer, 64, "null"));
    }

    // SPEC §5; RFC 1035 §2.3.4: suffix label and total wire length bounds apply before use.
    test "configuration suffix name boundaries" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        const prefix = ".{ .zones = .{ .{ .suffix = \"";
        const suffix = "\", .upstreams = .{" ++ upstream ++ "} } } }";
        const maximum = repeat("a", 63) ++ "." ++ repeat("b", 63) ++ "." ++
            repeat("c", 63) ++ "." ++ repeat("d", 61);
        try harness.parse(prefix ++ maximum ++ suffix);
        try equal(254, harness.parsed.zones[0].suffix.len);
        try harness.parse(prefix ++ maximum ++ "." ++ suffix);
        const invalid = .{
            "",              "..",           ".ts.net", "ts..net", "ts.net..",
            repeat("a", 64), maximum ++ "d",
        };
        inline for (invalid) |name| try harness.rejects(
            prefix ++ name ++ suffix,
            "invalid DNS suffix",
        );
    }

    // SPEC §5: malformed addresses, TLS identities, and paths fail during config load.
    test "address TLS name and hosts path validation" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        const invalid = .{
            "",
            "host:",
            "host:0",
            "host:65536",
            "host:-1",
            "[::1",
            "::1",
            "a b:53",
        };
        inline for (invalid) |address| {
            try harness.rejects(
                ".{ .listen = .{\"" ++ address ++ "\"}, .zones = .{} }",
                "invalid listener address",
            );
            try harness.rejects(
                ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{ " ++
                    ".{ .address = \"" ++ address ++ "\" } } } } }",
                "invalid upstream address",
            );
        }
        inline for (.{ "", "a b", "a\\x00b", "-bad", "bad-", "a..b" }) |name| {
            try harness.rejects(
                ".{ .zones = .{ .{ .suffix = \".\", .upstreams = .{ " ++
                    ".{ .address = \"127.0.0.1\", .tls = .{ .server_name = \"" ++
                    name ++ "\" } } } } } }",
                "TLS server_name",
            );
        }
        try harness.parse(
            zone_start ++ ".hosts = .{ .path = \"" ++ repeat("x", 4096) ++ "\" }" ++ zone_end,
        );
        try harness.rejects(
            zone_start ++ ".hosts = .{ .path = \"" ++ repeat("x", 4097) ++ "\" }" ++ zone_end,
            "path exceeds 4096",
        );
    }

    // SPEC §4–5: failed file loading reports the real path and an I/O reason.
    test "file loading failure diagnostic" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        var source: [test_config.source_bytes_max + 2]u8 = undefined;
        harness.diagnostic.path = "tests/no-such-config.zon";
        try testing.expectError(error.InvalidConfig, test_config.load(
            &harness.parsed,
            testing.io,
            &source,
            harness.workspace,
            &harness.diagnostic,
        ));
        try testing.expectFmt(
            "tests/no-such-config.zon:1:1: error: FileNotFound\n",
            "{f}",
            .{&harness.diagnostic},
        );
    }

    // SPEC §1.11 and §5: successful parsed strings outlive the source buffer, not the workspace.
    test "configuration source storage can be released after parsing" {
        var harness: Harness = undefined;
        try harness.init();
        defer harness.deinit();
        var source: [minimal.len:0]u8 = undefined;
        @memcpy(&source, minimal);
        source[minimal.len] = 0;
        try harness.parse(&source);
        @memset(source[0..minimal.len], 'x');
        try strings("127.0.0.1:1053", harness.parsed.zones[0].upstreams[0].address);
        try strings(".", harness.parsed.zones[0].suffix);
    }
};
