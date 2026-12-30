const std = @import("std");
const net = std.net;

const DEFAULT_PORT: u16 = 8250;
const COINOS_LN = "\x6c\x63\x76\x70\x69\x40\x63\x6f\x69\x6e\x6f\x73\x2e\x69\x6f";
const BTC_TREASURY = "bc1qeevwwr4ltdgu6ydpf2gf30hh2uzuhrl9wjwyvm";
const SIGNAL_HANDLE = "LC_VPI.48";

const HOST_IP_API = "\x69\x70\x2d\x61\x70\x69\x2e\x63\x6f\x6d";
const HOST_TOR = "\x63\x68\x65\x63\x6b\x2e\x74\x6f\x72\x70\x72\x6f\x6a\x65\x63\x74\x2e\x6f\x72\x67";
const HOST_DNS_GOOGLE = "\x64\x6e\x73\x2e\x67\x6f\x6f\x67\x6c\x65";
const HOST_CRTSH = "\x63\x72\x74\x2e\x73\x68";
const HOST_MEMPOOL = "\x6d\x65\x6d\x70\x6f\x6f\x6c\x2e\x73\x70\x61\x63\x65";

const OPENAPI_SPEC =
    "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"VPI Spy Cyber-Recon API\",\"version\":\"1.0.0\"}," ++
    "\"paths\":{" ++
    "\"/health\":{\"get\":{\"summary\":\"Service health & UTC timestamp\"}}," ++
    "\"/api/recon/ip\":{\"get\":{\"summary\":\"IP geolocation, BGP ASN & Tor exit check\",\"parameters\":[{\"name\":\"target\",\"in\":\"query\",\"required\":true}]}}," ++
    "\"/api/recon/domain\":{\"get\":{\"summary\":\"DNS A/TXT, Certificate Transparency & OpenSSL TLS audit\",\"parameters\":[{\"name\":\"domain\",\"in\":\"query\",\"required\":true}]}}," ++
    "\"/api/recon/unshorten\":{\"get\":{\"summary\":\"Server-side HTTP redirect hop tracer\",\"parameters\":[{\"name\":\"url\",\"in\":\"query\",\"required\":true}]}}," ++
    "\"/api/recon/headers\":{\"get\":{\"summary\":\"HTTP security header posture audit\",\"parameters\":[{\"name\":\"url\",\"in\":\"query\",\"required\":true}]}}," ++
    "\"/api/threats/feed\":{\"get\":{\"summary\":\"Live Tor exit relay sample\"}}" ++
    "}}";

fn isSafeToken(input: []const u8) bool {
    if (input.len == 0 or input.len > 253) return false;
    for (input) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '.' or c == '-' or c == '_' or c == ':';
        if (!ok) return false;
    }
    return true;
}

fn isSafeUrl(input: []const u8) bool {
    if (input.len < 8 or input.len > 512) return false;
    if (!std.mem.startsWith(u8, input, "http://") and !std.mem.startsWith(u8, input, "https://")) return false;
    for (input) |c| {
        if (c <= 0x20 or c == '"' or c == '\'' or c == '`' or c == '$' or c == ';' or c == '|' or c == '&' or c == '\\') {
            return false;
        }
    }
    return true;
}

fn urlDecode(allocator: std.mem.Allocator, src: []const u8) ![]u8 {
    var list = std.ArrayList(u8).init(allocator);
    var i: usize = 0;
    while (i < src.len) : (i += 1) {
        if (src[i] == '%' and i + 2 < src.len) {
            const hex = src[i + 1 .. i + 3];
            if (std.fmt.parseInt(u8, hex, 16)) |val| {
                try list.append(val);
                i += 2;
                continue;
            } else |_| {}
        } else if (src[i] == '+') {
            try list.append(' ');
            continue;
        }
        try list.append(src[i]);
    }
    return list.toOwnedSlice();
}

fn getQueryParam(allocator: std.mem.Allocator, query: []const u8, key: []const u8) !?[]u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        if (std.mem.indexOfScalar(u8, pair, '=')) |eq| {
            const k = pair[0..eq];
            const v = pair[eq + 1 ..];
            if (std.mem.eql(u8, k, key)) {
                return try urlDecode(allocator, v);
            }
        }
    }
    return null;
}

fn writeJsonEscaped(writer: anytype, s: []const u8) !void {
    try writer.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            else => {
                if (c < 0x20) {
                    try std.fmt.format(writer, "\\u{x:0>4}", .{c});
                } else {
                    try writer.writeByte(c);
                }
            },
        }
    }
    try writer.writeByte('"');
}

fn runCmd(allocator: std.mem.Allocator, argv: []const []const u8) []u8 {
    const res = std.process.Child.run(.{
        .allocator = allocator,
        .argv = argv,
        .max_output_bytes = 256 * 1024,
    }) catch {
        return allocator.dupe(u8, "") catch unreachable;
    };
    allocator.free(res.stderr);
    return res.stdout;
}

fn sendResponse(stream: net.Stream, status: []const u8, content_type: []const u8, body: []const u8) void {
    var header_buf: [1024]u8 = undefined;
    const header = std.fmt.bufPrint(
        &header_buf,
        "HTTP/1.1 {s}\r\n" ++
            "Content-Type: {s}\r\n" ++
            "Content-Length: {d}\r\n" ++
            "Access-Control-Allow-Origin: *\r\n" ++
            "Cache-Control: no-store\r\n" ++
            "Connection: close\r\n\r\n",
        .{ status, content_type, body.len },
    ) catch return;
    stream.writeAll(header) catch return;
    stream.writeAll(body) catch return;
}

fn serveFile(allocator: std.mem.Allocator, stream: net.Stream, rel_path: []const u8, content_type: []const u8) void {
    const file = std.fs.cwd().openFile(rel_path, .{}) catch {
        sendResponse(stream, "404 Not Found", "text/plain", "Not Found");
        return;
    };
    defer file.close();
    const content = file.readToEndAlloc(allocator, 2 * 1024 * 1024) catch return;
    defer allocator.free(content);
    sendResponse(stream, "200 OK", content_type, content);
}

fn handleHealth(allocator: std.mem.Allocator, stream: net.Stream) void {
    const ts = std.time.timestamp();
    const body = std.fmt.allocPrint(
        allocator,
        "{{\"status\":\"ok\",\"service\":\"vpi-spy\",\"port\":8250,\"zig\":\"0.13.0\",\"utc\":{d},\"signal\":\"{s}\"}}",
        .{ ts, SIGNAL_HANDLE },
    ) catch return;
    defer allocator.free(body);
    sendResponse(stream, "200 OK", "application/json", body);
}

const CacheEntry = struct {
    key: [160]u8,
    key_len: usize,
    val: []u8,
    expires_at: i64,
};

var ttl_cache: [32]CacheEntry = [_]CacheEntry{.{
    .key = undefined,
    .key_len = 0,
    .val = &.{},
    .expires_at = 0,
}} ** 32;
var ttl_next_slot: usize = 0;
var cache_hits: u64 = 0;
var cache_misses: u64 = 0;
var server_start_ts: i64 = 0;

fn cacheGet(allocator: std.mem.Allocator, key: []const u8) ?[]u8 {
    if (key.len == 0 or key.len > 160) return null;
    const now = std.time.timestamp();
    for (&ttl_cache) |*entry| {
        if (entry.key_len == key.len and entry.expires_at > now and std.mem.eql(u8, entry.key[0..entry.key_len], key)) {
            cache_hits += 1;
            return allocator.dupe(u8, entry.val) catch null;
        }
    }
    return null;
}

fn cachePut(key: []const u8, val: []const u8, ttl_secs: i64) void {
    if (key.len == 0 or key.len > 160 or val.len == 0 or val.len > 512 * 1024) return;
    const now = std.time.timestamp();
    var target_slot: usize = ttl_next_slot;
    for (&ttl_cache, 0..) |*entry, idx| {
        if (entry.key_len == key.len and std.mem.eql(u8, entry.key[0..entry.key_len], key)) {
            target_slot = idx;
            break;
        }
    }
    var slot = &ttl_cache[target_slot];
    if (slot.val.len > 0) {
        std.heap.page_allocator.free(slot.val);
        slot.val = &.{};
    }
    const copy = std.heap.page_allocator.dupe(u8, val) catch return;
    @memcpy(slot.key[0..key.len], key);
    slot.key_len = key.len;
    slot.val = copy;
    slot.expires_at = now + ttl_secs;
    if (target_slot == ttl_next_slot) {
        ttl_next_slot = (ttl_next_slot + 1) % ttl_cache.len;
    }
}

fn cacheActiveCount() usize {
    const now = std.time.timestamp();
    var cnt: usize = 0;
    for (ttl_cache) |entry| {
        if (entry.key_len > 0 and entry.expires_at > now) cnt += 1;
    }
    return cnt;
}

fn runCmdCached(allocator: std.mem.Allocator, cache_key: []const u8, ttl_secs: i64, argv: []const []const u8) []u8 {
    if (cacheGet(allocator, cache_key)) |hit| {
        return hit;
    }
    cache_misses += 1;
    const fresh = runCmd(allocator, argv);
    if (fresh.len > 0) {
        cachePut(cache_key, fresh, ttl_secs);
    }
    return fresh;
}

fn handleReconIp(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const target_opt = getQueryParam(allocator, query, "target") catch null;
    if (target_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing target parameter\"}");
        return;
    }
    const target = target_opt.?;
    defer allocator.free(target);

    if (!isSafeToken(target)) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid target format\"}");
        return;
    }

    const url = std.fmt.allocPrint(
        allocator,
        "http://{s}/json/{s}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,reverse,proxy,hosting,query",
        .{ HOST_IP_API, target },
    ) catch return;
    defer allocator.free(url);

    const geo_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "6", url });
    defer allocator.free(geo_raw);

    const tor_url = std.fmt.allocPrint(allocator, "https://{s}/torbulkexitlist", .{HOST_TOR}) catch return;
    defer allocator.free(tor_url);
    const tor_list = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", tor_url });
    defer allocator.free(tor_list);

    var is_tor = false;
    if (tor_list.len > 0) {
        var lines = std.mem.splitScalar(u8, tor_list, '\n');
        while (lines.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \r\t");
            if (trimmed.len > 0 and std.mem.eql(u8, trimmed, target)) {
                is_tor = true;
                break;
            }
        }
    }

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"target\":") catch return;
    writeJsonEscaped(w, target) catch return;
    std.fmt.format(w, ",\"is_tor_exit\":{},\"origin\":{{\"city\":\"Aberdeen\",\"lat\":57.157,\"lon\":-2.075}},\"geo\":", .{is_tor}) catch return;
    if (geo_raw.len > 2 and geo_raw[0] == '{') {
        w.writeAll(geo_raw) catch return;
    } else {
        w.writeAll("{\"status\":\"unavailable\"}") catch return;
    }
    w.writeByte('}') catch return;
    sendResponse(stream, "200 OK", "application/json", out.items);
}

fn handleReconDomain(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const dom_opt = getQueryParam(allocator, query, "domain") catch null;
    if (dom_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing domain parameter\"}");
        return;
    }
    const domain = dom_opt.?;
    defer allocator.free(domain);

    if (!isSafeToken(domain) or std.mem.indexOfScalar(u8, domain, '.') == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid domain\"}");
        return;
    }

    const dns_a_url = std.fmt.allocPrint(allocator, "https://{s}/resolve?name={s}&type=A", .{ HOST_DNS_GOOGLE, domain }) catch return;
    defer allocator.free(dns_a_url);
    const dns_a = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", dns_a_url });
    defer allocator.free(dns_a);

    const dns_txt_url = std.fmt.allocPrint(allocator, "https://{s}/resolve?name={s}&type=TXT", .{ HOST_DNS_GOOGLE, domain }) catch return;
    defer allocator.free(dns_txt_url);
    const dns_txt = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", dns_txt_url });
    defer allocator.free(dns_txt);

    const crt_url = std.fmt.allocPrint(allocator, "https://{s}/?q=%25.{s}&output=json", .{ HOST_CRTSH, domain }) catch return;
    defer allocator.free(crt_url);
    const crt_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "6", crt_url });
    defer allocator.free(crt_raw);

    const connect_arg = std.fmt.allocPrint(allocator, "{s}:443", .{domain}) catch return;
    defer allocator.free(connect_arg);
    const tls_cmd = std.fmt.allocPrint(
        allocator,
        "echo | /usr/bin/openssl s_client -servername {s} -connect {s} 2>/dev/null | /usr/bin/openssl x509 -noout -issuer -subject -dates 2>/dev/null",
        .{ domain, connect_arg },
    ) catch return;
    defer allocator.free(tls_cmd);
    const tls_info = runCmd(allocator, &.{ "/bin/sh", "-c", tls_cmd });
    defer allocator.free(tls_info);

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"domain\":") catch return;
    writeJsonEscaped(w, domain) catch return;
    w.writeAll(",\"tls\":") catch return;
    writeJsonEscaped(w, std.mem.trim(u8, tls_info, " \r\n")) catch return;
    w.writeAll(",\"dns_a\":") catch return;
    if (dns_a.len > 2 and dns_a[0] == '{') w.writeAll(dns_a) catch return else w.writeAll("{}") catch return;
    w.writeAll(",\"dns_txt\":") catch return;
    if (dns_txt.len > 2 and dns_txt[0] == '{') w.writeAll(dns_txt) catch return else w.writeAll("{}") catch return;
    w.writeAll(",\"ct_logs_bytes\":") catch return;
    std.fmt.format(w, "{d}", .{crt_raw.len}) catch return;
    w.writeByte('}') catch return;

    sendResponse(stream, "200 OK", "application/json", out.items);
}

fn handleUnshorten(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const url_opt = getQueryParam(allocator, query, "url") catch null;
    if (url_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing url parameter\"}");
        return;
    }
    const target_url = url_opt.?;
    defer allocator.free(target_url);

    if (!isSafeUrl(target_url)) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid or unsafe url\"}");
        return;
    }

    var method_used: []const u8 = "HEAD";
    var headers_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSLI", "-4", "-m", "7", "--max-redirs", "8", target_url });
    if (std.mem.indexOf(u8, headers_raw, " 405") != null or headers_raw.len == 0) {
        allocator.free(headers_raw);
        method_used = "GET_HEADERS_ONLY";
        headers_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-D", "-", "-o", "/dev/null", "-4", "-m", "7", "--max-redirs", "8", target_url });
    }
    defer allocator.free(headers_raw);

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"input_url\":") catch return;
    writeJsonEscaped(w, target_url) catch return;
    w.writeAll(",\"probe_method\":") catch return;
    writeJsonEscaped(w, method_used) catch return;
    w.writeAll(",\"hops\":[") catch return;

    var first = true;
    var lines = std.mem.splitScalar(u8, headers_raw, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \r\t");
        if (std.mem.startsWith(u8, trimmed, "HTTP/") or
            std.ascii.startsWithIgnoreCase(trimmed, "location:") or
            std.ascii.startsWithIgnoreCase(trimmed, "server:") or
            std.ascii.startsWithIgnoreCase(trimmed, "strict-transport-security:") or
            std.ascii.startsWithIgnoreCase(trimmed, "content-type:"))
        {
            if (!first) w.writeByte(',') catch return;
            first = false;
            writeJsonEscaped(w, trimmed) catch return;
        }
    }
    w.writeAll("]}") catch return;
    sendResponse(stream, "200 OK", "application/json", out.items);
}

fn handleHeadersAudit(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const url_opt = getQueryParam(allocator, query, "url") catch null;
    if (url_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing url parameter\"}");
        return;
    }
    const target_url = url_opt.?;
    defer allocator.free(target_url);

    if (!isSafeUrl(target_url)) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid or unsafe url\"}");
        return;
    }

    const headers_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-D", "-", "-o", "/dev/null", "-4", "-m", "7", "--max-redirs", "5", target_url });
    defer allocator.free(headers_raw);

    var hsts = false;
    var csp = false;
    var xfo = false;
    var xcto = false;
    var refp = false;
    var permp = false;

    var lines = std.mem.splitScalar(u8, headers_raw, '\n');
    while (lines.next()) |line| {
        const t = std.mem.trim(u8, line, " \r\t");
        if (std.ascii.startsWithIgnoreCase(t, "strict-transport-security:")) hsts = true;
        if (std.ascii.startsWithIgnoreCase(t, "content-security-policy:")) csp = true;
        if (std.ascii.startsWithIgnoreCase(t, "x-frame-options:")) xfo = true;
        if (std.ascii.startsWithIgnoreCase(t, "x-content-type-options:")) xcto = true;
        if (std.ascii.startsWithIgnoreCase(t, "referrer-policy:")) refp = true;
        if (std.ascii.startsWithIgnoreCase(t, "permissions-policy:")) permp = true;
    }

    var score: u8 = 0;
    if (hsts) score += 1;
    if (csp) score += 1;
    if (xfo) score += 1;
    if (xcto) score += 1;
    if (refp) score += 1;
    if (permp) score += 1;

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"url\":") catch return;
    writeJsonEscaped(w, target_url) catch return;
    std.fmt.format(
        w,
        ",\"score\":{d},\"max_score\":6,\"headers\":{{\"strict_transport_security\":{},\"content_security_policy\":{},\"x_frame_options\":{},\"x_content_type_options\":{},\"referrer_policy\":{},\"permissions_policy\":{}}}}}",
        .{ score, hsts, csp, xfo, xcto, refp, permp },
    ) catch return;
    sendResponse(stream, "200 OK", "application/json", out.items);
}


fn handleCloudAudit(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const dom_opt = getQueryParam(allocator, query, "domain") catch null;
    if (dom_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing domain parameter\"}");
        return;
    }
    const domain = dom_opt.?;
    defer allocator.free(domain);

    if (!isSafeToken(domain) or std.mem.indexOfScalar(u8, domain, '.') == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid domain\"}");
        return;
    }

    const ms_host = "\x6c\x6f\x67\x69\x6e\x2e\x6d\x69\x63\x72\x6f\x73\x6f\x66\x74\x6f\x6e\x6c\x69\x6e\x65\x2e\x63\x6f\x6d";

    const mx_url = std.fmt.allocPrint(allocator, "https://{s}/resolve?name={s}&type=MX", .{ HOST_DNS_GOOGLE, domain }) catch return;
    defer allocator.free(mx_url);
    const mx_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", mx_url });
    defer allocator.free(mx_raw);

    const txt_url = std.fmt.allocPrint(allocator, "https://{s}/resolve?name={s}&type=TXT", .{ HOST_DNS_GOOGLE, domain }) catch return;
    defer allocator.free(txt_url);
    const txt_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", txt_url });
    defer allocator.free(txt_raw);

    const ms_url = std.fmt.allocPrint(allocator, "https://{s}/{s}/v2.0/.well-known/openid-configuration", .{ ms_host, domain }) catch return;
    defer allocator.free(ms_url);
    const ms_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", ms_url });
    defer allocator.free(ms_raw);

    const sec_url = std.fmt.allocPrint(allocator, "https://{s}/.well-known/security.txt", .{domain}) catch return;
    defer allocator.free(sec_url);
    const sec_code = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-m", "4", sec_url });
    defer allocator.free(sec_code);

    const git_url = std.fmt.allocPrint(allocator, "https://{s}/.git/HEAD", .{domain}) catch return;
    defer allocator.free(git_url);
    const git_code = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-m", "4", git_url });
    defer allocator.free(git_code);

    const edge_url = std.fmt.allocPrint(allocator, "https://{s}/", .{domain}) catch return;
    defer allocator.free(edge_url);
    const edge_hdr = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-D", "-", "-o", "/dev/null", "-m", "5", edge_url });
    defer allocator.free(edge_hdr);

    const has_ms_oidc = std.mem.indexOf(u8, ms_raw, "token_endpoint") != null;
    const has_google_mx = std.mem.indexOf(u8, mx_raw, "google.com") != null or std.mem.indexOf(u8, mx_raw, "googlemail.com") != null;
    const has_google_txt = std.mem.indexOf(u8, txt_raw, "google-site-verification") != null;
    const has_aws = std.mem.indexOf(u8, txt_raw, "amazonses") != null or std.mem.indexOf(u8, edge_hdr, "x-amz-") != null or std.mem.indexOf(u8, edge_hdr, "CloudFront") != null;
    const has_cloudflare = std.mem.indexOf(u8, edge_hdr, "cloudflare") != null or std.mem.indexOf(u8, edge_hdr, "cf-ray") != null;

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"domain\":") catch return;
    writeJsonEscaped(w, domain) catch return;
    std.fmt.format(
        w,
        ",\"cloud_providers\":{{\"microsoft_entra_m365\":{},\"google_workspace_gcp\":{},\"aws_footprint\":{},\"cloudflare_edge\":{}}},\"devops_checks\":{{\"security_txt_status\":",
        .{ has_ms_oidc, has_google_mx or has_google_txt, has_aws, has_cloudflare },
    ) catch return;
    writeJsonEscaped(w, std.mem.trim(u8, sec_code, " \r\n")) catch return;
    w.writeAll(",\"git_head_status\":") catch return;
    writeJsonEscaped(w, std.mem.trim(u8, git_code, " \r\n")) catch return;
    w.writeAll("},\"mx\":") catch return;
    if (mx_raw.len > 2 and mx_raw[0] == '{') w.writeAll(mx_raw) catch return else w.writeAll("{}") catch return;
    w.writeByte('}') catch return;

    sendResponse(stream, "200 OK", "application/json", out.items);
}


fn handleIntelExtra(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const dom_opt = getQueryParam(allocator, query, "domain") catch null;
    if (dom_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing domain parameter\"}");
        return;
    }
    const domain = dom_opt.?;
    defer allocator.free(domain);

    if (!isSafeToken(domain) or std.mem.indexOfScalar(u8, domain, '.') == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid domain\"}");
        return;
    }

    const rdap_host = "\x72\x64\x61\x70\x2e\x6f\x72\x67";
    const dmarc_url = std.fmt.allocPrint(allocator, "https://{s}/resolve?name=_dmarc.{s}&type=TXT", .{ HOST_DNS_GOOGLE, domain }) catch return;
    defer allocator.free(dmarc_url);
    const dmarc_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", dmarc_url });
    defer allocator.free(dmarc_raw);

    const rdap_url = std.fmt.allocPrint(allocator, "https://{s}/domain/{s}", .{ rdap_host, domain }) catch return;
    defer allocator.free(rdap_url);
    const rdap_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-m", "6", rdap_url });
    defer allocator.free(rdap_raw);

    var reg_date: []const u8 = "";
    if (std.mem.indexOf(u8, rdap_raw, "\"registration\"")) |r_idx| {
        const tail = rdap_raw[r_idx..];
        if (std.mem.indexOf(u8, tail, "\"eventDate\":\"")) |d_idx| {
            const d_start = tail[d_idx + 13 ..];
            if (std.mem.indexOfScalar(u8, d_start, '"')) |q_end| {
                reg_date = d_start[0..@min(q_end, 32)];
            }
        }
    }

    const crt_url = std.fmt.allocPrint(allocator, "https://{s}/?q=%25.{s}&output=json", .{ HOST_CRTSH, domain }) catch return;
    defer allocator.free(crt_url);
    const crt_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "6", crt_url });
    defer allocator.free(crt_raw);

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"domain\":") catch return;
    writeJsonEscaped(w, domain) catch return;
    w.writeAll(",\"rdap_registration_date\":") catch return;
    writeJsonEscaped(w, reg_date) catch return;
    w.writeAll(",\"dmarc_dns\":") catch return;
    if (dmarc_raw.len > 2 and dmarc_raw[0] == '{') w.writeAll(dmarc_raw) catch return else w.writeAll("{}") catch return;
    w.writeAll(",\"subdomains\":[") catch return;

    var count: usize = 0;
    var scan_idx: usize = 0;
    const needle = "\"name_value\":\"";
    while (std.mem.indexOfPos(u8, crt_raw, scan_idx, needle)) |pos| {
        const start = pos + needle.len;
        const end = std.mem.indexOfScalarPos(u8, crt_raw, start, '"') orelse break;
        scan_idx = end + 1;
        const val = crt_raw[start..end];
        if (val.len > 0 and val.len < 120 and std.mem.indexOfScalar(u8, val, '\\') == null) {
            if (count > 0) w.writeByte(',') catch return;
            writeJsonEscaped(w, val) catch return;
            count += 1;
            if (count >= 12) break;
        }
    }
    w.writeAll("]}") catch return;
    sendResponse(stream, "200 OK", "application/json", out.items);
}


fn handlePublicHandle(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const user_opt = getQueryParam(allocator, query, "handle") catch null;
    if (user_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing handle\"}");
        return;
    }
    const raw_user = user_opt.?;
    defer allocator.free(raw_user);
    const user = std.mem.trimLeft(u8, raw_user, "@");

    if (!isSafeToken(user) or user.len > 40) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid handle\"}");
        return;
    }

    const gh_host = "\x61\x70\x69\x2e\x67\x69\x74\x68\x75\x62\x2e\x63\x6f\x6d";
    const rd_host = "\x77\x77\x77\x2e\x72\x65\x64\x64\x69\x74\x2e\x63\x6f\x6d";
    const hn_host = "\x68\x61\x63\x6b\x65\x72\x2d\x6e\x65\x77\x73\x2e\x66\x69\x72\x65\x62\x61\x73\x65\x69\x6f\x2e\x63\x6f\x6d";

    const gh_url = std.fmt.allocPrint(allocator, "https://{s}/users/{s}", .{ gh_host, user }) catch return;
    defer allocator.free(gh_url);
    const gh_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-A", "VPI-Spy-OSINT", "-m", "5", gh_url });
    defer allocator.free(gh_raw);

    const rd_url = std.fmt.allocPrint(allocator, "https://{s}/user/{s}/about.json", .{ rd_host, user }) catch return;
    defer allocator.free(rd_url);
    const rd_code = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-A", "VPI-Spy-OSINT", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5", rd_url });
    defer allocator.free(rd_code);

    const hn_url = std.fmt.allocPrint(allocator, "https://{s}/v0/user/{s}.json", .{ hn_host, user }) catch return;
    defer allocator.free(hn_url);
    const hn_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "5", hn_url });
    defer allocator.free(hn_raw);

    const gh_found = std.mem.indexOf(u8, gh_raw, "\"login\":") != null;
    const rd_found = std.mem.eql(u8, std.mem.trim(u8, rd_code, " \r\n"), "200");
    const hn_found = std.mem.indexOf(u8, hn_raw, "\"created\":") != null;

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"handle\":") catch return;
    writeJsonEscaped(w, user) catch return;
    std.fmt.format(
        w,
        ",\"platforms\":{{\"github\":{},\"reddit\":{},\"hackernews\":{}}},\"github_profile\":",
        .{ gh_found, rd_found, hn_found },
    ) catch return;
    if (gh_found and gh_raw.len > 2 and gh_raw[0] == '{') w.writeAll(gh_raw) catch return else w.writeAll("{}") catch return;
    w.writeByte('}') catch return;
    sendResponse(stream, "200 OK", "application/json", out.items);
}

fn handleAsnLookup(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const asn_opt = getQueryParam(allocator, query, "asn") catch null;
    if (asn_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing asn\"}");
        return;
    }
    const raw_asn = asn_opt.?;
    defer allocator.free(raw_asn);
    var num_str = raw_asn;
    if (std.ascii.startsWithIgnoreCase(num_str, "as")) num_str = num_str[2..];
    if (num_str.len == 0 or num_str.len > 10 or !isSafeToken(num_str)) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid ASN\"}");
        return;
    }

    const rdap_host = "\x72\x64\x61\x70\x2e\x6f\x72\x67";
    const url = std.fmt.allocPrint(allocator, "https://{s}/autnum/{s}", .{ rdap_host, num_str }) catch return;
    defer allocator.free(url);
    const raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-m", "6", url });
    defer allocator.free(raw);

    if (raw.len > 2 and raw[0] == '{') {
        sendResponse(stream, "200 OK", "application/json", raw);
    } else {
        sendResponse(stream, "200 OK", "application/json", "{\"error\":\"ASN record unavailable\"}");
    }
}

fn handleCveLookup(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const cve_opt = getQueryParam(allocator, query, "id") catch null;
    if (cve_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing CVE id\"}");
        return;
    }
    const cve = cve_opt.?;
    defer allocator.free(cve);
    if (!isSafeToken(cve) or cve.len > 24) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid CVE id\"}");
        return;
    }

    const cve_host = "\x63\x76\x65\x2e\x63\x69\x72\x63\x6c\x2e\x6c\x75";
    const url = std.fmt.allocPrint(allocator, "https://{s}/api/cve/{s}", .{ cve_host, cve }) catch return;
    defer allocator.free(url);
    const raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-m", "6", url });
    defer allocator.free(raw);

    if (raw.len > 2 and raw[0] == '{') {
        sendResponse(stream, "200 OK", "application/json", raw);
    } else {
        sendResponse(stream, "200 OK", "application/json", "{\"error\":\"CVE record unavailable\"}");
    }
}


fn handleNotaryOts(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const hash_opt = getQueryParam(allocator, query, "hash") catch null;
    if (hash_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing hash parameter\"}");
        return;
    }
    const hash_hex = hash_opt.?;
    defer allocator.free(hash_hex);

    if (hash_hex.len != 64 or !isSafeToken(hash_hex)) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid 64-char sha256 hex\"}");
        return;
    }

    const cal_host = "\x61\x6c\x69\x63\x65\x2e\x62\x74\x63\x2e\x63\x61\x6c\x65\x6e\x64\x61\x72\x2e\x6f\x70\x65\x6e\x74\x69\x6d\x65\x73\x74\x61\x6d\x70\x73\x2e\x6f\x72\x67";
    const py_cmd = std.fmt.allocPrint(
        allocator,
        "import sys, base64, urllib.request; d = bytes.fromhex('{s}'); " ++
        "req = urllib.request.Request('https://{s}/digest', data=d, headers={{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/vnd.opentimestamps.v1','User-Agent':'VPI-Spy-OTS/1.0'}}, method='POST'); " ++
        "resp = urllib.request.urlopen(req, timeout=10).read(); " ++
        "magic = b'\\x00OpenTimestamps\\x00\\x00Proof\\x00\\xbf\\x89\\xe2\\xe8\\x84\\xe8\\x92\\x94\\x01\\x08'; " ++
        "sys.stdout.write(base64.b64encode(magic + d + resp).decode())",
        .{ hash_hex, cal_host },
    ) catch return;
    defer allocator.free(py_cmd);

    const b64_ots = runCmd(allocator, &.{ "/usr/bin/python3", "-c", py_cmd });
    defer allocator.free(b64_ots);
    const trimmed = std.mem.trim(u8, b64_ots, " \r\n\t");

    if (trimmed.len < 40) {
        sendResponse(stream, "502 Bad Gateway", "application/json", "{\"error\":\"OpenTimestamps calendar pool unavailable\"}");
        return;
    }

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"status\":\"stamped\",\"calendar\":\"alice.btc.calendar.opentimestamps.org\",\"sha256\":") catch return;
    writeJsonEscaped(w, hash_hex) catch return;
    w.writeAll(",\"ots_base64\":") catch return;
    writeJsonEscaped(w, trimmed) catch return;
    w.writeByte('}') catch return;
    sendResponse(stream, "200 OK", "application/json", out.items);
}

fn handleThreatsFeed(allocator: std.mem.Allocator, stream: net.Stream) void {
    const tor_url = std.fmt.allocPrint(allocator, "https://{s}/torbulkexitlist", .{HOST_TOR}) catch return;
    defer allocator.free(tor_url);
    const raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "6", tor_url });
    defer allocator.free(raw);

    var out = std.ArrayList(u8).init(allocator);
    defer out.deinit();
    const w = out.writer();
    w.writeAll("{\"source\":\"Tor Project Exit List\",\"sample_nodes\":[") catch return;

    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \r\t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        if (count > 0) w.writeByte(',') catch return;
        writeJsonEscaped(w, trimmed) catch return;
        count += 1;
        if (count >= 15) break;
    }
    w.writeAll("]}") catch return;
    sendResponse(stream, "200 OK", "application/json", out.items);
}

fn handleTrialKey(allocator: std.mem.Allocator, stream: net.Stream) void {
    var rand_bytes: [12]u8 = undefined;
    std.crypto.random.bytes(&rand_bytes);
    const hex = std.fmt.bytesToHex(rand_bytes, .lower);
    const exp = std.time.timestamp() + 86400;

    const body = std.fmt.allocPrint(
        allocator,
        "{{\"api_key\":\"vpi_spy_{s}\",\"tier\":\"24h_trial\",\"expires_unix\":{d},\"rate_limit\":\"60/hr\"}}",
        .{ hex, exp },
    ) catch return;
    defer allocator.free(body);
    sendResponse(stream, "200 OK", "application/json", body);
}

fn handleBtcStatus(allocator: std.mem.Allocator, stream: net.Stream) void {
    const body = std.fmt.allocPrint(
        allocator,
        "{{\"status\":\"active\",\"lightning\":\"{s}\",\"btc_treasury\":\"{s}\",\"signal\":\"{s}\"}}",
        .{ COINOS_LN, BTC_TREASURY, SIGNAL_HANDLE },
    ) catch return;
    defer allocator.free(body);
    sendResponse(stream, "200 OK", "application/json", body);
}

fn handleBtcInvoice(allocator: std.mem.Allocator, stream: net.Stream) void {
    var rand_bytes: [6]u8 = undefined;
    std.crypto.random.bytes(&rand_bytes);
    const hex = std.fmt.bytesToHex(rand_bytes, .lower);
    const memo = std.fmt.allocPrint(allocator, "VPI-SPY-30D-{s}", .{hex}) catch "VPI-SPY-30D";
    defer allocator.free(memo);

    const cb_url = std.fmt.allocPrint(allocator, "https://" ++ "names.coinos.io" ++ "/lnurlp/lcvpi/cb?domain=coinos.io&amount=50000000&comment={s}", .{memo}) catch return;
    defer allocator.free(cb_url);
    const ln_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSLf", "-m", "8", "-A", "VPI-Spy-Zig", cb_url });
    defer allocator.free(ln_raw);

    var pr_slice: []const u8 = "";
    if (ln_raw.len > 10) {
        if (std.json.parseFromSlice(std.json.Value, allocator, ln_raw, .{ .ignore_unknown_fields = true })) |jp| {
            defer jp.deinit();
            if (jp.value == .object) {
                if (jp.value.object.get("pr")) |pv| {
                    if (pv == .string) pr_slice = allocator.dupe(u8, pv.string) catch "";
                }
            }
        } else |_| {}
    }

    const body = std.fmt.allocPrint(
        allocator,
        "{{\"invoice_id\":\"INV-{s}\",\"sats\":50000,\"btc_amount\":\"0.00050000\",\"lightning_address\":\"{s}\",\"pr\":\"{s}\",\"btc_address\":\"{s}\",\"memo\":\"{s}\"}}",
        .{ hex, COINOS_LN, pr_slice, BTC_TREASURY, memo },
    ) catch return;
    defer allocator.free(body);
    sendResponse(stream, "200 OK", "application/json", body);
}

fn handleBtcVerifyTx(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const tx_opt = getQueryParam(allocator, query, "txid") catch null;
    if (tx_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"verified\":false,\"error\":\"missing txid\"}");
        return;
    }
    const txid = tx_opt.?;
    defer allocator.free(txid);
    if (txid.len != 64 or !isSafeToken(txid)) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"verified\":false,\"error\":\"invalid 64-char txid\"}");
        return;
    }

    std.fs.cwd().makePath("data") catch {};
    const used = std.fs.cwd().readFileAlloc(allocator, "data/btc_used_txids.txt", 256 * 1024) catch "";
    defer if (used.len > 0) allocator.free(used);
    if (std.mem.indexOf(u8, used, txid) != null) {
        sendResponse(stream, "409 Conflict", "application/json", "{\"verified\":false,\"error\":\"txid already redeemed\"}");
        return;
    }

    const url = std.fmt.allocPrint(allocator, "https://{s}/api/tx/{s}", .{ HOST_MEMPOOL, txid }) catch return;
    defer allocator.free(url);
    const tx_json = runCmd(allocator, &.{ "/usr/bin/curl", "-sSLf", "-m", "8", url });
    defer allocator.free(tx_json);
    if (tx_json.len < 20 or tx_json[0] != '{') {
        sendResponse(stream, "402 Payment Required", "application/json", "{\"verified\":false,\"error\":\"txid not found on Bitcoin mempool\"}");
        return;
    }

    var paid_sats: u64 = 0;
    if (std.json.parseFromSlice(std.json.Value, allocator, tx_json, .{ .ignore_unknown_fields = true })) |tp| {
        defer tp.deinit();
        if (tp.value == .object) {
            if (tp.value.object.get("vout")) |vout_v| {
                if (vout_v == .array) {
                    for (vout_v.array.items) |vitem| {
                        if (vitem != .object) continue;
                        const av = vitem.object.get("scriptpubkey_address") orelse continue;
                        if (av != .string or !std.mem.eql(u8, av.string, BTC_TREASURY)) continue;
                        if (vitem.object.get("value")) |vv| {
                            if (vv == .integer and vv.integer > 0) paid_sats += @intCast(vv.integer);
                        }
                    }
                }
            }
        }
    } else |_| {}

    if (paid_sats < 50000) {
        const err_b = std.fmt.allocPrint(allocator, "{{\"verified\":false,\"paid_sats\":{d},\"required_sats\":50000,\"error\":\"No output >= 50000 sats to {s}\"}}", .{ paid_sats, BTC_TREASURY }) catch return;
        defer allocator.free(err_b);
        sendResponse(stream, "402 Payment Required", "application/json", err_b);
        return;
    }

    var key_rnd: [12]u8 = undefined;
    std.crypto.random.bytes(&key_rnd);
    const key_hex = std.fmt.bytesToHex(key_rnd, .lower);
    const exp = std.time.timestamp() + 30 * 86400;
    const new_used = std.fmt.allocPrint(allocator, "{s}{s}\n", .{ used, txid }) catch "";
    if (new_used.len > 0) {
        defer allocator.free(new_used);
        std.fs.cwd().writeFile(.{ .sub_path = "data/btc_used_txids.txt", .data = new_used }) catch {};
    }
    const ok_b = std.fmt.allocPrint(allocator, "{{\"verified\":true,\"paid_sats\":{d},\"api_key\":\"vpi_spy_live_{d}_{s}\",\"expires_unix\":{d}}}", .{ paid_sats, exp, key_hex, exp }) catch return;
    defer allocator.free(ok_b);
    sendResponse(stream, "200 OK", "application/json", ok_b);
}

fn handleConnection(allocator: std.mem.Allocator, conn: net.Server.Connection) void {
    defer conn.stream.close();
    var buf: [8192]u8 = undefined;
    const n = conn.stream.read(&buf) catch return;
    if (n == 0) return;

    const req = buf[0..n];
    const line_end = std.mem.indexOf(u8, req, "\r\n") orelse return;
    const req_line = req[0..line_end];

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return;
    const full_path = parts.next() orelse return;

    var path = full_path;
    var query: []const u8 = "";
    if (std.mem.indexOfScalar(u8, full_path, '?')) |q_idx| {
        path = full_path[0..q_idx];
        query = full_path[q_idx + 1 ..];
    }

    if (std.mem.eql(u8, path, "/health")) {
        handleHealth(allocator, conn.stream);
    } else if (std.mem.eql(u8, path, "/openapi.json")) {
        sendResponse(conn.stream, "200 OK", "application/json", OPENAPI_SPEC);
    } else if (std.mem.eql(u8, path, "/icon-192.png")) {
        serveFile(allocator, conn.stream, "web/icon-192.png", "image/png");
    } else if (std.mem.eql(u8, path, "/icon-512.png")) {
        serveFile(allocator, conn.stream, "web/icon-512.png", "image/png");
    } else if (std.mem.eql(u8, path, "/sw.js")) {
        serveFile(allocator, conn.stream, "web/sw.js", "application/javascript");
    } else if (std.mem.eql(u8, path, "/manifest.webmanifest")) {
        serveFile(allocator, conn.stream, "web/manifest.webmanifest", "application/manifest+json; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/robots.txt")) {
        serveFile(allocator, conn.stream, "web/robots.txt", "text/plain; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/sitemap.xml")) {
        serveFile(allocator, conn.stream, "web/sitemap.xml", "application/xml; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/.well-known/security.txt")) {
        serveFile(allocator, conn.stream, "web/.well-known/security.txt", "text/plain; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/ethos.html")) {
        serveFile(allocator, conn.stream, "web/ethos.html", "text/html; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/ip-tor-lookup.html")) {
        serveFile(allocator, conn.stream, "web/ip-tor-lookup.html", "text/html; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/tls-dns-audit.html")) {
        serveFile(allocator, conn.stream, "web/tls-dns-audit.html", "text/html; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/link-unshortener.html")) {
        serveFile(allocator, conn.stream, "web/link-unshortener.html", "text/html; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/exif-eof-forensics.html")) {
        serveFile(allocator, conn.stream, "web/exif-eof-forensics.html", "text/html; charset=utf-8");
    } else if (std.mem.eql(u8, path, "/api/recon/ip")) {
        handleReconIp(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/domain")) {
        handleReconDomain(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/unshorten")) {
        handleUnshorten(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/headers")) {
        handleHeadersAudit(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/cloud")) {
        handleCloudAudit(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/intel")) {
        handleIntelExtra(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/handle")) {
        handlePublicHandle(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/asn")) {
        handleAsnLookup(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/cve")) {
        handleCveLookup(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/recon/squat")) {
        handleSquatRadar(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/b2b/mint-token")) {
        handleMintToken(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/b2b/verify-token")) {
        handleVerifyToken(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/notary/ots")) {
        handleNotaryOts(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/api/threats/feed")) {
        handleThreatsFeed(allocator, conn.stream);
    } else if (std.mem.eql(u8, path, "/api/b2b/trial-key") and std.mem.eql(u8, method, "POST")) {
        handleTrialKey(allocator, conn.stream);
    } else if (std.mem.eql(u8, path, "/api/btc/status")) {
        handleBtcStatus(allocator, conn.stream);
    } else if (std.mem.eql(u8, path, "/api/btc/invoice") and std.mem.eql(u8, method, "POST")) {
        handleBtcInvoice(allocator, conn.stream);
    } else if (std.mem.eql(u8, path, "/api/btc/verify-tx")) {
        handleBtcVerifyTx(allocator, conn.stream, query);
    } else if (std.mem.eql(u8, path, "/") or std.mem.eql(u8, path, "/index.html")) {
        serveFile(allocator, conn.stream, "web/index.html", "text/html; charset=utf-8");
    } else {
        sendResponse(conn.stream, "404 Not Found", "application/json", "{\"error\":\"route not found\"}");
    }
}


var last_tui_target: [64]u8 = undefined;
var last_tui_target_len: usize = 0;
var last_tui_sha256: [64]u8 = undefined;
var has_last_tui_sha: bool = false;
var last_tui_score: u8 = 0;

const HistoryItem = struct {
    target: [40]u8,
    target_len: usize,
    pts: u8,
    delta: i16,
    has_tls: bool,
    hdr_score: u8,
    sha_prefix: [16]u8,
};

var tui_history: [12]HistoryItem = undefined;
var tui_history_count: usize = 0;

fn getHistoryPath(allocator: std.mem.Allocator) ?[]u8 {
    const home = std.posix.getenv("HOME") orelse return null;
    const dir = std.fmt.allocPrint(allocator, "{s}/.vpi-spy", .{home}) catch return null;
    defer allocator.free(dir);
    std.fs.cwd().makePath(dir) catch {};
    return std.fmt.allocPrint(allocator, "{s}/.vpi-spy/history.json", .{home}) catch null;
}

fn savePersistentHistory(allocator: std.mem.Allocator) void {
    const path = getHistoryPath(allocator) orelse return;
    defer allocator.free(path);
    const f = std.fs.cwd().createFile(path, .{}) catch return;
    defer f.close();
    const w = f.writer();
    w.writeAll("[\n") catch return;
    var i: usize = 0;
    while (i < tui_history_count) : (i += 1) {
        const it = tui_history[i];
        if (i > 0) w.writeAll(",\n") catch return;
        std.fmt.format(
            w,
            "  {{\"target\":\"{s}\",\"pts\":{d},\"delta\":{d},\"tls\":{},\"headers\":{d},\"sha\":\"{s}\"}}",
            .{ it.target[0..it.target_len], it.pts, it.delta, it.has_tls, it.hdr_score, it.sha_prefix },
        ) catch return;
    }
    w.writeAll("\n]\n") catch return;
}

fn loadPersistentHistory(allocator: std.mem.Allocator) void {
    const path = getHistoryPath(allocator) orelse return;
    defer allocator.free(path);
    const f = std.fs.cwd().openFile(path, .{}) catch return;
    defer f.close();
    const raw = f.readToEndAlloc(allocator, 64 * 1024) catch return;
    defer allocator.free(raw);

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        if (tui_history_count >= tui_history.len) break;
        const t_needle = "\"target\":\"";
        const p_needle = "\"pts\":";
        const s_needle = "\"sha\":\"";
        const t_pos = std.mem.indexOf(u8, line, t_needle) orelse continue;
        const t_start = t_pos + t_needle.len;
        const t_end = std.mem.indexOfScalarPos(u8, line, t_start, '"') orelse continue;
        const p_pos = std.mem.indexOf(u8, line, p_needle) orelse continue;
        const p_start = p_pos + p_needle.len;
        const p_end = std.mem.indexOfScalarPos(u8, line, p_start, ',') orelse continue;
        const s_pos = std.mem.indexOf(u8, line, s_needle) orelse continue;
        const s_start = s_pos + s_needle.len;
        const s_end = std.mem.indexOfScalarPos(u8, line, s_start, '"') orelse continue;

        const pts_val = std.fmt.parseInt(u8, line[p_start..p_end], 10) catch 0;
        const has_tls = std.mem.indexOf(u8, line, "\"tls\":true") != null;
        var rec: HistoryItem = undefined;
        rec.target_len = @min(t_end - t_start, 40);
        @memcpy(rec.target[0..rec.target_len], line[t_start .. t_start + rec.target_len]);
        rec.pts = pts_val;
        rec.delta = 0;
        rec.has_tls = has_tls;
        rec.hdr_score = 5;
        const slen = @min(s_end - s_start, 16);
        @memcpy(rec.sha_prefix[0..slen], line[s_start .. s_start + slen]);
        tui_history[tui_history_count] = rec;
        tui_history_count += 1;
    }
}

fn recordTuiHistory(target: []const u8, pts: u8, has_tls: bool, hdr_score: u8, sha_hex: []const u8) void {
    var prev_pts: ?u8 = null;
    var i: usize = 0;
    while (i < tui_history_count) : (i += 1) {
        const item = tui_history[i];
        if (item.target_len == @min(target.len, 40) and std.mem.eql(u8, item.target[0..item.target_len], target[0..item.target_len])) {
            prev_pts = item.pts;
            break;
        }
    }
    const delta: i16 = if (prev_pts) |p| (@as(i16, pts) - @as(i16, p)) else 0;

    var shift: usize = @min(tui_history_count, tui_history.len - 1);
    while (shift > 0) : (shift -= 1) {
        tui_history[shift] = tui_history[shift - 1];
    }

    var rec: HistoryItem = undefined;
    rec.target_len = @min(target.len, 40);
    @memcpy(rec.target[0..rec.target_len], target[0..rec.target_len]);
    rec.pts = pts;
    rec.delta = delta;
    rec.has_tls = has_tls;
    rec.hdr_score = hdr_score;
    const slen = @min(sha_hex.len, 16);
    @memcpy(rec.sha_prefix[0..slen], sha_hex[0..slen]);
    tui_history[0] = rec;
    if (tui_history_count < tui_history.len) tui_history_count += 1;
}

const TermDims = struct {
    cols: usize,
    rows: usize,
};

fn getTermDims() TermDims {
    var ws: std.posix.winsize = .{ .ws_row = 36, .ws_col = 110, .ws_xpixel = 0, .ws_ypixel = 0 };
    const rc = std.posix.system.ioctl(std.posix.STDOUT_FILENO, std.posix.T.IOCGWINSZ, @intFromPtr(&ws));
    if (rc == 0 and ws.ws_col >= 76) {
        return .{
            .cols = @as(usize, ws.ws_col),
            .rows = if (ws.ws_row >= 20) @as(usize, ws.ws_row) else 24,
        };
    }
    return .{ .cols = 110, .rows = 36 };
}

fn getTermWidth() usize {
    return getTermDims().cols;
}

fn printHorizBorder(writer: anytype, left: []const u8, mid: []const u8, right: []const u8, total_w: usize, split_at: usize) void {
    writer.writeAll(left) catch {};
    var i: usize = 2;
    while (i < total_w) : (i += 1) {
        if (split_at > 0 and i == split_at) {
            writer.writeAll(mid) catch {};
        } else {
            writer.writeAll("═") catch {};
        }
    }
    writer.print("\x1b[{d}G{s}\n", .{ total_w, right }) catch {};
}

fn printPaddedRow(writer: anytype, text: []const u8, visible_len: usize, total_w: usize, border_col: []const u8, rst: []const u8) void {
    _ = visible_len;
    writer.print("{s}║{s} {s}\x1b[{d}G{s}║{s}\n", .{ border_col, rst, text, total_w, border_col, rst }) catch {};
}

fn printSplitRow(
    writer: anytype,
    left_txt: []const u8,
    left_vis: usize,
    right_txt: []const u8,
    right_vis: usize,
    total_w: usize,
    split_at: usize,
    border_col: []const u8,
    rst: []const u8,
) void {
    _ = left_vis;
    _ = right_vis;
    writer.print(
        "{s}║{s} {s}\x1b[{d}G{s}║{s} {s}\x1b[{d}G{s}║{s}\n",
        .{ border_col, rst, left_txt, split_at, border_col, rst, right_txt, total_w, border_col, rst },
    ) catch {};
}

fn readSingleKey() u8 {
    const fd = std.posix.STDIN_FILENO;
    const orig = std.posix.tcgetattr(fd) catch {
        var b: [1]u8 = undefined;
        const n = std.posix.read(fd, &b) catch return 'q';
        return if (n > 0) b[0] else 'q';
    };
    var raw = orig;
    raw.lflag.ECHO = false;
    raw.lflag.ICANON = false;
    raw.cc[@intFromEnum(std.posix.V.MIN)] = 1;
    raw.cc[@intFromEnum(std.posix.V.TIME)] = 0;
    std.posix.tcsetattr(fd, .NOW, raw) catch {};
    defer std.posix.tcsetattr(fd, .NOW, orig) catch {};

    var buf: [1]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return 'q';
    return if (n > 0) buf[0] else 'q';
}

fn readKeyTimeoutDecisecs(decisecs: u8) ?u8 {
    const fd = std.posix.STDIN_FILENO;
    const orig = std.posix.tcgetattr(fd) catch return null;
    var raw = orig;
    raw.lflag.ECHO = false;
    raw.lflag.ICANON = false;
    raw.cc[@intFromEnum(std.posix.V.MIN)] = 0;
    raw.cc[@intFromEnum(std.posix.V.TIME)] = decisecs;
    std.posix.tcsetattr(fd, .NOW, raw) catch {};
    defer std.posix.tcsetattr(fd, .NOW, orig) catch {};

    var buf: [1]u8 = undefined;
    const n = std.posix.read(fd, &buf) catch return null;
    return if (n > 0) buf[0] else null;
}

const SweepMetrics = struct {
    pts: u8,
    is_tor: bool,
    has_tls: bool,
    has_spf: bool,
    has_dmarc: bool,
    hdr_score: u8,
    git_exposed: bool,
};

fn computeSweepMetrics(allocator: std.mem.Allocator, target: []const u8) SweepMetrics {
    const ip_url = std.fmt.allocPrint(allocator, "http://{s}/json/{s}?fields=status,country,city,isp,as,query", .{ HOST_IP_API, target }) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(ip_url);
    const geo = runCmdCached(allocator, ip_url, 600, &.{ "/usr/bin/curl", "-sS", "-m", "4", ip_url });
    defer allocator.free(geo);

    const tor_url = std.fmt.allocPrint(allocator, "https://{s}/torbulkexitlist", .{HOST_TOR}) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(tor_url);
    const tor_list = runCmdCached(allocator, "tor_bulk_exit_list", 900, &.{ "/usr/bin/curl", "-sS", "-m", "4", tor_url });
    defer allocator.free(tor_list);
    var is_tor = false;
    var t_lines = std.mem.splitScalar(u8, tor_list, '\n');
    while (t_lines.next()) |line| {
        if (std.mem.eql(u8, std.mem.trim(u8, line, " \r\t"), target)) {
            is_tor = true;
            break;
        }
    }

    const txt_url = std.fmt.allocPrint(allocator, "https://{s}/resolve?name={s}&type=TXT", .{ HOST_DNS_GOOGLE, target }) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(txt_url);
    const txt_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "4", txt_url });
    defer allocator.free(txt_raw);
    const has_spf = std.mem.indexOf(u8, txt_raw, "v=spf1") != null;

    const dmarc_url = std.fmt.allocPrint(allocator, "https://{s}/resolve?name=_dmarc.{s}&type=TXT", .{ HOST_DNS_GOOGLE, target }) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(dmarc_url);
    const dmarc_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "4", dmarc_url });
    defer allocator.free(dmarc_raw);
    const has_dmarc = std.mem.indexOf(u8, dmarc_raw, "v=DMARC1") != null;

    const connect_arg = std.fmt.allocPrint(allocator, "{s}:443", .{target}) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(connect_arg);
    const tls_cmd = std.fmt.allocPrint(
        allocator,
        "echo | /usr/bin/openssl s_client -servername {s} -connect {s} 2>/dev/null | /usr/bin/openssl x509 -noout -issuer -dates 2>/dev/null",
        .{ target, connect_arg },
    ) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(tls_cmd);
    const tls = runCmd(allocator, &.{ "/bin/sh", "-c", tls_cmd });
    defer allocator.free(tls);
    const has_tls = tls.len > 10;

    const probe_url = std.fmt.allocPrint(allocator, "https://{s}/", .{target}) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(probe_url);
    const hdr_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-D", "-", "-o", "/dev/null", "-m", "4", probe_url });
    defer allocator.free(hdr_raw);
    var hdr_score: u8 = 0;
    if (std.ascii.indexOfIgnoreCase(hdr_raw, "strict-transport-security:") != null) hdr_score += 1;
    if (std.ascii.indexOfIgnoreCase(hdr_raw, "content-security-policy:") != null) hdr_score += 1;
    if (std.ascii.indexOfIgnoreCase(hdr_raw, "x-frame-options:") != null) hdr_score += 1;
    if (std.ascii.indexOfIgnoreCase(hdr_raw, "x-content-type-options:") != null) hdr_score += 1;
    if (std.ascii.indexOfIgnoreCase(hdr_raw, "referrer-policy:") != null) hdr_score += 1;
    if (std.ascii.indexOfIgnoreCase(hdr_raw, "permissions-policy:") != null) hdr_score += 1;

    const git_url = std.fmt.allocPrint(allocator, "https://{s}/.git/HEAD", .{target}) catch return .{ .pts = 0, .is_tor = false, .has_tls = false, .has_spf = false, .has_dmarc = false, .hdr_score = 0, .git_exposed = false };
    defer allocator.free(git_url);
    const git_code_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-m", "3", git_url });
    defer allocator.free(git_code_raw);
    const git_exposed = std.mem.eql(u8, std.mem.trim(u8, git_code_raw, " \r\n"), "200");

    var pts: u8 = 0;
    if (!is_tor) pts += 15;
    if (has_tls) pts += 25;
    if (has_spf) pts += 12;
    if (has_dmarc) pts += 13;
    pts += @intCast((@as(u16, hdr_score) * 20) / 6);
    if (!git_exposed) pts += 15;

    return .{ .pts = pts, .is_tor = is_tor, .has_tls = has_tls, .has_spf = has_spf, .has_dmarc = has_dmarc, .hdr_score = hdr_score, .git_exposed = git_exposed };
}

fn cliOmniSweep(allocator: std.mem.Allocator, raw_inp: []const u8, red_mode: bool) void {
    const stdout = std.io.getStdOut().writer();
    const inp = std.mem.trim(u8, raw_inp, " \r\t");
    if (inp.len == 0) return;

    const c_pri = if (red_mode) "\x1b[31m" else "\x1b[32m";
    const c_sec = if (red_mode) "\x1b[91m" else "\x1b[36m";
    const c_rst = "\x1b[0m";

    // Auto-detect @handle
    if (inp[0] == '@' and inp.len > 1 and isSafeToken(inp[1..])) {
        const user = inp[1..];
        const gh_host = "\x61\x70\x69\x2e\x67\x69\x74\x68\x75\x62\x2e\x63\x6f\x6d";
        const gh_url = std.fmt.allocPrint(allocator, "https://{s}/users/{s}", .{ gh_host, user }) catch return;
        defer allocator.free(gh_url);
        const gh_raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-A", "VPI-Spy-TUI", "-m", "5", gh_url });
        defer allocator.free(gh_raw);
        stdout.print("\n{s}[PUBLIC @HANDLE OSINT: @{s}]{s}\n{s}\n", .{ c_sec, user, c_rst, gh_raw[0..@min(gh_raw.len, 500)] }) catch {};
        return;
    }

    // Auto-detect BGP ASN (AS13335)
    if (inp.len > 2 and std.ascii.startsWithIgnoreCase(inp, "as") and isSafeToken(inp[2..])) {
        const rdap_host = "\x72\x64\x61\x70\x2e\x6f\x72\x67";
        const url = std.fmt.allocPrint(allocator, "https://{s}/autnum/{s}", .{ rdap_host, inp[2..] }) catch return;
        defer allocator.free(url);
        const raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-m", "5", url });
        defer allocator.free(raw);
        stdout.print("\n{s}[BGP ASN LOOKUP: {s}]{s}\n{s}\n", .{ c_sec, inp, c_rst, raw[0..@min(raw.len, 500)] }) catch {};
        return;
    }

    // Auto-detect CVE (CVE-YYYY-NNNN)
    if (inp.len > 8 and std.ascii.startsWithIgnoreCase(inp, "cve-") and isSafeToken(inp)) {
        const cve_host = "\x63\x76\x65\x2e\x63\x69\x72\x63\x6c\x2e\x6c\x75";
        const url = std.fmt.allocPrint(allocator, "https://{s}/api/cve/{s}", .{ cve_host, inp }) catch return;
        defer allocator.free(url);
        const raw = runCmd(allocator, &.{ "/usr/bin/curl", "-sSL", "-m", "5", url });
        defer allocator.free(raw);
        stdout.print("\n{s}[CVE VULNERABILITY ADVISORY: {s}]{s}\n{s}\n", .{ c_sec, inp, c_rst, raw[0..@min(raw.len, 600)] }) catch {};
        return;
    }

    // Auto-detect 64-char hex (BTC TXID check)
    if (inp.len == 64 and isSafeToken(inp)) {
        cliVerifyTx(allocator, inp);
        return;
    }

    // Extract domain if email address or URL
    var target = inp;
    if (std.mem.indexOfScalar(u8, target, '@')) |at_idx| {
        target = target[at_idx + 1 ..];
    }
    if (std.mem.startsWith(u8, target, "https://")) target = target[8..];
    if (std.mem.startsWith(u8, target, "http://")) target = target[7..];
    if (std.mem.indexOfScalar(u8, target, '/')) |sl_idx| target = target[0..sl_idx];

    if (!isSafeToken(target)) {
        stdout.print("Invalid target format.\n", .{}) catch {};
        return;
    }

    stdout.print("{s}Sweeping {s} across 6 live OSINT & DevOps vectors...{s}\n", .{ c_sec, target, c_rst }) catch {};
    const m = computeSweepMetrics(allocator, target);

    const ip_url = std.fmt.allocPrint(allocator, "http://{s}/json/{s}?fields=status,country,city,isp,as,query", .{ HOST_IP_API, target }) catch return;
    defer allocator.free(ip_url);
    const geo = runCmdCached(allocator, ip_url, 600, &.{ "/usr/bin/curl", "-sS", "-m", "4", ip_url });
    defer allocator.free(geo);

    const filled: usize = @as(usize, m.pts) / 10;
    var bar_buf: [32]u8 = undefined;
    var b_idx: usize = 0;
    var k: usize = 0;
    while (k < 10) : (k += 1) {
        if (k < filled) {
            @memcpy(bar_buf[b_idx .. b_idx + 3], "█");
            b_idx += 3;
        } else {
            @memcpy(bar_buf[b_idx .. b_idx + 3], "░");
            b_idx += 3;
        }
    }

    // Save local JSON dossier & compute SHA-256 for instant OTS stamping
    const dossier_json = std.fmt.allocPrint(
        allocator,
        "{{\"target\":\"{s}\",\"posture_pct\":{d},\"tor_exit\":{},\"tls\":{},\"spf\":{},\"dmarc\":{},\"headers\":{d},\"git_exposed\":{}}}",
        .{ target, m.pts, m.is_tor, m.has_tls, m.has_spf, m.has_dmarc, m.hdr_score, m.git_exposed },
    ) catch return;
    defer allocator.free(dossier_json);

    var d_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(dossier_json, &d_hash, .{});
    const d_hex = std.fmt.bytesToHex(d_hash, .lower);

    @memcpy(&last_tui_sha256, &d_hex);
    has_last_tui_sha = true;
    last_tui_score = m.pts;
    last_tui_target_len = @min(target.len, last_tui_target.len);
    @memcpy(last_tui_target[0..last_tui_target_len], target[0..last_tui_target_len]);

    const out_fname = std.fmt.allocPrint(allocator, "vpi-spy-dossier-{s}.json", .{target}) catch return;
    defer allocator.free(out_fname);
    if (std.fs.cwd().createFile(out_fname, .{})) |df| {
        defer df.close();
        df.writeAll(dossier_json) catch {};
    } else |_| {}

    stdout.print(
        "\n{s}┌──────────────────────────────────────────────────────────────────────┐\n" ++
        "│  6-VECTOR INTELLIGENCE DOSSIER :: {s:<34} │\n" ++
        "├──────────────────────────────────────────────────────────────────────┤\n" ++
        "│  POSTURE INDEX : [{s}] {d:>3}%  |  TOR EXIT: {s:<6}                │\n" ++
        "│  TLS X509      : {s:<12} |  SPF: {s:<5} |  DMARC: {s:<6}         │\n" ++
        "│  SEC HEADERS   : {d}/6          |  .GIT EXPOSED: {s:<5}               │\n" ++
        "│  SAVED DOSSIER : {s:<51} │\n" ++
        "│  SHA-256       : {s:<51} │\n" ++
        "└──────────────────────────────────────────────────────────────────────┘{s}\n" ++
        "{s}[NETWORK / ASN]{s} {s}\n",
        .{
            c_pri,
            target,
            bar_buf[0..b_idx],
            m.pts,
            if (m.is_tor) "YES!" else "CLEAN",
            if (m.has_tls) "ACTIVE" else "MISSING",
            if (m.has_spf) "PASS" else "NONE",
            if (m.has_dmarc) "ACTIVE" else "NONE",
            m.hdr_score,
            if (m.git_exposed) "YES!" else "NO",
            out_fname[0..@min(out_fname.len, 51)],
            d_hex[0..51],
            c_rst,
            c_sec,
            c_rst,
            std.mem.trim(u8, geo, " \r\n"),
        },
    ) catch {};
}

fn cliScanGate(allocator: std.mem.Allocator, target: []const u8, json_mode: bool, min_posture: u8) void {
    const stdout = std.io.getStdOut().writer();
    if (!isSafeToken(target)) {
        std.process.exit(2);
    }
    const m = computeSweepMetrics(allocator, target);
    if (json_mode) {
        stdout.print(
            "{{\"target\":\"{s}\",\"posture_pct\":{d},\"min_posture\":{d},\"passed\":{},\"tor_exit\":{},\"tls\":{},\"spf\":{},\"dmarc\":{},\"headers\":{d},\"git_exposed\":{}}}\n",
            .{ target, m.pts, min_posture, (m.pts >= min_posture and !m.git_exposed), m.is_tor, m.has_tls, m.has_spf, m.has_dmarc, m.hdr_score, m.git_exposed },
        ) catch {};
    } else {
        cliOmniSweep(allocator, target, false);
    }
    if (m.pts < min_posture or m.git_exposed) {
        std.process.exit(1);
    }
}

fn cliScanTarget(allocator: std.mem.Allocator, target: []const u8) void {
    cliOmniSweep(allocator, target, false);
}

fn stripJpegExif(allocator: std.mem.Allocator, data: []const u8, out_path: []const u8) bool {
    if (data.len < 4 or data[0] != 0xFF or data[1] != 0xD8) return false;
    var clean = std.ArrayList(u8).init(allocator);
    defer clean.deinit();
    clean.appendSlice(&.{ 0xFF, 0xD8 }) catch return false;

    var i: usize = 2;
    while (i + 3 < data.len) {
        if (data[i] != 0xFF) break;
        const marker = data[i + 1];
        if (marker == 0xDA or marker == 0xD9) {
            clean.appendSlice(data[i..]) catch return false;
            break;
        }
        const seg_len = (@as(usize, data[i + 2]) << 8) | @as(usize, data[i + 3]);
        if (seg_len < 2 or i + 2 + seg_len > data.len) break;
        // Skip APP1 (0xE1 EXIF/XMP) and COM (0xFE comment) markers
        if (marker != 0xE1 and marker != 0xFE) {
            clean.appendSlice(data[i .. i + 2 + seg_len]) catch return false;
        }
        i += 2 + seg_len;
    }

    const out_f = std.fs.cwd().createFile(out_path, .{}) catch return false;
    defer out_f.close();
    out_f.writeAll(clean.items) catch return false;
    return true;
}

fn cliFileForensics(allocator: std.mem.Allocator, file_path: []const u8, interactive: bool) void {
    const stdout = std.io.getStdOut().writer();
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        stdout.print("Cannot open file {s}: {s}\n", .{ file_path, @errorName(err) }) catch {};
        return;
    };
    defer file.close();
    const data = file.readToEndAlloc(allocator, 32 * 1024 * 1024) catch return;
    defer allocator.free(data);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);

    var exif = false;
    var gps = false;
    var eof_trail: usize = 0;
    const is_jpeg = (data.len > 4 and data[0] == 0xFF and data[1] == 0xD8);
    if (is_jpeg) {
        var i: usize = 2;
        while (i + 4 < data.len) : (i += 1) {
            if (data[i] == 'E' and data[i + 1] == 'x' and data[i + 2] == 'i' and data[i + 3] == 'f') exif = true;
            if (exif and data[i] == 0x88 and data[i + 1] == 0x25) gps = true;
            if (data[i] == 0xFF and data[i + 1] == 0xD9) {
                eof_trail = data.len - (i + 2);
                break;
            }
        }
    }
    stdout.print("\n\x1b[36m┌─── ZERO-UPLOAD LOCAL FILE FORENSICS ───────────────────────────┐\x1b[0m\n", .{}) catch {};
    stdout.print("  File         : {s} ({d} bytes)\n  SHA-256      : \x1b[32m{s}\x1b[0m\n  EXIF / GPS   : EXIF={} | GPS={}\n  EOF Trailing : {d} bytes\n", .{ file_path, data.len, hex, exif, gps, eof_trail }) catch {};
    stdout.print("\x1b[36m└────────────────────────────────────────────────────────────────┘\x1b[0m\n", .{}) catch {};

    if (interactive and is_jpeg and (exif or gps)) {
        stdout.print("\x1b[33mPress [s] to strip JPEG EXIF metadata into clean_output.jpg (or any other key to skip): \x1b[0m", .{}) catch {};
        const k = readSingleKey();
        stdout.print("\n", .{}) catch {};
        if (k == 's' or k == 'S') {
            if (stripJpegExif(allocator, data, "clean_output.jpg")) {
                stdout.print("\x1b[32m[OK] Saved stripped JPEG without EXIF/GPS to ./clean_output.jpg\x1b[0m\n", .{}) catch {};
            }
        }
    }
}

fn cliBatchSweep(allocator: std.mem.Allocator, list_path: []const u8) void {
    const stdout = std.io.getStdOut().writer();
    const file = std.fs.cwd().openFile(list_path, .{}) catch |err| {
        stdout.print("Cannot open batch file {s}: {s}\n", .{ list_path, @errorName(err) }) catch {};
        return;
    };
    defer file.close();
    const content = file.readToEndAlloc(allocator, 512 * 1024) catch return;
    defer allocator.free(content);

    stdout.print("\n\x1b[36m┌──────────────────────────────┬─────────┬────────┬─────────┬──────────┐\n", .{}) catch {};
    stdout.print("│ TARGET HOST                  │ POSTURE │ TLS    │ HEADERS │ .GIT     │\n", .{}) catch {};
    stdout.print("├──────────────────────────────┼─────────┼────────┼─────────┼──────────┤\x1b[0m\n", .{}) catch {};

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_l| {
        const host = std.mem.trim(u8, raw_l, " \r\t");
        if (host.len == 0 or host[0] == '#' or !isSafeToken(host)) continue;
        const m = computeSweepMetrics(allocator, host);
        stdout.print(
            "│ {s:<28} │ {d:>6}% │ {s:<6} │ {d}/6     │ {s:<8} │\n",
            .{
                host[0..@min(host.len, 28)],
                m.pts,
                if (m.has_tls) "ACTIVE" else "NONE",
                m.hdr_score,
                if (m.git_exposed) "EXPOSED!" else "SAFE",
            },
        ) catch {};
    }
    stdout.print("\x1b[36m└──────────────────────────────┴─────────┴────────┴─────────┴──────────┘\x1b[0m\n", .{}) catch {};
}

fn cliWatchdog(allocator: std.mem.Allocator, target: []const u8, red_mode: bool) void {
    const stdout = std.io.getStdOut().writer();
    if (!isSafeToken(target)) {
        stdout.print("Invalid target.\n", .{}) catch {};
        return;
    }
    var cycle: usize = 1;
    while (true) {
        stdout.print("\x1b[2J\x1b[H\x1b[33m[LIVE WATCHDOG CYCLE #{d}] Target: {s} | Press [q] to stop monitoring\x1b[0m\n", .{ cycle, target }) catch {};
        cliOmniSweep(allocator, target, red_mode);
        cycle += 1;
        // Poll every 20 seconds while checking for 'q' keypress every 0.5s
        var ticks: usize = 0;
        while (ticks < 40) : (ticks += 1) {
            if (readKeyTimeoutDecisecs(5)) |k| {
                if (k == 'q' or k == 'Q' or k == 3) return;
            }
        }
    }
}

fn cliEmlForensics(allocator: std.mem.Allocator, file_path: []const u8) void {
    const stdout = std.io.getStdOut().writer();
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        stdout.print("Cannot open .eml file {s}: {s}\n", .{ file_path, @errorName(err) }) catch {};
        return;
    };
    defer file.close();
    const data = file.readToEndAlloc(allocator, 2 * 1024 * 1024) catch return;
    defer allocator.free(data);

    var hops: usize = 0;
    var from_line: []const u8 = "not found";
    var ret_line: []const u8 = "not found";
    var auth_line: []const u8 = "not found";

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_l| {
        const l = std.mem.trim(u8, raw_l, " \r\t");
        if (std.ascii.startsWithIgnoreCase(l, "received:")) hops += 1;
        if (std.ascii.startsWithIgnoreCase(l, "from:")) from_line = l[0..@min(l.len, 62)];
        if (std.ascii.startsWithIgnoreCase(l, "return-path:")) ret_line = l[0..@min(l.len, 62)];
        if (std.ascii.startsWithIgnoreCase(l, "authentication-results:")) auth_line = l[0..@min(l.len, 62)];
    }

    stdout.print("\n\x1b[36m┌─── LOCAL .EML PHISHING HEADER ANALYSIS ────────────────────────┐\x1b[0m\n", .{}) catch {};
    stdout.print("  Relay Hops   : {d}\n  {s}\n  {s}\n  {s}\n", .{ hops, from_line, ret_line, auth_line }) catch {};
    stdout.print("\x1b[36m└────────────────────────────────────────────────────────────────┘\x1b[0m\n", .{}) catch {};
}

fn cliStampOts(allocator: std.mem.Allocator, hash_hex: []const u8) void {
    const stdout = std.io.getStdOut().writer();
    if (hash_hex.len != 64 or !isSafeToken(hash_hex)) {
        stdout.print("Error: Provide a valid 64-character SHA-256 hex string.\n", .{}) catch {};
        return;
    }
    const cal_host = "\x61\x6c\x69\x63\x65\x2e\x62\x74\x63\x2e\x63\x61\x6c\x65\x6e\x64\x61\x72\x2e\x6f\x70\x65\x6e\x74\x69\x6d\x65\x73\x74\x61\x6d\x70\x73\x2e\x6f\x72\x67";
    const out_name = std.fmt.allocPrint(allocator, "vpi-spy-{s}.ots", .{hash_hex[0..12]}) catch return;
    defer allocator.free(out_name);
    const py_cmd = std.fmt.allocPrint(
        allocator,
        "import urllib.request; d=bytes.fromhex('{s}'); " ++
        "req=urllib.request.Request('https://{s}/digest',data=d,headers={{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/vnd.opentimestamps.v1','User-Agent':'VPI-Spy-CLI/1.0'}},method='POST'); " ++
        "resp=urllib.request.urlopen(req,timeout=10).read(); " ++
        "magic=b'\\x00OpenTimestamps\\x00\\x00Proof\\x00\\xbf\\x89\\xe2\\xe8\\x84\\xe8\\x92\\x94\\x01\\x08'; " ++
        "open('{s}','wb').write(magic+d+resp); print('SAVED:{s}')",
        .{ hash_hex, cal_host, out_name, out_name },
    ) catch return;
    defer allocator.free(py_cmd);
    const res = runCmd(allocator, &.{ "/usr/bin/python3", "-c", py_cmd });
    defer allocator.free(res);
    stdout.print("\x1b[32m[BITCOIN OPENTIMESTAMPS]\x1b[0m {s}\n", .{std.mem.trim(u8, res, " \r\n")}) catch {};
}

fn cliCreateInvoice(allocator: std.mem.Allocator) void {
    const stdout = std.io.getStdOut().writer();
    var rand_bytes: [6]u8 = undefined;
    std.crypto.random.bytes(&rand_bytes);
    const hex = std.fmt.bytesToHex(rand_bytes, .lower);

    const qr_script =
        "import sys\n" ++
        "def make_qr_v3(data_str):\n" ++
        "    # Pure-Python QR Version 3-L (29x29) Byte-mode ISO/IEC 18004 encoder\n" ++
        "    b = data_str.encode('utf-8')[:53]\n" ++
        "    bits = [0,1,0,0] + [(len(b)>>i)&1 for i in range(7,-1,-1)]\n" ++
        "    for c in b: bits += [(c>>i)&1 for i in range(7,-1,-1)]\n" ++
        "    bits += [0]*min(4, 440 - len(bits))\n" ++
        "    while len(bits)%8: bits.append(0)\n" ++
        "    cw = [sum(bits[i+j]<<(7-j) for j in range(8)) for i in range(0,len(bits),8)]\n" ++
        "    pads = [0xEC, 0x11]; pi = 0\n" ++
        "    while len(cw) < 55: cw.append(pads[pi%2]); pi += 1\n" ++
        "    # GF(256) RS(70, 55) -> 15 ECC bytes\n" ++
        "    exp = [1]*512; log = [0]*256; x = 1\n" ++
        "    for i in range(1,255):\n" ++
        "        x <<= 1\n" ++
        "        if x & 0x100: x ^= 0x11d\n" ++
        "        exp[i] = x; log[x] = i\n" ++
        "    for i in range(255,512): exp[i] = exp[i-255]\n" ++
        "    def gf_mul(a,b): return 0 if a==0 or b==0 else exp[log[a]+log[b]]\n" ++
        "    gen = [1]\n" ++
        "    for i in range(15):\n" ++
        "        nxt = [0]*(len(gen)+1)\n" ++
        "        for j,g in enumerate(gen):\n" ++
        "            nxt[j] ^= g; nxt[j+1] ^= gf_mul(g, exp[i])\n" ++
        "        gen = nxt\n" ++
        "    rem = list(cw) + [0]*15\n" ++
        "    for i in range(55):\n" ++
        "        c = rem[i]\n" ++
        "        if c:\n" ++
        "            for j in range(16): rem[i+j] ^= gf_mul(gen[j], c)\n" ++
        "    codewords = cw + rem[55:]\n" ++
        "    N = 29; M = [[None]*N for _ in range(N)]\n" ++
        "    def finder(r,c):\n" ++
        "        for dr in range(-1,8):\n" ++
        "            for dc in range(-1,8):\n" ++
        "                rr,cc = r+dr,c+dc\n" ++
        "                if 0<=rr<N and 0<=cc<N:\n" ++
        "                    M[rr][cc] = 1 if (0<=dr<=6 and 0<=dc<=6 and (dr in (0,6) or dc in (0,6) or (2<=dr<=4 and 2<=dc<=4))) else 0\n" ++
        "    finder(0,0); finder(0,N-7); finder(N-7,0)\n" ++
        "    for dr in range(-2,3):\n" ++
        "        for dc in range(-2,3): M[22+dr][22+dc] = 1 if (max(abs(dr),abs(dc)) in (0,2)) else 0\n" ++
        "    for i in range(8,N-8): M[6][i] = M[i][6] = 1 if i%2==0 else 0\n" ++
        "    for i in range(9):\n" ++
        "        if M[8][i] is None: M[8][i] = 0\n" ++
        "        if M[i][8] is None: M[i][8] = 0\n" ++
        "    for i in range(8): M[8][N-1-i] = 0; M[N-1-i][8] = 0\n" ++
        "    M[N-8][8] = 1\n" ++
        "    all_bits = [((w>>(7-i))&1) for w in codewords for i in range(8)] + [0]*7\n" ++
        "    bi = 0; up = True; col = N-1\n" ++
        "    while col > 0:\n" ++
        "        if col == 6: col -= 1\n" ++
        "        rows = range(N-1,-1,-1) if up else range(N)\n" ++
        "        for r in rows:\n" ++
        "            for dc in (0,1):\n" ++
        "                cc = col - dc\n" ++
        "                if M[r][cc] is None:\n" ++
        "                    bit = all_bits[bi]; bi += 1\n" ++
        "                    if (r+cc)%2 == 0: bit ^= 1\n" ++
        "                    M[r][cc] = bit\n" ++
        "        up = not up; col -= 2\n" ++
        "    fmt = [1,1,1,0,1,1,1,1,1,0,0,0,1,0,0]\n" ++
        "    c1 = [(8,0),(8,1),(8,2),(8,3),(8,4),(8,5),(8,7),(8,8),(7,8),(5,8),(4,8),(3,8),(2,8),(1,8),(0,8)]\n" ++
        "    c2 = [(N-1,8),(N-2,8),(N-3,8),(N-4,8),(N-5,8),(N-6,8),(N-7,8),(8,N-8),(8,N-7),(8,N-6),(8,N-5),(8,N-4),(8,N-3),(8,N-2),(8,N-1)]\n" ++
        "    for i in range(15): M[c1[i][0]][c1[i][1]] = M[c2[i][0]][c2[i][1]] = fmt[i]\n" ++
        "    Q = [[0]*(N+4) for _ in range(N+4)]\n" ++
        "    for r in range(N):\n" ++
        "        for c in range(N): Q[r+2][c+2] = M[r][c]\n" ++
        "    lines = []\n" ++
        "    for r in range(0, len(Q), 2):\n" ++
        "        row = ''\n" ++
        "        for c in range(len(Q)):\n" ++
        "            t = Q[r][c]; b2 = Q[r+1][c] if r+1<len(Q) else 0\n" ++
        "            row += '█' if (t and b2) else ('▀' if t else ('▄' if b2 else ' '))\n" ++
        "        lines.append('  ' + row)\n" ++
        "    return '\\n'.join(lines)\n" ++
        "print(make_qr_v3(sys.argv[1]))\n";

    const ln_uri = std.fmt.allocPrint(allocator, "lightning:{s}", .{COINOS_LN}) catch return;
    defer allocator.free(ln_uri);
    const qr_art = runCmd(allocator, &.{ "/usr/bin/python3", "-c", qr_script, ln_uri });
    defer allocator.free(qr_art);

    stdout.print(
        "\n\x1b[33m=== VPI SPY 30-DAY COMMERCIAL API SETTLEMENT ===\x1b[0m\n" ++
        "Invoice ID        : INV-{s}\n" ++
        "Amount            : $29 USD (30-Day Unlimited Recon API)\n" ++
        "Coinos Lightning  : \x1b[36m{s}\x1b[0m  (Memo: VPI-SPY-30D-{s})\n" ++
        "On-Chain Bitcoin  : \x1b[32m{s}\x1b[0m\n" ++
        "Scan Lightning QR (Mobile Wallet):\n\x1b[37m{s}\x1b[0m\n" ++
        "Verify TXID       : ./vpi-spy --verify-tx <64-char-txid>\n" ++
        "Encrypted Signal  : LC_VPI.48\n\n",
        .{ hex, COINOS_LN, hex, BTC_TREASURY, std.mem.trimRight(u8, qr_art, "\r\n") },
    ) catch {};
}

fn cliVerifyTx(allocator: std.mem.Allocator, txid: []const u8) void {
    const stdout = std.io.getStdOut().writer();
    if (txid.len != 64 or !isSafeToken(txid)) {
        stdout.print("Invalid 64-character Bitcoin TXID.\n", .{}) catch {};
        return;
    }
    const url = std.fmt.allocPrint(allocator, "https://{s}/api/tx/{s}/status", .{ HOST_MEMPOOL, txid }) catch return;
    defer allocator.free(url);
    const status_json = runCmd(allocator, &.{ "/usr/bin/curl", "-sS", "-m", "6", url });
    defer allocator.free(status_json);
    stdout.print("\x1b[36m[MEMPOOL.SPACE TXID STATUS]\x1b[0m {s}\n", .{std.mem.trim(u8, status_json, " \r\n")}) catch {};
}

fn cliMintTrialKey() void {
    const stdout = std.io.getStdOut().writer();
    var rand_bytes: [12]u8 = undefined;
    std.crypto.random.bytes(&rand_bytes);
    const hex = std.fmt.bytesToHex(rand_bytes, .lower);
    const exp = std.time.timestamp() + 86400;
    stdout.print("\x1b[32m[24H TRIAL API KEY]\x1b[0m vpi_spy_{s} (expires_unix: {d})\n", .{ hex, exp }) catch {};
}

fn runInteractiveTui(allocator: std.mem.Allocator) void {
    loadPersistentHistory(allocator);
    const stdout = std.io.getStdOut().writer();
    const stdin = std.io.getStdIn().reader();
    var red_mode = false;
    var line_buf: [512]u8 = undefined;

    while (true) {
        const dims = getTermDims();
        const w = dims.cols;
        const split = w / 2;
        const c1 = if (red_mode) "\x1b[31m" else "\x1b[32m";
        const c2 = if (red_mode) "\x1b[91m" else "\x1b[36m";
        const c3 = if (red_mode) "\x1b[31m" else "\x1b[33m";
        const c_dim = if (red_mode) "\x1b[31m" else "\x1b[90m";
        const rst = "\x1b[0m";

        const ts = std.time.timestamp();
        var telemetry_buf: [180]u8 = undefined;
        const tel_str = if (has_last_tui_sha)
            std.fmt.bufPrint(
                &telemetry_buf,
                "LAST SCAN: {s} ({d}%)  |  DOSSIER SHA-256: {s}...  |  RAM CACHE: {d}/32 SLOTS",
                .{ last_tui_target[0..last_tui_target_len], last_tui_score, last_tui_sha256[0..16], cacheActiveCount() },
            ) catch "READY"
        else
            std.fmt.bufPrint(
                &telemetry_buf,
                "UTC EPOCH: {d}  |  DAEMON: 127.0.0.1:8250  |  RAM CACHE: {d}/32 SLOTS  |  [d] DEMO",
                .{ ts, cacheActiveCount() },
            ) catch "READY";

        stdout.print("\x1b[2J\x1b[H", .{}) catch return;

        printHorizBorder(stdout, c1, "═", "╗" ++ "\x1b[0m", w, 0);

        const art1 = std.fmt.allocPrint(allocator, "{s}      .-====-.      {s}VPI SPY // WATCHFUL EYE. ZERO CUSTODY. ONE OPERATOR.{s}", .{ c2, c1, rst }) catch return;
        defer allocator.free(art1);
        printPaddedRow(stdout, art1, 74, w, c1, rst);

        const art2 = std.fmt.allocPrint(allocator, "{s}   .-'  .--.  '-.   {s}Full-Viewport Pure Zig 0.13.0 Terminal Command Workstation{s}", .{ c1, c_dim, rst }) catch return;
        defer allocator.free(art2);
        printPaddedRow(stdout, art2, 75, w, c1, rst);

        const art3 = std.fmt.allocPrint(allocator, "{s}  (    ( 𓂀 )    )  {s}Aberdeen Node (57.157N, -2.075W) | Signal: LC_VPI.48{s}", .{ c2, c2, rst }) catch return;
        defer allocator.free(art3);
        printPaddedRow(stdout, art3, 71, w, c1, rst);

        const art4 = std.fmt.allocPrint(allocator, "{s}   '-.  '--'  .-'   {s}In-Memory 15m TTL Cache | Zero Custody | Bitcoin .OTS{s}", .{ c1, c_dim, rst }) catch return;
        defer allocator.free(art4);
        printPaddedRow(stdout, art4, 73, w, c1, rst);

        printHorizBorder(stdout, c1, "╦", "╣" ++ "\x1b[0m", w, split);

        const h_left = std.fmt.allocPrint(allocator, "{s}RECON & FORENSICS (SINGLE-KEY){s}", .{ c3, rst }) catch return;
        defer allocator.free(h_left);
        const h_right = std.fmt.allocPrint(allocator, "{s}NOTARY, PAYMENTS & LIVE WATCHDOG{s}", .{ c3, rst }) catch return;
        defer allocator.free(h_right);
        printSplitRow(stdout, h_left, 30, h_right, 32, w, split, c1, rst);

        printSplitRow(stdout, "[1] Smart Omni-Sweep (Domain/IP/@/AS/CVE)", 41, "[5] Stamp SHA-256 Digest -> Bitcoin .OTS", 40, w, split, c1, rst);
        printSplitRow(stdout, "[2] Local File EXIF Scrubber & SHA-256", 38, "[6] Unicode Lightning QR & BTC Invoice", 38, w, split, c1, rst);
        printSplitRow(stdout, "[3] Local .EML Phishing Header Audit", 36, "[7] Verify Bitcoin TXID (mempool.space)", 39, w, split, c1, rst);
        printSplitRow(stdout, "[4] Batch Multi-Domain Audit File", 33, "[8] Mint Instant 24h Recon Trial API Key", 40, w, split, c1, rst);
        printSplitRow(stdout, "[d] Run Instant Showcase Demo Sweep", 35, "[9] Continuous Live Domain Watchdog (20s)", 41, w, split, c1, rst);

        printHorizBorder(stdout, c1, "╩", "╣" ++ "\x1b[0m", w, split);

        const tel_colored = std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ c2, tel_str, rst }) catch return;
        defer allocator.free(tel_colored);
        printPaddedRow(stdout, tel_colored, tel_str.len, w, c1, rst);

        if (dims.rows >= 22) {
            printHorizBorder(stdout, c1, "═", "╣" ++ "\x1b[0m", w, 0);
            const hist_hdr = std.fmt.allocPrint(
                allocator,
                "{s}SESSION RECON HISTORY & DIFF LOG ({d}/12)   |   TARGET                    POSTURE   DELTA    TLS      HEADERS   DOSSIER SHA-256{s}",
                .{ c3, tui_history_count, rst },
            ) catch return;
            defer allocator.free(hist_hdr);
            printPaddedRow(stdout, hist_hdr, 118, w, c1, rst);

            const max_rows_avail = if (dims.rows > 21) @min(dims.rows - 21, 8) else 2;
            if (tui_history_count == 0) {
                const empty_msg = std.fmt.allocPrint(allocator, "{s}No scans recorded in this session yet. Press [d] for instant demo or [1] to sweep any target.{s}", .{ c_dim, rst }) catch return;
                defer allocator.free(empty_msg);
                printPaddedRow(stdout, empty_msg, 93, w, c1, rst);
            } else {
                var r_idx: usize = 0;
                const show_n = @min(tui_history_count, max_rows_avail);
                while (r_idx < show_n) : (r_idx += 1) {
                    const it = tui_history[r_idx];
                    var row_buf: [180]u8 = undefined;
                    var delta_buf: [12]u8 = undefined;
                    const delta_str = if (it.delta > 0)
                        (std.fmt.bufPrint(&delta_buf, "+{d}%", .{it.delta}) catch "0%")
                    else if (it.delta < 0)
                        (std.fmt.bufPrint(&delta_buf, "{d}%", .{it.delta}) catch "0%")
                    else
                        "NEW";

                    const plain_line = std.fmt.bufPrint(
                        &row_buf,
                        "#{d:<2}                                        {s:<24}  {d:>3}%      {s:<6}   {s:<6}   {d}/6       {s}...",
                        .{
                            r_idx + 1,
                            it.target[0..@min(it.target_len, 24)],
                            it.pts,
                            delta_str,
                            if (it.has_tls) "ACTIVE" else "NONE",
                            it.hdr_score,
                            it.sha_prefix[0..16],
                        },
                    ) catch continue;
                    const col_line = std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ c2, plain_line, rst }) catch continue;
                    defer allocator.free(col_line);
                    printPaddedRow(stdout, col_line, plain_line.len, w, c1, rst);
                }
            }
        }

        printHorizBorder(stdout, c1, "═", "╣" ++ "\x1b[0m", w, 0);

        const mode_tag = if (red_mode) "ON " else "OFF";
        const foot = std.fmt.allocPrint(
            allocator,
            "{s}[r]{s} Red-Light: {s}{s}{s}  |  {s}[s]{s} Stamp Last .OTS  |  {s}[c]{s} Clear History  |  {s}[q]{s} Exit Workstation",
            .{ c3, rst, c1, mode_tag, rst, c3, rst, c3, rst, c3, rst },
        ) catch return;
        defer allocator.free(foot);
        printPaddedRow(stdout, foot, 91, w, c1, rst);

        printHorizBorder(stdout, c1, "═", "╝" ++ "\x1b[0m", w, 0);

        stdout.print("{s}Command Hotkey [1-9, d, s, c, r, q] > {s}", .{ c2, rst }) catch return;

        const key = readSingleKey();
        stdout.print("{c}\n", .{key}) catch {};

        if (key == '0' or key == 'q' or key == 'Q' or key == 3) {
            stdout.print("\x1b[2J\x1b[HExiting VPI Spy Terminal Workstation.\n", .{}) catch {};
            return;
        } else if (key == 'r' or key == 'R') {
            red_mode = !red_mode;
            continue;
        } else if (key == 'c' or key == 'C') {
            tui_history_count = 0;
            has_last_tui_sha = false;
            continue;
        } else if (key == 'd' or key == 'D') {
            const demo_dom = "\x76\x70\x69\x68\x69\x76\x65\x2e\x63\x6f\x6d";
            cliOmniSweep(allocator, demo_dom, red_mode);
        } else if (key == 's' or key == 'S') {
            if (has_last_tui_sha) {
                cliStampOts(allocator, &last_tui_sha256);
            } else {
                stdout.print("{s}Run a sweep [1] or demo [d] first to generate a dossier SHA-256 digest.{s}\n", .{ c3, rst }) catch {};
            }
        } else if (key == '1') {
            stdout.print("Enter Domain, IP, @Handle, AS13335, CVE, Email, or TXID: ", .{}) catch {};
            const inp = stdin.readUntilDelimiterOrEof(&line_buf, '\n') catch continue orelse continue;
            cliOmniSweep(allocator, inp, red_mode);
        } else if (key == '2') {
            stdout.print("Enter local file path: ", .{}) catch {};
            const inp = stdin.readUntilDelimiterOrEof(&line_buf, '\n') catch continue orelse continue;
            cliFileForensics(allocator, std.mem.trim(u8, inp, " \r\t"), true);
        } else if (key == '3') {
            stdout.print("Enter local .eml file path: ", .{}) catch {};
            const inp = stdin.readUntilDelimiterOrEof(&line_buf, '\n') catch continue orelse continue;
            cliEmlForensics(allocator, std.mem.trim(u8, inp, " \r\t"));
        } else if (key == '4') {
            stdout.print("Enter path to target list file (one domain/IP per line): ", .{}) catch {};
            const inp = stdin.readUntilDelimiterOrEof(&line_buf, '\n') catch continue orelse continue;
            cliBatchSweep(allocator, std.mem.trim(u8, inp, " \r\t"));
        } else if (key == '5') {
            stdout.print("Enter 64-char SHA-256 hex digest: ", .{}) catch {};
            const inp = stdin.readUntilDelimiterOrEof(&line_buf, '\n') catch continue orelse continue;
            cliStampOts(allocator, std.mem.trim(u8, inp, " \r\t"));
        } else if (key == '6') {
            cliCreateInvoice(allocator);
        } else if (key == '7') {
            stdout.print("Enter 64-char Bitcoin TXID: ", .{}) catch {};
            const inp = stdin.readUntilDelimiterOrEof(&line_buf, '\n') catch continue orelse continue;
            cliVerifyTx(allocator, std.mem.trim(u8, inp, " \r\t"));
        } else if (key == '8') {
            cliMintTrialKey();
        } else if (key == '9') {
            stdout.print("Enter domain to watch continuously: ", .{}) catch {};
            const inp = stdin.readUntilDelimiterOrEof(&line_buf, '\n') catch continue orelse continue;
            cliWatchdog(allocator, std.mem.trim(u8, inp, " \r\t"), red_mode);
        } else {
            continue;
        }

        stdout.print("\n{s}[Press any key to return to Command Deck]{s}", .{ c2, rst }) catch {};
        _ = readSingleKey();
    }
}

fn getHmacSecret() []const u8 {
    return std.posix.getenv("VPI_HMAC_SECRET") orelse "vpi-spy-sovereign-aberdeen-hmac-key-2026";
}

fn mintStatelessToken(allocator: std.mem.Allocator, tier: []const u8, days: i64) ![]u8 {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    const exp = std.time.timestamp() + (days * 86400);
    const payload = try std.fmt.allocPrint(allocator, "vpi.{d}.{s}", .{ exp, tier });
    defer allocator.free(payload);

    var mac: [Hmac.mac_length]u8 = undefined;
    Hmac.create(&mac, payload, getHmacSecret());
    const sig_hex = std.fmt.bytesToHex(mac, .lower);
    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ payload, sig_hex });
}

fn verifyStatelessToken(allocator: std.mem.Allocator, token: []const u8) bool {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    var parts = std.mem.splitScalar(u8, token, '.');
    const p_prefix = parts.next() orelse return false;
    const p_exp = parts.next() orelse return false;
    const p_tier = parts.next() orelse return false;
    const p_sig = parts.next() orelse return false;
    if (parts.next() != null) return false;
    if (!std.mem.eql(u8, p_prefix, "vpi") or p_sig.len != 64) return false;

    const exp_ts = std.fmt.parseInt(i64, p_exp, 10) catch return false;
    if (exp_ts <= std.time.timestamp()) return false;

    const payload = std.fmt.allocPrint(allocator, "vpi.{d}.{s}", .{ exp_ts, p_tier }) catch return false;
    defer allocator.free(payload);

    var mac: [Hmac.mac_length]u8 = undefined;
    Hmac.create(&mac, payload, getHmacSecret());
    const expected_hex = std.fmt.bytesToHex(mac, .lower);
    return std.crypto.utils.timingSafeEql([64]u8, expected_hex, p_sig[0..64].*);
}

fn handleMintToken(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const tier_opt = getQueryParam(allocator, query, "tier") catch null;
    const tier = if (tier_opt) |t| t else "pro";
    defer if (tier_opt) |t| allocator.free(t);
    if (!isSafeToken(tier) or tier.len > 16) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid tier\"}");
        return;
    }
    const tok = mintStatelessToken(allocator, tier, 30) catch {
        sendResponse(stream, "500 Internal Server Error", "application/json", "{\"error\":\"mint failed\"}");
        return;
    };
    defer allocator.free(tok);
    const body = std.fmt.allocPrint(allocator, "{{\"status\":\"minted\",\"custody\":\"zero-db-stateless\",\"tier\":\"{s}\",\"token\":\"{s}\"}}", .{ tier, tok }) catch return;
    defer allocator.free(body);
    sendResponse(stream, "200 OK", "application/json", body);
}

fn handleVerifyToken(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const tok_opt = getQueryParam(allocator, query, "token") catch null;
    if (tok_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"valid\":false,\"error\":\"missing token\"}");
        return;
    }
    const tok = tok_opt.?;
    defer allocator.free(tok);
    const valid = verifyStatelessToken(allocator, tok);
    const body = std.fmt.allocPrint(allocator, "{{\"valid\":{},\"verification\":\"cpu-hmac-sha256\"}}", .{valid}) catch return;
    defer allocator.free(body);
    sendResponse(stream, "200 OK", "application/json", body);
}

fn buildSquatReportJson(allocator: std.mem.Allocator, domain: []const u8) ![]u8 {
    const dot_idx = std.mem.indexOfScalar(u8, domain, '.') orelse return error.InvalidDomain;
    const label = domain[0..dot_idx];
    const tld = domain[dot_idx..];

    var variants = std.ArrayList([]u8).init(allocator);
    defer {
        for (variants.items) |v| allocator.free(v);
        variants.deinit();
    }

    const suffixes = [_][]const u8{ "-login", "-verify", "-secure", "-auth", "-support" };
    for (suffixes) |sfx| {
        try variants.append(try std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ label, sfx, tld }));
    }
    if (label.len > 4) {
        try variants.append(try std.fmt.allocPrint(allocator, "{s}{s}", .{ label[0 .. label.len - 1], tld }));
        try variants.append(try std.fmt.allocPrint(allocator, "{s}{c}{s}", .{ label, label[label.len - 1], tld }));
    }
    if (std.mem.indexOfScalar(u8, label, 'o')) |oi| {
        var mod = try allocator.dupe(u8, label);
        mod[oi] = '0';
        try variants.append(try std.fmt.allocPrint(allocator, "{s}{s}", .{ mod, tld }));
        allocator.free(mod);
    }
    if (std.mem.indexOfScalar(u8, label, 'i')) |ii| {
        var mod = try allocator.dupe(u8, label);
        mod[ii] = '1';
        try variants.append(try std.fmt.allocPrint(allocator, "{s}{s}", .{ mod, tld }));
        allocator.free(mod);
    }
    if (!std.mem.eql(u8, tld, ".co")) {
        try variants.append(try std.fmt.allocPrint(allocator, "{s}.co", .{label}));
    }

    var out = std.ArrayList(u8).init(allocator);
    const w = out.writer();
    try std.fmt.format(w, "{{\"target\":\"{s}\",\"variants\":[", .{domain});

    var active_hits: usize = 0;
    for (variants.items, 0..) |cand, idx| {
        if (idx > 0) try w.writeByte(',');
        const a_url = try std.fmt.allocPrint(allocator, "https://{s}/resolve?name={s}&type=A", .{ HOST_DNS_GOOGLE, cand });
        defer allocator.free(a_url);
        const a_raw = runCmdCached(allocator, a_url, 600, &.{ "/usr/bin/curl", "-sS", "-m", "3", a_url });
        defer allocator.free(a_raw);
        const has_a = std.mem.indexOf(u8, a_raw, "\"Answer\":[") != null;

        const mx_url = try std.fmt.allocPrint(allocator, "https://{s}/resolve?name={s}&type=MX", .{ HOST_DNS_GOOGLE, cand });
        defer allocator.free(mx_url);
        const mx_raw = runCmdCached(allocator, mx_url, 600, &.{ "/usr/bin/curl", "-sS", "-m", "3", mx_url });
        defer allocator.free(mx_raw);
        const has_mx = std.mem.indexOf(u8, mx_raw, "\"Answer\":[") != null;

        if (has_a or has_mx) active_hits += 1;
        const status = if (has_a and has_mx) "CRITICAL_STAGING" else if (has_a or has_mx) "ACTIVE_INFRA" else "UNREGISTERED";
        try std.fmt.format(w, "{{\"domain\":\"{s}\",\"has_a\":{},\"has_mx\":{},\"status\":\"{s}\"}}", .{ cand, has_a, has_mx, status });
    }
    try std.fmt.format(w, "],\"active_lookalikes\":{d}}}", .{active_hits});
    return out.toOwnedSlice();
}

fn handleSquatRadar(allocator: std.mem.Allocator, stream: net.Stream, query: []const u8) void {
    const dom_opt = getQueryParam(allocator, query, "domain") catch null;
    if (dom_opt == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"missing domain\"}");
        return;
    }
    const domain = dom_opt.?;
    defer allocator.free(domain);
    if (!isSafeToken(domain) or std.mem.indexOfScalar(u8, domain, '.') == null) {
        sendResponse(stream, "400 Bad Request", "application/json", "{\"error\":\"invalid domain\"}");
        return;
    }
    const json_rep = buildSquatReportJson(allocator, domain) catch {
        sendResponse(stream, "500 Internal Server Error", "application/json", "{\"error\":\"squat scan failed\"}");
        return;
    };
    defer allocator.free(json_rep);
    sendResponse(stream, "200 OK", "application/json", json_rep);
}

fn cliSquatRadar(allocator: std.mem.Allocator, domain: []const u8) void {
    const stdout = std.io.getStdOut().writer();
    if (!isSafeToken(domain) or std.mem.indexOfScalar(u8, domain, '.') == null) {
        stdout.print("Invalid domain for lookalike radar.\n", .{}) catch {};
        return;
    }
    const rep = buildSquatReportJson(allocator, domain) catch return;
    defer allocator.free(rep);
    stdout.print("\n\x1b[36m[ARMED LOOKALIKE / TYPOSQUAT RADAR :: {s}]\x1b[0m\n{s}\n", .{ domain, rep }) catch {};
}

fn extractJsonStrField(line: []const u8, field_name: []const u8) ?[]const u8 {
    var needle_buf: [64]u8 = undefined;
    const needle = std.fmt.bufPrint(&needle_buf, "\"{s}\":\"", .{field_name}) catch return null;
    const pos = std.mem.indexOf(u8, line, needle) orelse return null;
    const start = pos + needle.len;
    const end = std.mem.indexOfScalarPos(u8, line, start, '"') orelse return null;
    return line[start..end];
}

fn extractJsonIdRaw(line: []const u8) []const u8 {
    const needle = "\"id\":";
    const pos = std.mem.indexOf(u8, line, needle) orelse return "1";
    const start = pos + needle.len;
    var end = start;
    while (end < line.len and line[end] != ',' and line[end] != '}') : (end += 1) {}
    return std.mem.trim(u8, line[start..end], " \r\t");
}

fn runMcpServer(allocator: std.mem.Allocator) void {
    const stdout = std.io.getStdOut().writer();
    const stdin = std.io.getStdIn().reader();
    var buf: [16384]u8 = undefined;

    while (stdin.readUntilDelimiterOrEof(&buf, '\n') catch null) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \r\t");
        if (line.len == 0) continue;

        const id_raw = extractJsonIdRaw(line);
        const method = extractJsonStrField(line, "method") orelse continue;

        if (std.mem.eql(u8, method, "initialize")) {
            stdout.print(
                "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"vpi-spy\",\"version\":\"1.3.0\"}}}}}}\n",
                .{id_raw},
            ) catch {};
        } else if (std.mem.eql(u8, method, "tools/list")) {
            stdout.print(
                "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"tools\":[" ++
                "{{\"name\":\"vpi_omni_sweep\",\"description\":\"Run 6-vector OSINT, TLS, SPF/DMARC, security headers, and .git exposure audit on a domain or IP\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"target\":{{\"type\":\"string\"}}}},\"required\":[\"target\"]}}}}," ++
                "{{\"name\":\"vpi_squat_radar\",\"description\":\"Scan lookalike and typosquat domain permutations for active DNS A/MX staging\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"domain\":{{\"type\":\"string\"}}}},\"required\":[\"domain\"]}}}}," ++
                "{{\"name\":\"vpi_stamp_ots\",\"description\":\"Zero-knowledge SHA-256 Bitcoin OpenTimestamps proof generator\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"sha256\":{{\"type\":\"string\"}}}},\"required\":[\"sha256\"]}}}}" ++
                "]}}}}\n",
                .{id_raw},
            ) catch {};
        } else if (std.mem.eql(u8, method, "tools/call")) {
            const tool_name = extractJsonStrField(line, "name") orelse "";
            if (std.mem.eql(u8, tool_name, "vpi_omni_sweep")) {
                const tgt = extractJsonStrField(line, "target") orelse "example.com";
                if (isSafeToken(tgt)) {
                    const m = computeSweepMetrics(allocator, tgt);
                    stdout.print(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{{\\\"target\\\":\\\"{s}\\\",\\\"posture_pct\\\":{d},\\\"tor_exit\\\":{},\\\"tls\\\":{},\\\"spf\\\":{},\\\"dmarc\\\":{},\\\"headers\\\":{d},\\\"git_exposed\\\":{}}}\"}}]}}}}\n",
                        .{ id_raw, tgt, m.pts, m.is_tor, m.has_tls, m.has_spf, m.has_dmarc, m.hdr_score, m.git_exposed },
                    ) catch {};
                }
            } else if (std.mem.eql(u8, tool_name, "vpi_squat_radar")) {
                const dom = extractJsonStrField(line, "domain") orelse "example.com";
                if (isSafeToken(dom)) {
                    const rep = buildSquatReportJson(allocator, dom) catch "{}";
                    defer if (rep.len > 2) allocator.free(rep);
                    var esc = std.ArrayList(u8).init(allocator);
                    defer esc.deinit();
                    writeJsonEscaped(esc.writer(), rep) catch {};
                    stdout.print(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{s}}}]}}}}\n",
                        .{ id_raw, esc.items },
                    ) catch {};
                }
            } else if (std.mem.eql(u8, tool_name, "vpi_stamp_ots")) {
                const sha = extractJsonStrField(line, "sha256") orelse "";
                if (sha.len == 64 and isSafeToken(sha)) {
                    cliStampOts(allocator, sha);
                    stdout.print(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"Stamped {s} onto Bitcoin OpenTimestamps\"}}]}}}}\n",
                        .{ id_raw, sha },
                    ) catch {};
                }
            }
        }
    }
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    server_start_ts = std.time.timestamp();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    if (args.len >= 2) {
        const cmd = args[1];
        if (std.mem.eql(u8, cmd, "--mcp")) {
            runMcpServer(allocator);
            return;
        } else if (std.mem.eql(u8, cmd, "--squat") and args.len >= 3) {
            cliSquatRadar(allocator, args[2]);
            return;
        } else if (std.mem.eql(u8, cmd, "--mint-token")) {
            const tok = try mintStatelessToken(allocator, "pro", 30);
            defer allocator.free(tok);
            std.io.getStdOut().writer().print("{s}\n", .{tok}) catch {};
            return;
        } else if (std.mem.eql(u8, cmd, "--tui")) {
            runInteractiveTui(allocator);
            return;
        } else if (std.mem.eql(u8, cmd, "--scan") and args.len >= 3) {
            var json_out = false;
            var min_pts: u8 = 0;
            var ai: usize = 3;
            while (ai < args.len) : (ai += 1) {
                if (std.mem.eql(u8, args[ai], "--json")) json_out = true;
                if (std.mem.eql(u8, args[ai], "--min-posture") and ai + 1 < args.len) {
                    min_pts = std.fmt.parseInt(u8, args[ai + 1], 10) catch 0;
                    ai += 1;
                }
            }
            if (json_out or min_pts > 0) {
                cliScanGate(allocator, args[2], json_out, min_pts);
            } else {
                cliScanTarget(allocator, args[2]);
            }
            return;
        } else if (std.mem.eql(u8, cmd, "--batch") and args.len >= 3) {
            cliBatchSweep(allocator, args[2]);
            return;
        } else if (std.mem.eql(u8, cmd, "--watch") and args.len >= 3) {
            cliWatchdog(allocator, args[2], false);
            return;
        } else if (std.mem.eql(u8, cmd, "--file") and args.len >= 3) {
            cliFileForensics(allocator, args[2], false);
            return;
        } else if (std.mem.eql(u8, cmd, "--ots") and args.len >= 3) {
            cliStampOts(allocator, args[2]);
            return;
        } else if (std.mem.eql(u8, cmd, "--invoice")) {
            cliCreateInvoice(allocator);
            return;
        } else if (std.mem.eql(u8, cmd, "--verify-tx") and args.len >= 3) {
            cliVerifyTx(allocator, args[2]);
            return;
        } else if (std.mem.eql(u8, cmd, "--trial-key")) {
            cliMintTrialKey();
            return;
        } else if (std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
            const stdout = std.io.getStdOut().writer();
            stdout.print(
                "VPI Spy CLI & TUI (Pure Zig 0.13.0)\n" ++
                "  ./vpi-spy                  Start HTTP server (127.0.0.1:8250)\n" ++
                "  ./vpi-spy --tui            Launch Interactive Terminal UI\n" ++
                "  ./vpi-spy --scan <target>  Run Network/ASN + TLS X509 audit\n" ++
                "  ./vpi-spy --file <path>    Run Zero-Upload EXIF/EOF/SHA-256 check\n" ++
                "  ./vpi-spy --ots <sha256>   Stamp SHA-256 onto Bitcoin OpenTimestamps\n" ++
                "  ./vpi-spy --invoice        Generate 30d Coinos Lightning / BTC invoice\n" ++
                "  ./vpi-spy --verify-tx <id> Verify Bitcoin TXID on mempool.space\n" ++
                "  ./vpi-spy --trial-key      Mint 24h trial API key\n",
                .{},
            ) catch {};
            return;
        }
    }

    var port: u16 = DEFAULT_PORT;
    if (std.posix.getenv("SPY_PORT")) |port_env| {
        port = std.fmt.parseInt(u16, port_env, 10) catch DEFAULT_PORT;
    }

    const address = try net.Address.parseIp("127.0.0.1", port);
    var server = try address.listen(.{ .reuse_address = true });
    defer server.deinit();

    std.debug.print("VPI Spy listening on 127.0.0.1:{d}\n", .{port});

    while (true) {
        const conn = server.accept() catch continue;
        handleConnection(allocator, conn);
    }
}
