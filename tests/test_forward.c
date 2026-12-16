// Tests for the journal forwarder (forward.c) and the forwarder helpers in
// notify.c: header parsing, delivery classification, backoff, the resume
// rule, the cursor file, entry parsing and the forwarded JSON.

#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cmocka.h>

#include "config.h"
#include "forward.h"
#include "notify.h"

#define STREAM "0123456789abcdef0123456789abcdef"
#define EVID   "fedcba9876543210fedcba9876543210-00000000000000a1"

// --- Fake journal entry ---

typedef struct {
    const char *const *kv; // NULL-terminated "FIELD", "value" pairs
} fake_entry_t;

static int fake_get(void *ctx, const char *field, char *buf, size_t size) {
    const fake_entry_t *e = ctx;
    for (size_t i = 0; e->kv[i]; i += 2) {
        if (strcmp(e->kv[i], field) == 0) {
            size_t n = strlen(e->kv[i + 1]);
            if (n >= size)
                return -1;
            memcpy(buf, e->kv[i + 1], n + 1);
            return 0;
        }
    }
    return -1;
}

static ps_fwd_kind_t parse(const char *const *kv, ps_fwd_entry_t *out) {
    fake_entry_t e = {kv};
    return ps_forward_parse_entry(fake_get, &e, out);
}

// --- ps_parse_http_headers ---

static void test_headers_simple_200(void **state) {
    (void)state;
    const char h[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    ps_http_result_t r = {0};
    ps_parse_http_headers(h, sizeof(h) - 1, &r);
    assert_int_equal(r.http_status, 200);
    assert_int_equal(r.retry_after_sec, -1);
}

static void test_headers_last_response_wins(void **state) {
    (void)state;
    const char h[] = "HTTP/1.1 100 Continue\r\n\r\n"
                     "HTTP/1.1 503 Service Unavailable\r\n"
                     "retry-after: 30\r\n\r\n";
    ps_http_result_t r = {0};
    ps_parse_http_headers(h, sizeof(h) - 1, &r);
    assert_int_equal(r.http_status, 503);
    assert_int_equal(r.retry_after_sec, 30);
}

static void test_headers_retry_after_reset_by_new_response(void **state) {
    (void)state;
    const char h[] = "HTTP/1.1 429 Too Many\r\nRetry-After: 5\r\n\r\n"
                     "HTTP/2 200\r\n\r\n";
    ps_http_result_t r = {0};
    ps_parse_http_headers(h, sizeof(h) - 1, &r);
    assert_int_equal(r.http_status, 200);
    assert_int_equal(r.retry_after_sec, -1);
}

static void test_headers_retry_after_date_ignored(void **state) {
    (void)state;
    const char h[] = "HTTP/2 429\nRetry-After: Wed, 21 Oct 2026 07:28:00 GMT\n";
    ps_http_result_t r = {0};
    ps_parse_http_headers(h, sizeof(h) - 1, &r);
    assert_int_equal(r.http_status, 429);
    assert_int_equal(r.retry_after_sec, -1);
}

static void test_headers_retry_after_mixed_ignored(void **state) {
    (void)state;
    const char h[] = "HTTP/1.1 503 x\r\nRetry-After: 12abc\r\n";
    ps_http_result_t r = {0};
    ps_parse_http_headers(h, sizeof(h) - 1, &r);
    assert_int_equal(r.retry_after_sec, -1);
}

static void test_headers_retry_after_too_long(void **state) {
    (void)state;
    const char h[] = "HTTP/1.1 503 x\r\nRetry-After: 99999999999\r\n";
    ps_http_result_t r = {0};
    ps_parse_http_headers(h, sizeof(h) - 1, &r);
    assert_int_equal(r.retry_after_sec, -1);
}

static void test_headers_bad_status(void **state) {
    (void)state;
    const char *bad[] = {"HTTP/1.1 2000 OK\r\n", "HTTP/1.1 abc\r\n",
                         "HTTP/1.1\r\n",         "HTTP/1.1 099 x\r\n",
                         "HTTP/1.1 600 x\r\n",   "HTTP/1.1 0200 OK\r\n",
                         "HTTP/1.1 2001\r\n"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ps_http_result_t r = {0};
        ps_parse_http_headers(bad[i], strlen(bad[i]), &r);
        assert_int_equal(r.http_status, 0);
    }
}

static void test_headers_status_at_end_of_buffer(void **state) {
    (void)state;
    // No reason phrase and no line end: the status ends the buffer.
    const char h[] = "HTTP/2 204";
    ps_http_result_t r = {0};
    ps_parse_http_headers(h, sizeof(h) - 1, &r);
    assert_int_equal(r.http_status, 204);
}

static void test_headers_empty(void **state) {
    (void)state;
    ps_http_result_t r = {.http_status = 7, .retry_after_sec = 7};
    ps_parse_http_headers("", 0, &r);
    assert_int_equal(r.http_status, 0);
    assert_int_equal(r.retry_after_sec, -1);
}

// --- ps_classify_delivery ---

static ps_delivery_t classify(int curl_exit, int status) {
    ps_http_result_t r = {
        .curl_exit = curl_exit, .http_status = status, .retry_after_sec = -1};
    return ps_classify_delivery(&r);
}

static void test_classify(void **state) {
    (void)state;
    assert_int_equal(classify(0, 200), PS_DELIVERY_OK);
    assert_int_equal(classify(0, 204), PS_DELIVERY_OK);
    assert_int_equal(classify(0, 299), PS_DELIVERY_OK);

    assert_int_equal(classify(0, 400), PS_DELIVERY_REJECTED);
    assert_int_equal(classify(0, 413), PS_DELIVERY_REJECTED);
    assert_int_equal(classify(0, 415), PS_DELIVERY_REJECTED);
    assert_int_equal(classify(0, 422), PS_DELIVERY_REJECTED);

    // Not the payload's fault: retry.
    assert_int_equal(classify(0, 401), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 403), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 404), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 408), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 429), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 500), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 503), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 301), PS_DELIVERY_RETRY);
    assert_int_equal(classify(0, 0), PS_DELIVERY_RETRY);

    // curl failed (timeout, DNS, TLS, killed, not started): retry, even
    // after a 2xx status line.
    assert_int_equal(classify(28, 200), PS_DELIVERY_RETRY);
    assert_int_equal(classify(7, 0), PS_DELIVERY_RETRY);
    assert_int_equal(classify(128, 0), PS_DELIVERY_RETRY);
    assert_int_equal(classify(-1, 0), PS_DELIVERY_RETRY);
}

// --- ps_forward_backoff_sec ---

static void test_backoff_doubles_to_cap(void **state) {
    (void)state;
    assert_int_equal(ps_forward_backoff_sec(0, -1, 0), 1);
    assert_int_equal(ps_forward_backoff_sec(1, -1, 0), 2);
    assert_int_equal(ps_forward_backoff_sec(3, -1, 0), 8);
    assert_int_equal(ps_forward_backoff_sec(8, -1, 0), 256);
    assert_int_equal(ps_forward_backoff_sec(9, -1, 0), 300);
    assert_int_equal(ps_forward_backoff_sec(64, -1, 0), 300);
    assert_int_equal(ps_forward_backoff_sec(UINT32_MAX, -1, 0), 300);
}

static void test_backoff_jitter_bounded(void **state) {
    (void)state;
    for (uint32_t j = 0; j < 1000; j += 7) {
        unsigned d = ps_forward_backoff_sec(4, -1, j);
        assert_true(d >= 16 && d <= 20);
        d = ps_forward_backoff_sec(20, -1, j * 104729U);
        assert_true(d <= PS_FORWARD_BACKOFF_CAP_SEC);
    }
}

static void test_backoff_retry_after(void **state) {
    (void)state;
    assert_int_equal(ps_forward_backoff_sec(0, 30, 0), 30);
    // Never shorter than the backoff.
    assert_int_equal(ps_forward_backoff_sec(5, 2, 0), 32);
    assert_int_equal(ps_forward_backoff_sec(0, 0, 0), 1);
    assert_int_equal(ps_forward_backoff_sec(0, 1000000, 0),
                     PS_FORWARD_RETRY_AFTER_CAP_SEC);
}

// --- ps_forward_already_sent ---

static void test_already_sent(void **state) {
    (void)state;
    ps_cursor_info_t saved = {0};
    saved.boot_id.bytes[0] = 1;
    saved.monotonic = 5000;
    saved.realtime = 1000000;
    sd_id128_t same = saved.boot_id;
    sd_id128_t other = {{0}};
    other.bytes[0] = 2;

    assert_true(ps_forward_already_sent(&saved, same, 4999, 9999999));
    assert_true(ps_forward_already_sent(&saved, same, 5000, 9999999));
    assert_false(ps_forward_already_sent(&saved, same, 5001, 0));
    assert_true(ps_forward_already_sent(&saved, other, 999999999, 1000000));
    assert_false(ps_forward_already_sent(&saved, other, 0, 1000001));
}

// --- Cursor file ---

static char tmpdir[64];
static int dirfd_ = -1;

static int setup_dir(void **state) {
    (void)state;
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/ps-fwd-XXXXXX");
    if (!mkdtemp(tmpdir))
        return -1;
    dirfd_ = open(tmpdir, O_RDONLY | O_DIRECTORY);
    return dirfd_ < 0 ? -1 : 0;
}

static int teardown_dir(void **state) {
    (void)state;
    const char *names[] = {PS_FORWARD_CURSOR_FILE,
                           PS_FORWARD_CURSOR_FILE ".tmp", "target"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        unlinkat(dirfd_, names[i], 0);
    close(dirfd_);
    rmdir(tmpdir);
    return 0;
}

static void write_file(const char *name, const char *content) {
    int fd = openat(dirfd_, name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert_true(fd >= 0);
    assert_int_equal(write(fd, content, strlen(content)),
                     (ssize_t)strlen(content));
    close(fd);
}

static void test_cursor_missing(void **state) {
    (void)state;
    char buf[256];
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), -ENOENT);
}

static void test_cursor_round_trip(void **state) {
    (void)state;
    const char *c = "s=0123;i=1a;b=abcd;m=10;t=20;x=ff";
    assert_int_equal(ps_forward_cursor_save(dirfd_, c), 0);
    char buf[256];
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), 0);
    assert_string_equal(buf, c);

    // Owner-only, and no temporary file left behind.
    struct stat st;
    assert_int_equal(fstatat(dirfd_, PS_FORWARD_CURSOR_FILE, &st, 0), 0);
    assert_int_equal(st.st_mode & 0777, 0600);
    assert_int_equal(fstatat(dirfd_, PS_FORWARD_CURSOR_FILE ".tmp", &st, 0),
                     -1);

    // A second save replaces the first.
    assert_int_equal(ps_forward_cursor_save(dirfd_, "s=1;i=2"), 0);
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), 0);
    assert_string_equal(buf, "s=1;i=2");
}

static void test_cursor_rejects_bad_content(void **state) {
    (void)state;
    char buf[256];
    write_file(PS_FORWARD_CURSOR_FILE, "");
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), -EINVAL);
    write_file(PS_FORWARD_CURSOR_FILE, "s=1 i=2\n");
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), -EINVAL);
    write_file(PS_FORWARD_CURSOR_FILE, "s=1;\x01i=2");
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), -EINVAL);
    write_file(PS_FORWARD_CURSOR_FILE, "\n");
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), -EINVAL);

    // Larger than the buffer.
    char big[300];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    write_file(PS_FORWARD_CURSOR_FILE, big);
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), -EINVAL);
}

static void test_cursor_refuses_symlinks(void **state) {
    (void)state;
    write_file("target", "s=1;i=2");
    unlinkat(dirfd_, PS_FORWARD_CURSOR_FILE, 0);
    assert_int_equal(symlinkat("target", dirfd_, PS_FORWARD_CURSOR_FILE), 0);
    char buf[256];
    assert_int_equal(ps_forward_cursor_load(dirfd_, buf, sizeof(buf)), -ELOOP);
    unlinkat(dirfd_, PS_FORWARD_CURSOR_FILE, 0);

    // A planted temporary-file symlink must not redirect the write.
    assert_int_equal(symlinkat("target", dirfd_, PS_FORWARD_CURSOR_FILE ".tmp"),
                     0);
    assert_int_equal(ps_forward_cursor_save(dirfd_, "s=9;i=9"), -ELOOP);
    char content[32] = "";
    int fd = openat(dirfd_, "target", O_RDONLY);
    assert_true(fd >= 0);
    assert_true(read(fd, content, sizeof(content) - 1) > 0);
    close(fd);
    assert_string_equal(content, "s=1;i=2");
}

static void test_cursor_save_rejects_empty_and_long(void **state) {
    (void)state;
    assert_int_equal(ps_forward_cursor_save(dirfd_, ""), -EINVAL);
    char big[600];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    assert_int_equal(ps_forward_cursor_save(dirfd_, big), -EINVAL);
}

// --- ps_forward_dir_appeared ---

static void test_dir_appeared(void **state) {
    (void)state;
    char dir[128];
    snprintf(dir, sizeof(dir), "%s/journal", tmpdir);
    int present = 0;

    // Missing: nothing appeared.
    assert_int_equal(ps_forward_dir_appeared(dir, &present), 0);
    assert_int_equal(present, 0);

    // Created: reported once.
    assert_int_equal(mkdir(dir, 0755), 0);
    assert_int_equal(ps_forward_dir_appeared(dir, &present), 1);
    assert_int_equal(present, 1);
    assert_int_equal(ps_forward_dir_appeared(dir, &present), 0);
    assert_int_equal(present, 1);

    // Present from the first check (the forwarder's start): never reported.
    int at_start = 0;
    (void)ps_forward_dir_appeared(dir, &at_start);
    assert_int_equal(ps_forward_dir_appeared(dir, &at_start), 0);

    // Removed, then created again: reported again.
    assert_int_equal(rmdir(dir), 0);
    assert_int_equal(ps_forward_dir_appeared(dir, &present), 0);
    assert_int_equal(present, 0);
    assert_int_equal(mkdir(dir, 0755), 0);
    assert_int_equal(ps_forward_dir_appeared(dir, &present), 1);
    assert_int_equal(rmdir(dir), 0);

    // A regular file of that name is not a journal directory.
    present = 0;
    int fd = open(dir, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert_true(fd >= 0);
    close(fd);
    assert_int_equal(ps_forward_dir_appeared(dir, &present), 0);
    assert_int_equal(present, 0);
    assert_int_equal(unlink(dir), 0);
}

// --- ps_forward_parse_entry ---

static void test_parse_login_failure(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "login_failure",
                        "EVENT_ID",
                        EVID,
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "41",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1774794181000000",
                        "HOST_HOSTNAME",
                        "web-01",
                        "USER_NAME",
                        "root",
                        "SOURCE_IP",
                        "203.0.113.7",
                        "SOURCE_PORT",
                        "52144",
                        "SERVICE_NAME",
                        "sshd",
                        "PROCESS_PID",
                        "1234",
                        "PROCESS_USER_ID",
                        "0",
                        "PAMSIGNAL_AUTH_METHOD",
                        "password",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    assert_int_equal(e.ev.type, PS_EVENT_LOGIN_FAILED);
    assert_string_equal(e.ev.event_id, EVID);
    assert_string_equal(e.stream, STREAM);
    assert_true(e.have_sequence);
    assert_int_equal(e.sequence, 41);
    assert_int_equal(e.ev.timestamp_usec, 1774794181000000ULL);
    assert_string_equal(e.ev.hostname, "web-01");
    assert_string_equal(e.ev.username, "root");
    assert_string_equal(e.ev.source_ip, "203.0.113.7");
    assert_int_equal(e.ev.port, 52144);
    assert_int_equal(e.ev.service, PS_SERVICE_SSHD);
    assert_int_equal(e.ev.pid, 1234);
    assert_int_equal(e.ev.auth_method, PS_AUTH_PASSWORD);
}

static void test_parse_session_with_actor(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "session_opened",
                        "EVENT_ID",
                        EVID,
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "2",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1",
                        "USER_NAME",
                        "root",
                        "PAMSIGNAL_ACTOR",
                        "alice",
                        "SERVICE_NAME",
                        "sudo",
                        "PROCESS_USER_ID",
                        "1000",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    assert_int_equal(e.ev.type, PS_EVENT_SESSION_OPEN);
    assert_string_equal(e.ev.actor, "alice");
    assert_int_equal(e.ev.service, PS_SERVICE_SUDO);
    assert_int_equal(e.ev.uid, 1000);
    assert_string_equal(e.ev.source_ip, "");
}

static void test_parse_brute_ip(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "brute_force_detected",
                        "EVENT_ID",
                        EVID "-bf",
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "9",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "5",
                        "USER_NAME",
                        "admin",
                        "SOURCE_IP",
                        "2001:db8::1",
                        "PAMSIGNAL_ATTEMPTS",
                        "5",
                        "PAMSIGNAL_WINDOW_SEC",
                        "60",
                        "PROCESS_PID",
                        "77",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_BRUTE_IP);
    assert_int_equal(e.attempts, 5);
    assert_int_equal(e.window_sec, 60);
    assert_string_equal(e.ev.source_ip, "2001:db8::1");
}

static void test_parse_brute_local(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "brute_force_detected",
                        "EVENT_ID",
                        EVID "-bf",
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "9",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "5",
                        "USER_NAME",
                        "alice",
                        "USER_TARGET_NAME",
                        "root",
                        "SERVICE_NAME",
                        "su",
                        "PAMSIGNAL_ATTEMPTS",
                        "3",
                        "PAMSIGNAL_WINDOW_SEC",
                        "60",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_BRUTE_LOCAL);
    assert_string_equal(e.ev.username, "alice");
    assert_string_equal(e.ev.target_username, "root");
    assert_int_equal(e.ev.service, PS_SERVICE_SU);
}

static void test_parse_brute_bad_ip_without_target_skipped(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "brute_force_detected",
                        "EVENT_ID",
                        EVID "-bf",
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "9",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "5",
                        "SOURCE_IP",
                        "1.2.3.4\",\"x\":\"",
                        "PAMSIGNAL_ATTEMPTS",
                        "3",
                        "PAMSIGNAL_WINDOW_SEC",
                        "60",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_SKIP);
}

static void test_parse_login_after_failures(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "login_after_failures",
                        "EVENT_ID",
                        EVID "-laf",
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "12",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "5",
                        "USER_NAME",
                        "deploy",
                        "SOURCE_IP",
                        "198.51.100.4",
                        "SOURCE_PORT",
                        "4000",
                        "SERVICE_NAME",
                        "sshd",
                        "PAMSIGNAL_AUTH_METHOD",
                        "publickey",
                        "PAMSIGNAL_FAILURES",
                        "4",
                        "PAMSIGNAL_WINDOW_SEC",
                        "300",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_AFTER_FAILURES);
    assert_int_equal(e.failures, 4);
    assert_int_equal(e.window_sec, 300);
    assert_int_equal(e.ev.auth_method, PS_AUTH_PUBLICKEY);
}

static void test_parse_fail2ban(void **state) {
    (void)state;
    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];
    const char *ban[] = {"EVENT_ACTION",
                         "ip_banned",
                         "EVENT_ID",
                         EVID,
                         "PAMSIGNAL_STREAM",
                         STREAM,
                         "EVENT_SEQUENCE",
                         "7",
                         "PAMSIGNAL_TIMESTAMP_USEC",
                         "1700000000000000",
                         "HOST_HOSTNAME",
                         "web-01",
                         "SOURCE_IP",
                         "2001:DB8::1",
                         "PAMSIGNAL_FAIL2BAN_JAIL",
                         "sshd",
                         "PAMSIGNAL_FAIL2BAN_FAILURES",
                         "5",
                         "PAMSIGNAL_FAIL2BAN_BANTIME_SEC",
                         "-1",
                         "PAMSIGNAL_FAIL2BAN_RESTORED",
                         "1",
                         NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(ban, &e), PS_FWD_FAIL2BAN);
    assert_int_equal(e.f2b.action, PS_F2B_BAN);
    assert_string_equal(e.f2b.ip, "2001:db8::1");
    assert_string_equal(e.f2b.jail, "sshd");
    assert_int_equal(e.f2b.failures, 5);
    assert_int_equal(e.f2b.bantime_sec, -1);
    assert_int_equal(e.f2b.restored, 1);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"action\":\"ip_banned\""));
    assert_non_null(strstr(buf, "\"source\":{\"ip\":\"2001:db8::1\"}"));
    assert_non_null(strstr(buf, "\"fail2ban\":{\"jail\":\"sshd\","
                                "\"failures\":5,\"bantime_sec\":-1,"
                                "\"restored\":true}"));
    assert_non_null(strstr(buf, "\"sequence\":7,"));

    // The daemon writes empty fields for what Fail2Ban did not report.
    const char *unknown[] = {"EVENT_ACTION",
                             "ip_banned",
                             "EVENT_ID",
                             EVID,
                             "PAMSIGNAL_STREAM",
                             STREAM,
                             "EVENT_SEQUENCE",
                             "8",
                             "PAMSIGNAL_TIMESTAMP_USEC",
                             "1700000000000000",
                             "SOURCE_IP",
                             "203.0.113.7",
                             "PAMSIGNAL_FAIL2BAN_JAIL",
                             "sshd",
                             "PAMSIGNAL_FAIL2BAN_FAILURES",
                             "",
                             "PAMSIGNAL_FAIL2BAN_BANTIME_SEC",
                             "",
                             "PAMSIGNAL_FAIL2BAN_RESTORED",
                             "0",
                             NULL};
    assert_int_equal(parse(unknown, &e), PS_FWD_FAIL2BAN);
    assert_int_equal(e.f2b.failures, -1);
    assert_int_equal(e.f2b.bantime_sec, PS_F2B_BANTIME_UNKNOWN);
    assert_int_equal(e.f2b.restored, 0);

    const char *unban[] = {"EVENT_ACTION",
                           "ip_unbanned",
                           "EVENT_ID",
                           EVID,
                           "PAMSIGNAL_STREAM",
                           STREAM,
                           "EVENT_SEQUENCE",
                           "9",
                           "PAMSIGNAL_TIMESTAMP_USEC",
                           "1700000000000000",
                           "SOURCE_IP",
                           "203.0.113.7",
                           "PAMSIGNAL_FAIL2BAN_JAIL",
                           "sshd",
                           NULL};
    assert_int_equal(parse(unban, &e), PS_FWD_FAIL2BAN);
    assert_int_equal(e.f2b.action, PS_F2B_UNBAN);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"action\":\"ip_unbanned\""));

    // A bad jail or IP is skipped.
    const char *bad_jail[] = {"EVENT_ACTION",
                              "ip_banned",
                              "EVENT_ID",
                              EVID,
                              "PAMSIGNAL_STREAM",
                              STREAM,
                              "EVENT_SEQUENCE",
                              "3",
                              "PAMSIGNAL_TIMESTAMP_USEC",
                              "5",
                              "SOURCE_IP",
                              "203.0.113.7",
                              "PAMSIGNAL_FAIL2BAN_JAIL",
                              "ss\"hd",
                              NULL};
    assert_int_equal(parse(bad_jail, &e), PS_FWD_SKIP);
    const char *no_ip[] = {"EVENT_ACTION",
                           "ip_unbanned",
                           "EVENT_ID",
                           EVID,
                           "PAMSIGNAL_STREAM",
                           STREAM,
                           "EVENT_SEQUENCE",
                           "3",
                           "PAMSIGNAL_TIMESTAMP_USEC",
                           "5",
                           "PAMSIGNAL_FAIL2BAN_JAIL",
                           "sshd",
                           NULL};
    assert_int_equal(parse(no_ip, &e), PS_FWD_SKIP);
}

static void test_parse_banned_login(void **state) {
    (void)state;
    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];
    const char *kv[] = {"EVENT_ACTION",
                        "login_from_banned_ip",
                        "EVENT_ID",
                        EVID "-ban",
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "13",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1700000000000000",
                        "USER_NAME",
                        "deploy",
                        "SOURCE_IP",
                        "198.51.100.4",
                        "SOURCE_PORT",
                        "4000",
                        "SERVICE_NAME",
                        "sshd",
                        "PAMSIGNAL_AUTH_METHOD",
                        "password",
                        "PAMSIGNAL_SSH_KEY_TYPE",
                        "",
                        "PAMSIGNAL_SSH_KEY_FINGERPRINT",
                        "",
                        "PAMSIGNAL_FAIL2BAN_JAIL",
                        "sshd",
                        "PAMSIGNAL_FAIL2BAN_BANNED_USEC",
                        "1699999000000000",
                        "PAMSIGNAL_FAIL2BAN_STILL_BANNED",
                        "0",
                        "PAMSIGNAL_FAIL2BAN_ENDED_USEC",
                        "1699999600000000",
                        "PAMSIGNAL_BANNED_IP_WINDOW_SEC",
                        "86400",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_BANNED_LOGIN);
    assert_string_equal(e.ban.jail, "sshd");
    assert_int_equal(e.ban.still_banned, 0);
    assert_true(e.ban.banned_usec == 1699999000000000ULL);
    assert_true(e.ban.ended_usec == 1699999600000000ULL);
    assert_int_equal(e.window_sec, 86400);
    assert_int_equal(e.ev.type, PS_EVENT_LOGIN_SUCCESS);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"action\":\"login_from_banned_ip\""));
    assert_non_null(strstr(buf, "\"severity\":9"));
    assert_non_null(strstr(buf, "\"still_banned\":false,"
                                "\"ended_at\":\"2023-11-14T22:06:40+0000\","
                                "\"window_sec\":86400}"));
    assert_null(strstr(buf, "\"ssh_key\""));
}

static void test_parse_banned_login_rejects(void **state) {
    (void)state;
    ps_fwd_entry_t e;
    // STILL_BANNED must be 0 or 1.
    const char *bad_still[] = {"EVENT_ACTION",
                               "login_from_banned_ip",
                               "EVENT_ID",
                               EVID "-ban",
                               "PAMSIGNAL_STREAM",
                               STREAM,
                               "EVENT_SEQUENCE",
                               "3",
                               "PAMSIGNAL_TIMESTAMP_USEC",
                               "5",
                               "SOURCE_IP",
                               "198.51.100.4",
                               "PAMSIGNAL_FAIL2BAN_JAIL",
                               "sshd",
                               "PAMSIGNAL_FAIL2BAN_STILL_BANNED",
                               "2",
                               "PAMSIGNAL_BANNED_IP_WINDOW_SEC",
                               "60",
                               NULL};
    assert_int_equal(parse(bad_still, &e), PS_FWD_SKIP);
    // The window is required.
    const char *no_window[] = {"EVENT_ACTION",
                               "login_from_banned_ip",
                               "EVENT_ID",
                               EVID "-ban",
                               "PAMSIGNAL_STREAM",
                               STREAM,
                               "EVENT_SEQUENCE",
                               "3",
                               "PAMSIGNAL_TIMESTAMP_USEC",
                               "5",
                               "SOURCE_IP",
                               "198.51.100.4",
                               "PAMSIGNAL_FAIL2BAN_JAIL",
                               "sshd",
                               "PAMSIGNAL_FAIL2BAN_STILL_BANNED",
                               "1",
                               NULL};
    assert_int_equal(parse(no_window, &e), PS_FWD_SKIP);
    // So is a source IP.
    const char *no_ip[] = {"EVENT_ACTION",
                           "login_from_banned_ip",
                           "EVENT_ID",
                           EVID "-ban",
                           "PAMSIGNAL_STREAM",
                           STREAM,
                           "EVENT_SEQUENCE",
                           "3",
                           "PAMSIGNAL_TIMESTAMP_USEC",
                           "5",
                           "PAMSIGNAL_FAIL2BAN_JAIL",
                           "sshd",
                           "PAMSIGNAL_FAIL2BAN_STILL_BANNED",
                           "1",
                           "PAMSIGNAL_BANNED_IP_WINDOW_SEC",
                           "60",
                           NULL};
    assert_int_equal(parse(no_ip, &e), PS_FWD_SKIP);
}

static void test_parse_heartbeat(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "heartbeat",
                        "EVENT_ID",
                        STREAM "-hb-0000000000000003",
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "5",
                        "HOST_HOSTNAME",
                        "web-01",
                        "PAMSIGNAL_LAST_SEQUENCE",
                        "40",
                        "PAMSIGNAL_HEARTBEAT_SEC",
                        "300",
                        "PAMSIGNAL_VERSION",
                        "0.9.0",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_HEARTBEAT);
    assert_false(e.have_sequence);
    assert_int_equal(e.last_sequence, 40);
    assert_int_equal(e.heartbeat_sec, 300);
    assert_string_equal(e.version, "0.9.0");
}

static void test_parse_skips_incomplete(void **state) {
    (void)state;
    ps_fwd_entry_t e;
    // No EVENT_ID.
    const char *a[] = {"EVENT_ACTION",
                       "login_failure",
                       "PAMSIGNAL_STREAM",
                       STREAM,
                       "EVENT_SEQUENCE",
                       "1",
                       "PAMSIGNAL_TIMESTAMP_USEC",
                       "1",
                       NULL};
    assert_int_equal(parse(a, &e), PS_FWD_SKIP);
    // Malformed EVENT_ID.
    const char *b[] = {"EVENT_ACTION",
                       "login_failure",
                       "EVENT_ID",
                       "a\"b",
                       "PAMSIGNAL_STREAM",
                       STREAM,
                       "EVENT_SEQUENCE",
                       "1",
                       "PAMSIGNAL_TIMESTAMP_USEC",
                       "1",
                       NULL};
    assert_int_equal(parse(b, &e), PS_FWD_SKIP);
    // Bad stream.
    const char *c[] = {"EVENT_ACTION",
                       "login_failure",
                       "EVENT_ID",
                       EVID,
                       "PAMSIGNAL_STREAM",
                       "xyz",
                       "EVENT_SEQUENCE",
                       "1",
                       "PAMSIGNAL_TIMESTAMP_USEC",
                       "1",
                       NULL};
    assert_int_equal(parse(c, &e), PS_FWD_SKIP);
    // No sequence on an event.
    const char *d[] = {"EVENT_ACTION",
                       "login_failure",
                       "EVENT_ID",
                       EVID,
                       "PAMSIGNAL_STREAM",
                       STREAM,
                       "PAMSIGNAL_TIMESTAMP_USEC",
                       "1",
                       NULL};
    assert_int_equal(parse(d, &e), PS_FWD_SKIP);
    // Negative sequence.
    const char *f[] = {"EVENT_ACTION",
                       "login_failure",
                       "EVENT_ID",
                       EVID,
                       "PAMSIGNAL_STREAM",
                       STREAM,
                       "EVENT_SEQUENCE",
                       "-1",
                       "PAMSIGNAL_TIMESTAMP_USEC",
                       "1",
                       NULL};
    assert_int_equal(parse(f, &e), PS_FWD_SKIP);
    // Unknown action.
    const char *g[] = {"EVENT_ACTION",
                       "something_else",
                       "EVENT_ID",
                       EVID,
                       "PAMSIGNAL_STREAM",
                       STREAM,
                       "EVENT_SEQUENCE",
                       "1",
                       "PAMSIGNAL_TIMESTAMP_USEC",
                       "1",
                       NULL};
    assert_int_equal(parse(g, &e), PS_FWD_SKIP);
    // A daemon log line without structured fields.
    const char *h[] = {"MESSAGE", "pamsignal: daemon started", NULL};
    assert_int_equal(parse(h, &e), PS_FWD_SKIP);
    // Heartbeat interval out of range.
    const char *k[] = {"EVENT_ACTION",
                       "heartbeat",
                       "EVENT_ID",
                       EVID,
                       "PAMSIGNAL_STREAM",
                       STREAM,
                       "PAMSIGNAL_TIMESTAMP_USEC",
                       "1",
                       "PAMSIGNAL_LAST_SEQUENCE",
                       "1",
                       "PAMSIGNAL_HEARTBEAT_SEC",
                       "86401",
                       NULL};
    assert_int_equal(parse(k, &e), PS_FWD_SKIP);
}

static void test_parse_invalid_source_ip_dropped(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "login_failure",
                        "EVENT_ID",
                        EVID,
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "1",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1",
                        "SOURCE_IP",
                        "1.2.3.4\"}",
                        "SOURCE_PORT",
                        "70000",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    assert_string_equal(e.ev.source_ip, "");
    assert_int_equal(e.ev.port, 0);
}

// --- ps_format_forward_json ---

static void test_json_event_has_sequence_and_stream(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "login_failure",
                        "EVENT_ID",
                        EVID,
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "41",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1774794181000000",
                        "HOST_HOSTNAME",
                        "web-01",
                        "USER_NAME",
                        "root",
                        "SOURCE_IP",
                        "203.0.113.7",
                        "SERVICE_NAME",
                        "sshd",
                        "PAMSIGNAL_AUTH_METHOD",
                        "password",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"event\":{\"sequence\":41,\"id\":\"" EVID
                                "\",\"action\":\"login_failure\""));
    assert_non_null(strstr(buf, "\"pamsignal\":{\"stream\":\"" STREAM
                                "\",\"event_type\":\"LOGIN_FAILED\""));
    assert_non_null(strstr(buf, "\"source\":{\"ip\":\"203.0.113.7\""));
    assert_int_equal(buf[strlen(buf) - 1], '}');
}

#define FWD_FP "SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk"

// A public key login keeps its key on the way through the journal; a key
// field without its partner is dropped.
static void test_json_ssh_key(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "login_success",
                        "EVENT_ID",
                        EVID,
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "42",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1774794181000000",
                        "USER_NAME",
                        "alice",
                        "SOURCE_IP",
                        "203.0.113.7",
                        "SERVICE_NAME",
                        "sshd",
                        "PAMSIGNAL_AUTH_METHOD",
                        "publickey",
                        "PAMSIGNAL_SSH_KEY_TYPE",
                        "ED25519",
                        "PAMSIGNAL_SSH_KEY_FINGERPRINT",
                        FWD_FP,
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    assert_string_equal(e.ev.ssh_key_type, "ED25519");
    assert_string_equal(e.ev.ssh_key_fingerprint, FWD_FP);

    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"auth_method\":\"publickey\","
                                "\"ssh_key\":{\"type\":\"ED25519\","
                                "\"fingerprint\":\"" FWD_FP "\"}}"));

    // Without the type (an empty value, as the daemon writes for logins
    // without a key) the fingerprint is not sent either.
    kv[19] = "";
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    assert_string_equal(e.ev.ssh_key_fingerprint, "");
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "ssh_key"));

    kv[19] = "ED25519";
    kv[21] = "";
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    assert_string_equal(e.ev.ssh_key_type, "");

    // A value the daemon's parser would not have kept is dropped too.
    kv[21] = "SHA256:abc\"},\"x\":\"y";
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    assert_string_equal(e.ev.ssh_key_fingerprint, "");
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "ssh_key"));
}

static void test_sudo_entry(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "sudo_command",
                        "EVENT_ID",
                        EVID,
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "7",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1774794181000000",
                        "HOST_HOSTNAME",
                        "web1",
                        "USER_NAME",
                        "alice",
                        "USER_TARGET_NAME",
                        "root",
                        "PROCESS_PID",
                        "4242",
                        "PROCESS_USER_ID",
                        "1000",
                        "PROCESS_EXECUTABLE",
                        "/usr/bin/apt",
                        "PAMSIGNAL_SUDO_DETAIL",
                        "redacted",
                        "PAMSIGNAL_SUDO_TTY",
                        "pts/0",
                        "PAMSIGNAL_SUDO_ARGS",
                        "install nginx",
                        "PAMSIGNAL_SUDO_CWD",
                        "/home/alice",
                        "PAMSIGNAL_SUDO_ENV",
                        "",
                        "PAMSIGNAL_SUDO_TRUNCATED",
                        "0",
                        "PAMSIGNAL_SUDO_REASON",
                        "",
                        "PAMSIGNAL_SECRET_RULES",
                        "",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_SUDO);
    assert_int_equal(e.sudo_kind, PS_SUDO_EV_COMMAND);
    assert_string_equal(e.sudo.actor, "alice");
    assert_string_equal(e.sudo.target, "root");
    assert_int_equal(e.sudo.pid, 4242);
    assert_int_equal(e.sudo.uid, 1000);
    assert_string_equal(e.sudo.args, "install nginx");

    ps_config_t cfg;
    ps_config_defaults(&cfg);
    cfg.sudo_command_detail = PS_SUDO_DETAIL_REDACTED;
    char buf[PS_SUDO_JSON_MAX];
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"event\":{\"sequence\":7,\"id\":\"" EVID
                                "\",\"action\":\"sudo_command\""));
    assert_non_null(strstr(buf, "\"pamsignal\":{\"stream\":\"" STREAM
                                "\",\"event_type\":\"SUDO_COMMAND\""));
    assert_non_null(strstr(buf,
                           "\"command_line\":\"/usr/bin/apt install "
                           "nginx\",\"working_directory\":\"/home/alice\""));
    assert_null(strstr(buf, "\"env\""));

    // The entry was written at a higher level than the config now allows:
    // the current level wins.
    cfg.sudo_command_detail = PS_SUDO_DETAIL_PROGRAM;
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "install"));
    assert_null(strstr(buf, "/home/alice"));
    assert_non_null(strstr(buf, "\"detail\":\"program\""));
    kv[23] = "full";
    kv[27] = "--password=hunter2 x";
    assert_int_equal(parse(kv, &e), PS_FWD_SUDO);
    cfg.sudo_command_detail = PS_SUDO_DETAIL_REDACTED;
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "hunter2"));
    assert_non_null(strstr(buf, "--password=[REDACTED] x"));
    assert_non_null(strstr(buf, "\"detail\":\"redacted\""));
    kv[27] = "install nginx";

    // At program detail the arguments are dropped even if the entry has
    // them.
    kv[23] = "program";
    assert_int_equal(parse(kv, &e), PS_FWD_SUDO);
    assert_string_equal(e.sudo.args, "");
    assert_string_equal(e.sudo.cwd, "");
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "install"));
    assert_null(strstr(buf, "command_line"));
    assert_non_null(strstr(buf, "\"executable\":\"/usr/bin/apt\""));

    // An unknown level counts as program.
    kv[23] = "everything";
    assert_int_equal(parse(kv, &e), PS_FWD_SUDO);
    assert_int_equal(e.sudo.detail, PS_SUDO_DETAIL_PROGRAM);
    assert_string_equal(e.sudo.args, "");

    // A secret event needs its rules; unknown rule names are ignored.
    kv[1] = "secret_on_command_line";
    kv[37] = "bogus";
    assert_int_equal(parse(kv, &e), PS_FWD_SKIP);
    kv[37] = "secret_option,bogus,known_token";
    assert_int_equal(parse(kv, &e), PS_FWD_SUDO);
    assert_int_equal(e.sudo.secret_rules,
                     PS_SECRET_OPTION | PS_SECRET_KNOWN_TOKEN);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(
        strstr(buf, "\"secret_rules\":[\"secret_option\",\"known_token\"]"));

    // A denial carries its reason.
    kv[1] = "sudo_denied";
    kv[35] = "not_in_sudoers";
    kv[37] = "";
    assert_int_equal(parse(kv, &e), PS_FWD_SUDO);
    assert_int_equal(e.sudo.reason, PS_SUDO_REASON_NOT_IN_SUDOERS);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"reason\":\"not_in_sudoers\""));
    assert_non_null(strstr(buf, "\"outcome\":\"failure\""));

    // No actor: skipped.
    kv[13] = "";
    assert_int_equal(parse(kv, &e), PS_FWD_SKIP);
}

static void test_json_each_kind_renders(void **state) {
    (void)state;
    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];
    ps_fwd_entry_t e;

    const char *brute[] = {"EVENT_ACTION",
                           "brute_force_detected",
                           "EVENT_ID",
                           EVID "-bf",
                           "PAMSIGNAL_STREAM",
                           STREAM,
                           "EVENT_SEQUENCE",
                           "9",
                           "PAMSIGNAL_TIMESTAMP_USEC",
                           "5",
                           "USER_NAME",
                           "alice",
                           "USER_TARGET_NAME",
                           "root",
                           "SERVICE_NAME",
                           "sudo",
                           "PAMSIGNAL_ATTEMPTS",
                           "3",
                           "PAMSIGNAL_WINDOW_SEC",
                           "60",
                           NULL};
    assert_int_equal(parse(brute, &e), PS_FWD_BRUTE_LOCAL);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"target\":{\"name\":\"root\"}"));
    assert_non_null(strstr(buf, "\"sequence\":9,"));

    const char *laf[] = {"EVENT_ACTION",
                         "login_after_failures",
                         "EVENT_ID",
                         EVID "-laf",
                         "PAMSIGNAL_STREAM",
                         STREAM,
                         "EVENT_SEQUENCE",
                         "12",
                         "PAMSIGNAL_TIMESTAMP_USEC",
                         "5",
                         "SOURCE_IP",
                         "198.51.100.4",
                         "PAMSIGNAL_FAILURES",
                         "4",
                         "PAMSIGNAL_WINDOW_SEC",
                         "300",
                         NULL};
    assert_int_equal(parse(laf, &e), PS_FWD_AFTER_FAILURES);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"action\":\"login_after_failures\""));
    assert_non_null(strstr(buf, "\"failures\":4"));
}

static void test_json_heartbeat_backlog(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "heartbeat",
                        "EVENT_ID",
                        STREAM "-hb-0000000000000003",
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "5",
                        "HOST_HOSTNAME",
                        "web-01",
                        "PAMSIGNAL_LAST_SEQUENCE",
                        "40",
                        "PAMSIGNAL_HEARTBEAT_SEC",
                        "300",
                        "PAMSIGNAL_VERSION",
                        "0.9.0",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_HEARTBEAT);
    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];

    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "\"forwarder\""));
    assert_null(strstr(buf, "\"sequence\":"));
    assert_non_null(strstr(buf, "\"version\":\"0.9.0\""));
    assert_non_null(strstr(buf, "\"last_sequence\":40"));

    e.have_backlog = 1;
    e.backlog = 17;
    e.oldest_age_sec = 42;
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(
        strstr(buf, "\"pamsignal\":{\"forwarder\":{\"backlog\":17,"
                    "\"oldest_age_sec\":42},\"event_type\":\"HEARTBEAT\""));
}

static void test_json_gap(void **state) {
    (void)state;
    ps_fwd_entry_t e;
    memset(&e, 0, sizeof(e));
    e.kind = PS_FWD_GAP;
    e.gap_reason = "cursor_vacuumed";
    e.gap_after_usec = 1774794181000000ULL;
    e.gap_until_usec = 1774794281000000ULL;
    e.ev.timestamp_usec = 1774794381000000ULL;
    snprintf(e.ev.hostname, sizeof(e.ev.hostname), "web-01");
    snprintf(e.ev.event_id, sizeof(e.ev.event_id),
             "gap-" STREAM "-00000000000000a1");
    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "\"id\":\"gap-" STREAM "-00000000000000a1\""));
    assert_non_null(strstr(buf, "\"action\":\"delivery_gap\""));
    assert_non_null(strstr(buf, "\"kind\":\"state\""));
    assert_non_null(strstr(buf, "\"reason\":\"cursor_vacuumed\""));
    assert_non_null(strstr(buf, "\"after\":\""));
    assert_non_null(strstr(buf, "\"until\":\""));
    assert_null(strstr(buf, "\"stream\""));

    // Unknown bounds are left out.
    e.gap_after_usec = 0;
    e.gap_until_usec = 0;
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "\"after\""));
    assert_null(strstr(buf, "\"until\""));
}

static void test_json_refuses_without_id_or_room(void **state) {
    (void)state;
    const char *kv[] = {"EVENT_ACTION",
                        "login_failure",
                        "EVENT_ID",
                        EVID,
                        "PAMSIGNAL_STREAM",
                        STREAM,
                        "EVENT_SEQUENCE",
                        "41",
                        "PAMSIGNAL_TIMESTAMP_USEC",
                        "1",
                        NULL};
    ps_fwd_entry_t e;
    assert_int_equal(parse(kv, &e), PS_FWD_EVENT);
    ps_config_t cfg;
    ps_config_defaults(&cfg);
    char buf[4096];

    // Too small for the body, then too small for the added fields.
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, 64), -1);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), 0);
    size_t need = strlen(buf) + 1;
    char *small = malloc(need - 1);
    assert_non_null(small);
    assert_int_equal(ps_format_forward_json(&cfg, &e, small, need - 1), -1);
    free(small);

    e.ev.event_id[0] = '\0';
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), -1);

    e.kind = PS_FWD_SKIP;
    snprintf(e.ev.event_id, sizeof(e.ev.event_id), "%s", EVID);
    assert_int_equal(ps_format_forward_json(&cfg, &e, buf, sizeof(buf)), -1);
}

// --- Rehearsal (--diagnose-forward) ---
//
// Journals with entries are replayed by tests/journal_lab/forward.sh; these
// cover the paths that need none. tmpdir is both the state directory and an
// empty journal directory.

#define BOOT_ID "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// Runs the rehearsal and returns its exit status; *report gets the output
// (free it).
static int diagnose(const char *state_dir, const char *boot, char **report) {
    size_t len = 0;
    FILE *out = open_memstream(report, &len);
    assert_non_null(out);
    ps_forward_diag_opts_t opts = {
        .journal_dir = tmpdir, .state_dir = state_dir, .boot_id = boot};
    int rc = ps_forward_diagnose(&opts, out);
    fclose(out);
    return rc;
}

static void test_diagnose_bad_boot_id(void **state) {
    (void)state;
    char *report = NULL;
    assert_int_equal(diagnose(tmpdir, "not-a-boot-id", &report), 1);
    free(report);
}

static void test_diagnose_missing_state_dir(void **state) {
    (void)state;
    char *report = NULL;
    assert_int_equal(diagnose("/nonexistent/pamsignal", BOOT_ID, &report), 1);
    free(report);
}

static void test_diagnose_state_dir_too_long(void **state) {
    (void)state;
    char longdir[1024];
    memset(longdir, 'a', sizeof(longdir) - 1);
    longdir[0] = '/';
    longdir[sizeof(longdir) - 1] = '\0';
    char *report = NULL;
    assert_int_equal(diagnose(longdir, BOOT_ID, &report), 1);
    free(report);
}

static void test_diagnose_first_start_empty_journal(void **state) {
    (void)state;
    char *report = NULL;
    assert_int_equal(diagnose(tmpdir, BOOT_ID, &report), 0);
    assert_non_null(strstr(report, "\ncursor: none\n"));
    assert_non_null(strstr(report, "\nstart: current_boot\n"));
    assert_non_null(strstr(report, "\ngap: none\n"));
    assert_non_null(strstr(report, "\nwould_send: 0 "));
    assert_null(strstr(report, "send.first"));
    assert_non_null(strstr(report, "\nverdict: CLEAN\n"));
    free(report);
}

static void test_diagnose_unreadable_cursor(void **state) {
    (void)state;
    write_file(PS_FORWARD_CURSOR_FILE, "not a cursor\n");
    char *report = NULL;
    assert_int_equal(diagnose(tmpdir, BOOT_ID, &report), 3);
    assert_non_null(strstr(report, "\ncursor: unreadable\n"));
    assert_non_null(strstr(report, "\ngap: cursor_unreadable "));
    assert_non_null(strstr(report, "\nverdict: GAP"));
    free(report);
}

static void test_diagnose_cursor_not_in_journal(void **state) {
    (void)state;
    // A well-formed cursor, but the (empty) journal holds no entry: nothing
    // is known to be lost, so there is no gap.
    write_file(PS_FORWARD_CURSOR_FILE,
               "s=0123456789abcdef0123456789abcdef;i=5;b=" BOOT_ID
               ";m=1;t=f4240;x=1\n");
    char *report = NULL;
    assert_int_equal(diagnose(tmpdir, BOOT_ID, &report), 0);
    assert_non_null(strstr(report, "\ncursor: ok\n"));
    assert_non_null(strstr(report, "\ncursor.saved: s=0123"));
    assert_non_null(strstr(report, "\nstart: walk_from_oldest\n"));
    assert_non_null(strstr(report, "\ngap: none\n"));
    free(report);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_headers_simple_200),
        cmocka_unit_test(test_headers_last_response_wins),
        cmocka_unit_test(test_headers_retry_after_reset_by_new_response),
        cmocka_unit_test(test_headers_retry_after_date_ignored),
        cmocka_unit_test(test_headers_retry_after_mixed_ignored),
        cmocka_unit_test(test_headers_retry_after_too_long),
        cmocka_unit_test(test_headers_bad_status),
        cmocka_unit_test(test_headers_status_at_end_of_buffer),
        cmocka_unit_test(test_headers_empty),
        cmocka_unit_test(test_classify),
        cmocka_unit_test(test_backoff_doubles_to_cap),
        cmocka_unit_test(test_backoff_jitter_bounded),
        cmocka_unit_test(test_backoff_retry_after),
        cmocka_unit_test(test_already_sent),
        cmocka_unit_test_setup_teardown(test_diagnose_bad_boot_id, setup_dir,
                                        teardown_dir),
        cmocka_unit_test_setup_teardown(test_diagnose_missing_state_dir,
                                        setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_diagnose_state_dir_too_long,
                                        setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_diagnose_first_start_empty_journal,
                                        setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_diagnose_unreadable_cursor,
                                        setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_diagnose_cursor_not_in_journal,
                                        setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_cursor_missing, setup_dir,
                                        teardown_dir),
        cmocka_unit_test_setup_teardown(test_cursor_round_trip, setup_dir,
                                        teardown_dir),
        cmocka_unit_test_setup_teardown(test_cursor_rejects_bad_content,
                                        setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_cursor_refuses_symlinks, setup_dir,
                                        teardown_dir),
        cmocka_unit_test_setup_teardown(test_cursor_save_rejects_empty_and_long,
                                        setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_dir_appeared, setup_dir,
                                        teardown_dir),
        cmocka_unit_test(test_parse_login_failure),
        cmocka_unit_test(test_parse_session_with_actor),
        cmocka_unit_test(test_parse_brute_ip),
        cmocka_unit_test(test_parse_brute_local),
        cmocka_unit_test(test_parse_brute_bad_ip_without_target_skipped),
        cmocka_unit_test(test_parse_login_after_failures),
        cmocka_unit_test(test_parse_fail2ban),
        cmocka_unit_test(test_parse_banned_login),
        cmocka_unit_test(test_parse_banned_login_rejects),
        cmocka_unit_test(test_parse_heartbeat),
        cmocka_unit_test(test_parse_skips_incomplete),
        cmocka_unit_test(test_parse_invalid_source_ip_dropped),
        cmocka_unit_test(test_json_event_has_sequence_and_stream),
        cmocka_unit_test(test_json_ssh_key),
        cmocka_unit_test(test_sudo_entry),
        cmocka_unit_test(test_json_each_kind_renders),
        cmocka_unit_test(test_json_heartbeat_backlog),
        cmocka_unit_test(test_json_gap),
        cmocka_unit_test(test_json_refuses_without_id_or_room),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
