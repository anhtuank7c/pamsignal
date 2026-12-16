// Tests for notify.c formatting functions.
//
// We #include the source file directly so the suite can call file-static
// helpers (format_event_json, format_brute_json, format_local_brute_json,
// json_escape) without exposing them in the public header. The matching
// meson target must NOT also link src/notify.c; that would yield duplicate
// symbols.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

// NOLINTNEXTLINE(bugprone-suspicious-include)
#include "../src/notify.c"

// --- Helpers ---

static void make_cfg_default(ps_config_t *cfg) {
    ps_config_defaults(cfg);
}

static void make_cfg_with_labels(ps_config_t *cfg, const char *provider,
                                 const char *service_name) {
    ps_config_defaults(cfg);
    if (provider)
        snprintf(cfg->provider, sizeof(cfg->provider), "%s", provider);
    if (service_name)
        snprintf(cfg->service_name, sizeof(cfg->service_name), "%s",
                 service_name);
}

static ps_pam_event_t make_login_failed(void) {
    ps_pam_event_t e;
    memset(&e, 0, sizeof(e));
    e.type = PS_EVENT_LOGIN_FAILED;
    e.auth_method = PS_AUTH_PASSWORD;
    e.service = PS_SERVICE_SSHD;
    strncpy(e.username, "alice", sizeof(e.username) - 1);
    strncpy(e.source_ip, "192.0.2.1", sizeof(e.source_ip) - 1);
    e.port = 22;
    e.pid = 1234;
    e.uid = 1000;
    strncpy(e.hostname, "webserver01", sizeof(e.hostname) - 1);
    e.timestamp_usec = 1700000000000000ULL;
    return e;
}

static ps_pam_event_t make_login_success(void) {
    ps_pam_event_t e = make_login_failed();
    e.type = PS_EVENT_LOGIN_SUCCESS;
    e.auth_method = PS_AUTH_PUBLICKEY;
    return e;
}

static ps_pam_event_t make_session_open(void) {
    ps_pam_event_t e;
    memset(&e, 0, sizeof(e));
    e.type = PS_EVENT_SESSION_OPEN;
    e.auth_method = PS_AUTH_PASSWORD;
    e.service = PS_SERVICE_SSHD;
    strncpy(e.username, "bob", sizeof(e.username) - 1);
    e.pid = 5678;
    e.uid = 1000;
    strncpy(e.hostname, "dbserver", sizeof(e.hostname) - 1);
    e.timestamp_usec = 1700000000000000ULL;
    return e;
}

// --- json_escape tests ---

static void test_json_escape_plain(void **state) {
    (void)state;
    char buf[64];
    json_escape("hello", buf, sizeof(buf));
    assert_string_equal(buf, "hello");
}

static void test_json_escape_quotes(void **state) {
    (void)state;
    char buf[64];
    json_escape("say \"hi\"", buf, sizeof(buf));
    assert_string_equal(buf, "say \\\"hi\\\"");
}

static void test_json_escape_backslash(void **state) {
    (void)state;
    char buf[64];
    json_escape("a\\b", buf, sizeof(buf));
    assert_string_equal(buf, "a\\\\b");
}

static void test_json_escape_control_chars(void **state) {
    (void)state;
    char buf[64];
    json_escape("\n\t\r", buf, sizeof(buf));
    assert_string_equal(buf, "\\n\\t\\r");
}

static void test_json_escape_low_control(void **state) {
    (void)state;
    char buf[64];
    // 0x01 should become \u0001
    json_escape("\x01", buf, sizeof(buf));
    assert_string_equal(buf, "\\u0001");
}

static void test_json_escape_empty(void **state) {
    (void)state;
    char buf[64];
    json_escape("", buf, sizeof(buf));
    assert_string_equal(buf, "");
}

static void test_json_escape_truncation(void **state) {
    (void)state;
    // Buffer too small: should not overflow and must null-terminate.
    // With dst_len=4, the loop condition (j + 6 < dst_len) is false from the
    // start for any character that might need 6-byte escape, so output is
    // empty (j stays at 0, dst[0] = '\0').
    char buf[4] = {0x7f, 0x7f, 0x7f, 0x7f};
    json_escape("abcdef", buf, sizeof(buf));
    // Must have a NUL within the buffer
    assert_non_null(memchr(buf, '\0', sizeof(buf)));
    assert_true(strlen(buf) < sizeof(buf));
    // No orphan backslash at truncation point
    size_t len = strlen(buf);
    if (len > 0)
        assert_int_not_equal(buf[len - 1], '\\');
}

// --- format_event_json tests ---

static void test_format_event_json_login_failed(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    // Verify key ECS fields
    assert_non_null(strstr(buf, "\"event\":{\"action\":\"login_failure\""));
    assert_non_null(strstr(buf, "\"kind\":\"event\""));
    assert_non_null(strstr(buf, "\"outcome\":\"failure\""));
    assert_non_null(strstr(buf, "\"host\":{\"hostname\":\"webserver01\"}"));
    assert_non_null(strstr(buf, "\"user\":{\"name\":\"alice\"}"));
    assert_non_null(
        strstr(buf, "\"source\":{\"ip\":\"192.0.2.1\",\"port\":22}"));
    assert_non_null(strstr(buf, "\"process\":{\"pid\":1234"));
    assert_non_null(strstr(buf, "\"auth_method\":\"password\""));
    assert_non_null(strstr(buf, "\"event_type\":\"LOGIN_FAILED\""));
    assert_non_null(strstr(buf, "\"service\":{\"name\":\"sshd\"}"));
    assert_non_null(strstr(buf, "\"category\":[\"authentication\"]"));
    // No labels when provider/service_name empty
    assert_null(strstr(buf, "\"labels\""));
}

static void test_format_event_json_login_success(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_success();

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"action\":\"login_success\""));
    assert_non_null(strstr(buf, "\"outcome\":\"success\""));
    assert_non_null(strstr(buf, "\"auth_method\":\"publickey\""));
}

#define TEST_FP "SHA256:Xh2V3x7Q8m0cJ9pQnTq3o4mY0c1x6l8aZr5KQyB2wGk"

static ps_pam_event_t make_login_with_key(void) {
    ps_pam_event_t e = make_login_success();
    snprintf(e.ssh_key_type, sizeof(e.ssh_key_type), "ED25519");
    snprintf(e.ssh_key_fingerprint, sizeof(e.ssh_key_fingerprint), "%s",
             TEST_FP);
    return e;
}

// The key goes in pamsignal.ssh_key, only when the login named one.
static void test_format_event_json_ssh_key(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_with_key();

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"auth_method\":\"publickey\","
                                "\"ssh_key\":{\"type\":\"ED25519\","
                                "\"fingerprint\":\"" TEST_FP "\"}}"));

    e = make_login_success();
    format_event_json(&cfg, &e, buf, sizeof(buf));
    assert_null(strstr(buf, "ssh_key"));
}

static void test_format_event_text_ssh_key(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_with_key();

    char buf[1024];
    format_event_text(&cfg, &e, buf, sizeof(buf));
    assert_non_null(
        strstr(buf, "auth=publickey key=" TEST_FP " key_type=ED25519 pid="));

    e = make_login_success();
    format_event_text(&cfg, &e, buf, sizeof(buf));
    assert_null(strstr(buf, "key="));
}

static void test_format_event_json_session_open(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_session_open();

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"action\":\"session_opened\""));
    assert_non_null(
        strstr(buf, "\"category\":[\"authentication\",\"session\"]"));
    assert_non_null(strstr(buf, "\"user\":{\"name\":\"bob\"}"));
    // Session events have no source.ip
    assert_null(strstr(buf, "\"source\""));
    // No actor parsed → no pamsignal.actor key.
    assert_null(strstr(buf, "\"actor\""));
}

static void test_format_event_json_session_actor(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_session_open();
    e.service = PS_SERVICE_SUDO;
    strncpy(e.username, "root", sizeof(e.username) - 1);
    strncpy(e.actor, "ad\"min", sizeof(e.actor) - 1);

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"user\":{\"name\":\"root\"}"));
    assert_non_null(strstr(buf, "\"pamsignal\":{\"event_type\":\"SESSION_"
                                "OPEN\",\"actor\":\"ad\\\"min\"}"));
}

static void test_format_event_json_with_provider(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", NULL);
    ps_pam_event_t e = make_login_failed();

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"labels\":{\"provider\":\"aws\"}"));
}

static void test_format_event_json_with_service_name(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, NULL, "prod-api");
    ps_pam_event_t e = make_login_failed();

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"labels\":{\"service_name\":\"prod-api\"}"));
}

static void test_format_event_json_with_both_labels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "gcp", "staging");
    ps_pam_event_t e = make_login_failed();

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(
        buf, "\"labels\":{\"provider\":\"gcp\",\"service_name\":\"staging\"}"));
}

static void test_format_event_json_special_chars_username(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();
    strncpy(e.username, "user\"evil", sizeof(e.username) - 1);

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    // Quote should be escaped in JSON
    assert_non_null(strstr(buf, "user\\\"evil"));
}

static void test_format_event_json_ipv6(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();
    strncpy(e.source_ip, "2001:db8::1", sizeof(e.source_ip) - 1);

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"ip\":\"2001:db8::1\""));
}

// --- event.id ---

static void test_format_event_json_event_id(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();
    snprintf(e.event_id, sizeof(e.event_id), "%s",
             "0102030405060708090a0b0c0d0e0f10-0000000000001f3b");

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));
    assert_non_null(
        strstr(buf, "\"event\":{\"id\":\"0102030405060708090a0b0c0d0e0f10-"
                    "0000000000001f3b\",\"action\":\"login_failure\""));
}

// Heartbeat JSON: event.kind state, the stream and last sequence, labels,
// and the ID first in the event object.
static void test_format_heartbeat_json(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    snprintf(cfg.provider, sizeof(cfg.provider), "%s", "aws");
    ps_heartbeat_t hb = {
        .event_id = "0123456789abcdef0123456789abcdef-hb-0000000000000002",
        .stream = "0123456789abcdef0123456789abcdef",
        .hostname = "web-\"01",
        .last_sequence = 42,
        .interval_sec = 300,
        .timestamp_usec = 1774794181000000ULL};

    char buf[2048];
    format_heartbeat_json(&cfg, &hb, buf, sizeof(buf));
    assert_non_null(
        strstr(buf, "\"event\":{\"id\":\"0123456789abcdef0123456789abcdef-hb-"
                    "0000000000000002\",\"action\":\"heartbeat\","
                    "\"category\":[\"process\"],\"kind\":\"state\""));
    assert_non_null(strstr(buf, "\"host\":{\"hostname\":\"web-\\\"01\"}"));
    assert_non_null(strstr(buf,
                           "\"stream\":\"0123456789abcdef0123456789abcdef\","
                           "\"last_sequence\":42,\"heartbeat_sec\":300}"));
    assert_non_null(strstr(buf, "\"version\":\"" PAMSIGNAL_VERSION "\""));
    assert_non_null(strstr(buf, "\"labels\":{\"provider\":\"aws\"}}"));
    assert_int_equal(buf[strlen(buf) - 1], '}');

    // An invalid ID is left out rather than sent changed.
    hb.event_id = "bad id";
    format_heartbeat_json(&cfg, &hb, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":{\"action\":\"heartbeat\""));
}

static void test_format_event_json_session_event_id(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_session_open();
    snprintf(e.event_id, sizeof(e.event_id), "%s", "abc-01");

    char buf[2048];
    format_event_json(&cfg, &e, buf, sizeof(buf));
    assert_non_null(strstr(
        buf, "\"event\":{\"id\":\"abc-01\",\"action\":\"session_opened\""));
}

static void test_format_detection_json_event_id(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_success();
    char buf[2048];

    format_brute_json(&cfg, "abc-01-bf", "10.0.0.1", 5, 300, "root", "h",
                      1700000000000000ULL, 1, buf, sizeof(buf));
    assert_non_null(strstr(
        buf,
        "\"event\":{\"id\":\"abc-01-bf\",\"action\":\"brute_force_detected\""));

    format_local_brute_json(&cfg, "abc-02-bf", PS_SERVICE_SUDO, "bob", "root",
                            5, 300, "h", 1700000000000000ULL, 1, buf,
                            sizeof(buf));
    assert_non_null(strstr(
        buf,
        "\"event\":{\"id\":\"abc-02-bf\",\"action\":\"brute_force_detected\""));

    format_login_after_failures_json(&cfg, "abc-03-laf", &e, 3, 300, buf,
                                     sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":{\"id\":\"abc-03-laf\",\"action\":"
                                "\"login_after_failures\""));

    // Empty and NULL IDs leave the object exactly as before.
    format_brute_json(&cfg, "", "10.0.0.1", 5, 300, "root", "h",
                      1700000000000000ULL, 1, buf, sizeof(buf));
    assert_null(strstr(buf, "\"id\""));
    assert_non_null(
        strstr(buf, "\"event\":{\"action\":\"brute_force_detected\""));
}

static void test_format_event_id_json_rejects_unexpected(void **state) {
    (void)state;
    char buf[PS_EVENT_ID_MAX + 8];

    format_event_id_json("0a1b-00ff-laf", buf, sizeof(buf));
    assert_string_equal(buf, "\"id\":\"0a1b-00ff-laf\",");

    // Characters no real ID contains: omitted, never escaped or altered.
    format_event_id_json("a\"b", buf, sizeof(buf));
    assert_string_equal(buf, "");
    format_event_id_json("a\\b", buf, sizeof(buf));
    assert_string_equal(buf, "");
    format_event_id_json("a b", buf, sizeof(buf));
    assert_string_equal(buf, "");
    format_event_id_json("a\xc3\xa9", buf, sizeof(buf));
    assert_string_equal(buf, "");
    format_event_id_json(NULL, buf, sizeof(buf));
    assert_string_equal(buf, "");

    // Longest accepted ID is PS_EVENT_ID_MAX - 1 characters.
    char id[PS_EVENT_ID_MAX + 1];
    memset(id, 'a', PS_EVENT_ID_MAX - 1);
    id[PS_EVENT_ID_MAX - 1] = '\0';
    format_event_id_json(id, buf, sizeof(buf));
    assert_int_equal(strlen(buf), PS_EVENT_ID_MAX - 1 + 8);
    id[PS_EVENT_ID_MAX - 1] = 'a';
    id[PS_EVENT_ID_MAX] = '\0';
    format_event_id_json(id, buf, sizeof(buf));
    assert_string_equal(buf, "");

    // Output buffer too small: omitted, not shortened.
    char small[12];
    format_event_id_json("0a1b-00ff", small, sizeof(small));
    assert_string_equal(small, "");
}

// --- format_brute_json tests ---

static void test_format_brute_json_basic(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);

    char buf[2048];
    format_brute_json(&cfg, NULL, "10.0.0.1", 5, 300, "root", "myhost",
                      1700000000000000ULL, 9999, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"action\":\"brute_force_detected\""));
    assert_non_null(strstr(buf, "\"kind\":\"alert\""));
    assert_non_null(strstr(buf, "\"severity\":8"));
    assert_non_null(strstr(buf, "\"host\":{\"hostname\":\"myhost\"}"));
    assert_non_null(strstr(buf, "\"user\":{\"name\":\"root\"}"));
    assert_non_null(strstr(buf, "\"source\":{\"ip\":\"10.0.0.1\"}"));
    assert_non_null(strstr(buf, "\"attempts\":5"));
    assert_non_null(strstr(buf, "\"window_sec\":300"));
    assert_non_null(strstr(buf, "\"pid\":9999"));
    assert_non_null(strstr(buf, "\"event_type\":\"BRUTE_FORCE_DETECTED\""));
    assert_non_null(strstr(
        buf, "\"category\":[\"authentication\",\"intrusion_detection\"]"));
}

static void test_format_brute_json_with_labels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "hetzner", "web-cluster");

    char buf[2048];
    format_brute_json(&cfg, NULL, "10.0.0.1", 10, 60, "admin", "srv1",
                      1700000000000000ULL, 42, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"labels\":{\"provider\":\"hetzner\","
                                "\"service_name\":\"web-cluster\"}"));
}

static void test_format_brute_json_ipv6(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);

    char buf[2048];
    format_brute_json(&cfg, NULL, "fe80::1", 3, 120, "user", "host",
                      1700000000000000ULL, 100, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"ip\":\"fe80::1\""));
}

// --- format_local_brute_json tests ---

static void test_format_local_brute_json_sudo(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);

    char buf[2048];
    format_local_brute_json(&cfg, NULL, PS_SERVICE_SUDO, "bob", "root", 5, 300,
                            "devbox", 1700000000000000ULL, 7777, buf,
                            sizeof(buf));

    assert_non_null(strstr(buf, "\"action\":\"brute_force_detected\""));
    assert_non_null(strstr(buf, "\"kind\":\"alert\""));
    assert_non_null(strstr(
        buf, "\"user\":{\"name\":\"bob\",\"target\":{\"name\":\"root\"}}"));
    assert_non_null(strstr(buf, "\"service\":{\"name\":\"sudo\"}"));
    assert_non_null(strstr(buf, "\"host\":{\"hostname\":\"devbox\"}"));
    assert_non_null(strstr(buf, "\"attempts\":5"));
    assert_non_null(strstr(buf, "\"window_sec\":300"));
    // No source.ip for local brute-force
    assert_null(strstr(buf, "\"source\""));
}

static void test_format_local_brute_json_su(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);

    char buf[2048];
    format_local_brute_json(&cfg, NULL, PS_SERVICE_SU, "carol", "admin", 3, 60,
                            "host2", 1700000000000000ULL, 8888, buf,
                            sizeof(buf));

    assert_non_null(strstr(buf, "\"service\":{\"name\":\"su\"}"));
    assert_non_null(strstr(
        buf, "\"user\":{\"name\":\"carol\",\"target\":{\"name\":\"admin\"}}"));
}

static void test_format_local_brute_json_with_labels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "do", "db-prod");

    char buf[2048];
    format_local_brute_json(&cfg, NULL, PS_SERVICE_SUDO, "eve", "root", 10, 600,
                            "dbhost", 1700000000000000ULL, 1111, buf,
                            sizeof(buf));

    assert_non_null(strstr(
        buf, "\"labels\":{\"provider\":\"do\",\"service_name\":\"db-prod\"}"));
}

// --- format_event_text tests ---

static void test_format_event_text_login_failed(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();

    char buf[1024];
    format_event_text(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "auth.login_failure"));
    assert_non_null(strstr(buf, "user=alice"));
    assert_non_null(strstr(buf, "src=192.0.2.1:22"));
    assert_non_null(strstr(buf, "host=webserver01"));
    assert_non_null(strstr(buf, "service=sshd"));
    assert_non_null(strstr(buf, "auth=password"));
    assert_non_null(strstr(buf, "pid=1234"));
}

static void test_format_event_text_session_open(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_session_open();

    char buf[1024];
    format_event_text(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "auth.session_opened"));
    assert_non_null(strstr(buf, "user=bob"));
    assert_non_null(strstr(buf, "host=dbserver"));
    // Session text should NOT have src= field
    assert_null(strstr(buf, "src="));
    assert_null(strstr(buf, "actor="));
}

static void test_format_event_text_session_actor(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_session_open();
    e.service = PS_SERVICE_SUDO;
    strncpy(e.username, "root", sizeof(e.username) - 1);
    strncpy(e.actor, "tuan", sizeof(e.actor) - 1);

    char buf[1024];
    format_event_text(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "user=root actor=tuan host=dbserver"));
}

static void test_format_event_text_with_context(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", "prod");
    ps_pam_event_t e = make_login_failed();

    char buf[1024];
    format_event_text(&cfg, &e, buf, sizeof(buf));

    assert_non_null(strstr(buf, "provider=aws"));
    assert_non_null(strstr(buf, "service_name=prod"));
}

// --- Public API smoke tests (no channels configured) ---

static void test_notify_event_no_channels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.alert_cooldown_sec = 0; // keep the file-static cooldown table empty
    ps_pam_event_t e = make_login_failed();
    ps_notify_event(&cfg, &e);
}

static void test_notify_brute_no_channels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_notify_brute_force(&cfg, NULL, "192.0.2.99", 5, 60, "alice", "host",
                          1700000000000000ULL, 12345);
}

// provider / service_name are operator-controlled 63-byte strings; when every
// byte needs escaping the labels fragment is ~294 bytes. Every JSON formatter
// must still emit a complete object rather than truncating mid-string.
static void test_format_json_labels_worst_case_not_truncated(void **state) {
    (void)state;
    char quotes[64];
    memset(quotes, '"', sizeof(quotes) - 1);
    quotes[sizeof(quotes) - 1] = '\0';

    // The longest event ID that is still sent, and a host name where every
    // byte needs escaping, on top of the labels.
    char id[PS_EVENT_ID_MAX];
    memset(id, 'a', sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';
    char host[256];
    memset(host, '"', sizeof(host) - 1);
    host[sizeof(host) - 1] = '\0';

    ps_config_t cfg;
    make_cfg_with_labels(&cfg, quotes, quotes);
    ps_pam_event_t e = make_login_success();
    snprintf(e.event_id, sizeof(e.event_id), "%s", id);
    snprintf(e.hostname, sizeof(e.hostname), "%s", host);
    // and the longest key the parser keeps
    memset(e.ssh_key_type, 'A', sizeof(e.ssh_key_type) - 1);
    e.ssh_key_type[sizeof(e.ssh_key_type) - 1] = '\0';
    memset(e.ssh_key_fingerprint, 'f', sizeof(e.ssh_key_fingerprint) - 1);
    e.ssh_key_fingerprint[sizeof(e.ssh_key_fingerprint) - 1] = '\0';
    char buf[2048];

    format_event_json(&cfg, &e, buf, sizeof(buf));
    assert_non_null(strstr(buf, e.ssh_key_fingerprint));
    assert_non_null(strstr(buf, "\\\"\"}}"));
    assert_non_null(strstr(buf, id));
    assert_int_equal(buf[strlen(buf) - 1], '}');

    format_brute_json(&cfg, id, "10.0.0.1", 5, 300, "root", host,
                      1700000000000000ULL, 1, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\\\"\"}}"));
    assert_non_null(strstr(buf, id));
    assert_int_equal(buf[strlen(buf) - 1], '}');

    format_local_brute_json(&cfg, id, PS_SERVICE_SUDO, "alice", "root", 5, 300,
                            host, 1700000000000000ULL, 1, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\\\"\"}}"));
    assert_non_null(strstr(buf, id));
    assert_int_equal(buf[strlen(buf) - 1], '}');

    format_login_after_failures_json(&cfg, id, &e, 3, 300, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\\\"\"}}"));
    assert_non_null(strstr(buf, id));
    assert_int_equal(buf[strlen(buf) - 1], '}');

    format_test_json(&cfg, "h", 1700000000000000ULL, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\\\"\"}}"));
}

// --- Pretty messages (message_style = pretty) ---

static void test_pretty_event_rows(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", "web-api");
    ps_pam_event_t e = make_login_success();

    ps_pretty_msg_t m;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "Login success");
    assert_string_equal(m.rows[0].label, "Host");
    assert_string_equal(m.rows[0].value, "webserver01");
    assert_string_equal(m.rows[1].label, "User");
    assert_string_equal(m.rows[1].value, "alice");
    assert_string_equal(m.rows[2].label, "Source");
    assert_string_equal(m.rows[2].value, "192.0.2.1:22");
    assert_string_equal(m.rows[3].label, "Auth");
    assert_string_equal(m.rows[3].value, "publickey (sshd)");
    assert_string_equal(m.rows[4].label, "PID");
    assert_string_equal(m.rows[5].label, "Time");
    assert_string_equal(m.rows[6].label, "Provider");
    assert_string_equal(m.rows[6].value, "aws");
    assert_string_equal(m.rows[7].label, "Service name");
    assert_int_equal(m.row_count, 8);
}

static void test_pretty_event_ssh_key_row(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", "web-api");
    ps_pam_event_t e = make_login_with_key();

    ps_pretty_msg_t m;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.rows[3].label, "Auth");
    assert_string_equal(m.rows[4].label, "Key");
    assert_string_equal(m.rows[4].value, "ED25519 " TEST_FP);
    assert_string_equal(m.rows[5].label, "PID");
    assert_int_equal(m.row_count, 9);
}

static void test_pretty_sudo_session_rows(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_session_open();
    e.service = PS_SERVICE_SUDO;
    strncpy(e.username, "root", sizeof(e.username) - 1);
    strncpy(e.actor, "tuan", sizeof(e.actor) - 1);

    ps_pretty_msg_t m;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.emoji, "\xF0\x9F\x94\x91");
    assert_string_equal(m.title, "Sudo to root");
    assert_string_equal(m.rows[0].label, "Host");
    assert_string_equal(m.rows[1].label, "By");
    assert_string_equal(m.rows[1].value, "tuan");
    assert_string_equal(m.rows[2].label, "Run as");
    assert_string_equal(m.rows[2].value, "root");
    assert_string_equal(m.rows[3].label, "PID");
    for (int i = 0; i < m.row_count; i++)
        assert_string_not_equal(m.rows[i].label, "Service");

    // No actor → no row.
    e.actor[0] = '\0';
    build_pretty_event(&cfg, &e, &m);
    for (int i = 0; i < m.row_count; i++)
        assert_string_not_equal(m.rows[i].label, "By");
    assert_string_equal(m.rows[1].label, "Run as");

    // Another target account keeps a neutral title.
    strncpy(e.username, "www-data", sizeof(e.username) - 1);
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "Sudo used");

    e.type = PS_EVENT_SESSION_CLOSE;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.emoji, "\xF0\x9F\x94\x92");
    assert_string_equal(m.title, "Sudo ended");
}

static void test_pretty_su_session_rows(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_session_open();
    e.service = PS_SERVICE_SU;
    strncpy(e.username, "root", sizeof(e.username) - 1);
    strncpy(e.actor, "deploy", sizeof(e.actor) - 1);

    ps_pretty_msg_t m;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.emoji, "\xF0\x9F\x94\x81");
    assert_string_equal(m.title, "Switched to root");
    assert_string_equal(m.rows[1].label, "From");
    assert_string_equal(m.rows[1].value, "deploy");
    assert_string_equal(m.rows[2].label, "Switched to");
    assert_string_equal(m.rows[2].value, "root");
    assert_string_equal(m.rows[3].label, "PID");

    strncpy(e.username, "bob", sizeof(e.username) - 1);
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "User switched");

    e.type = PS_EVENT_SESSION_CLOSE;
    e.actor[0] = '\0';
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "User switch ended");
    assert_string_equal(m.rows[1].label, "Switched to");
}

// Each service gets its own fixed headline. The headline is never built from
// journal text, so markup in a username cannot reach it.
static void test_pretty_session_titles_per_service(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pretty_msg_t m;

    ps_pam_event_t e = make_session_open(); // sshd
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.emoji, "\xF0\x9F\x94\x93");
    assert_string_equal(m.title, "Session opened");
    assert_string_equal(m.rows[1].label, "User");
    assert_string_equal(m.rows[2].label, "Service");
    e.type = PS_EVENT_SESSION_CLOSE;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "Session closed");

    e = make_session_open();
    e.service = PS_SERVICE_LOGIN;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "Console login");
    e.type = PS_EVENT_SESSION_CLOSE;
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "Console logout");

    e = make_session_open();
    e.service = PS_SERVICE_OTHER;
    strncpy(e.actor, "alice", sizeof(e.actor) - 1);
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "Session opened");
    assert_string_equal(m.rows[2].label, "Actor");

    e = make_session_open();
    e.service = PS_SERVICE_SUDO;
    snprintf(e.username, sizeof(e.username), "%s", "root\n*Sudo*");
    build_pretty_event(&cfg, &e, &m);
    assert_string_equal(m.title, "Sudo used");
}

// "2026-03-29T14:23:01+0000" is shown as "2026-03-29 14:23:01 +0000".
static void test_pretty_time_is_spaced(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pretty_msg_t m;
    build_pretty_test(&cfg, "h", 1700000000000000ULL, &m);
    const char *t = m.rows[1].value;
    assert_string_equal(m.rows[1].label, "Time");
    assert_int_equal(strlen(t), 25);
    assert_int_equal(t[10], ' ');
    assert_int_equal(t[19], ' ');
    assert_null(strchr(t, 'T'));
}

static void test_pretty_session_and_local_events_have_no_source(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pretty_msg_t m;

    ps_pam_event_t s = make_session_open();
    build_pretty_event(&cfg, &s, &m);
    assert_string_equal(m.title, "Session opened");
    for (int i = 0; i < m.row_count; i++)
        assert_string_not_equal(m.rows[i].label, "Source");

    // sudo failure with no rhost: no remote endpoint to show.
    ps_pam_event_t f = make_login_failed();
    f.service = PS_SERVICE_SUDO;
    f.source_ip[0] = '\0';
    build_pretty_event(&cfg, &f, &m);
    for (int i = 0; i < m.row_count; i++)
        assert_string_not_equal(m.rows[i].label, "Source");
}

static void test_render_pretty_markup_per_platform(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pretty_msg_t m;
    build_pretty_brute(&cfg, "203.0.113.50", 12, 300, "root", "web-01",
                       1700000000000000ULL, &m);
    char buf[PS_CHAT_TEXT_MAX];

    assert_int_equal(render_pretty(&m, PS_MARKUP_TELEGRAM, buf, sizeof(buf)),
                     0);
    assert_non_null(strstr(buf, "<b>Brute force detected</b>"));
    assert_non_null(strstr(buf, "\n<b>Source:</b> <code>203.0.113.50</code>"));
    assert_non_null(strstr(buf, "\n<b>Attempts:</b> <code>12 in 300s</code>"));

    assert_int_equal(render_pretty(&m, PS_MARKUP_SLACK, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, " *Brute force detected*\n"));
    assert_non_null(strstr(buf, "\n*Host:* `web-01`"));

    assert_int_equal(render_pretty(&m, PS_MARKUP_WHATSAPP, buf, sizeof(buf)),
                     0);
    assert_non_null(strstr(buf, "\n*User:* `root`"));

    assert_int_equal(render_pretty(&m, PS_MARKUP_DISCORD, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, " **Brute force detected**\n"));
    assert_non_null(strstr(buf, "\n**Source:** `203.0.113.50`"));
}

static void test_render_pretty_note_line(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_success();
    ps_pretty_msg_t m;
    build_pretty_login_after_failures(&cfg, &e, 7, 300, &m);
    char buf[PS_CHAT_TEXT_MAX];
    assert_int_equal(render_pretty(&m, PS_MARKUP_SLACK, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "*Login after failed attempts*\n"
                                "Possible guessed password\n*Host:*"));
    assert_non_null(strstr(buf, "*Failures:* `7 in 300s`"));
}

// Usernames and hostnames are attacker-influenced. Whatever they contain must
// stay inert text inside its code span on every platform.
static void test_render_pretty_neutralises_hostile_values(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();
    snprintf(e.username, sizeof(e.username), "%s",
             "</code><a>&<!channel>`*x*`@everyone");
    ps_pretty_msg_t m;
    build_pretty_event(&cfg, &e, &m);
    char buf[PS_CHAT_TEXT_MAX];

    // Telegram HTML: no raw tag survives, so the code span cannot be closed.
    assert_int_equal(render_pretty(&m, PS_MARKUP_TELEGRAM, buf, sizeof(buf)),
                     0);
    assert_non_null(strstr(buf, "<code>&lt;/code&gt;&lt;a&gt;&amp;&lt;!channel"
                                "&gt;"));
    assert_null(strstr(buf, "<a>"));
    assert_null(strstr(buf, "</code><"));

    // Slack: <!channel> needs a literal '<'; backticks cannot close the span.
    assert_int_equal(render_pretty(&m, PS_MARKUP_SLACK, buf, sizeof(buf)), 0);
    assert_null(strstr(buf, "<!channel>"));
    assert_non_null(strstr(buf, "&lt;!channel&gt;'*x*'@everyone`"));

    // Discord / WhatsApp: the only way out of a code span is a backtick.
    assert_int_equal(render_pretty(&m, PS_MARKUP_DISCORD, buf, sizeof(buf)), 0);
    assert_non_null(strstr(buf, "**User:** `</code><a>&<!channel>'*x*'"
                                "@everyone`\n"));
}

static void test_render_pretty_control_chars_and_empty_value(void **state) {
    (void)state;
    ps_pretty_msg_t m;
    memset(&m, 0, sizeof(m));
    m.emoji = "!";
    m.title = "T";
    pretty_add(&m, "A", "%s", "x\ny\x7f");
    pretty_add(&m, "B", "%s", "");
    char buf[256];
    assert_int_equal(render_pretty(&m, PS_MARKUP_DISCORD, buf, sizeof(buf)), 0);
    assert_string_equal(buf, "! **T**\n**A:** `x?y?`\n**B:** `-`");
}

// A message that does not fit is reported, never silently cut mid-markup.
static void test_render_pretty_overflow_reported(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pretty_msg_t m;
    build_pretty_brute(&cfg, "203.0.113.50", 12, 300, "root", "web-01",
                       1700000000000000ULL, &m);
    char small[64];
    assert_int_equal(
        render_pretty(&m, PS_MARKUP_TELEGRAM, small, sizeof(small)), -1);
    assert_true(strlen(small) < sizeof(small));
    char zero[1];
    assert_int_equal(render_pretty(&m, PS_MARKUP_TELEGRAM, zero, 0), -1);
}

static void test_pretty_rows_capped(void **state) {
    (void)state;
    ps_pretty_msg_t m;
    memset(&m, 0, sizeof(m));
    for (int i = 0; i < PS_PRETTY_MAX_ROWS + 5; i++)
        pretty_add(&m, "L", "%d", i);
    assert_int_equal(m.row_count, PS_PRETTY_MAX_ROWS);
}

static void test_sb_put_entity_escaped(void **state) {
    (void)state;
    char buf[64];
    buf[0] = '\0';
    ps_strbuf_t sb = {.buf = buf, .size = sizeof(buf)};
    sb_put_entity_escaped(&sb, "a<!here>&b");
    assert_int_equal(sb.overflow, 0);
    assert_string_equal(buf, "a&lt;!here&gt;&amp;b");

    char tiny[8];
    tiny[0] = '\0';
    ps_strbuf_t sb2 = {.buf = tiny, .size = sizeof(tiny)};
    sb_put_entity_escaped(&sb2, "<<<<<<");
    assert_int_equal(sb2.overflow, 1);
    assert_true(strlen(tiny) < sizeof(tiny));
}

static void test_notify_pretty_no_channels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.message_style = PS_MESSAGE_STYLE_PRETTY;
    cfg.alert_cooldown_sec = 0;
    ps_pam_event_t e = make_login_success();
    ps_notify_event(&cfg, &e);
    ps_notify_brute_force(&cfg, NULL, "192.0.2.99", 5, 60, "alice", "host",
                          1700000000000000ULL, 12345);
    ps_notify_local_brute_force(&cfg, NULL, PS_SERVICE_SUDO, "alice", "root", 5,
                                60, "host", 1700000000000000ULL, 12345);
    ps_notify_login_after_failures(&cfg, NULL, &e, 5, 300);
    assert_int_equal(ps_notify_test(&cfg, "host", 1700000000000000ULL), -1);
}

// --- Rendering hardening ---

static void test_utf8_decode(void **state) {
    (void)state;
    uint32_t cp = 0;
    assert_int_equal(utf8_decode((const unsigned char *)"A", &cp), 1);
    assert_int_equal(cp, 'A');
    assert_int_equal(utf8_decode((const unsigned char *)"\xC3\xA9", &cp), 2);
    assert_int_equal(cp, 0xE9);
    assert_int_equal(utf8_decode((const unsigned char *)"\xE2\x80\xA8", &cp),
                     3);
    assert_int_equal(cp, 0x2028);
    assert_int_equal(
        utf8_decode((const unsigned char *)"\xF0\x9F\x9A\xA8", &cp), 4);
    assert_int_equal(cp, 0x1F6A8);

    // Malformed: stray continuation, truncated, overlong, surrogate, too big,
    // invalid lead byte.
    assert_int_equal(utf8_decode((const unsigned char *)"\x80", &cp), 0);
    assert_int_equal(utf8_decode((const unsigned char *)"\xC3", &cp), 0);
    assert_int_equal(utf8_decode((const unsigned char *)"\xE2\x80", &cp), 0);
    assert_int_equal(utf8_decode((const unsigned char *)"\xC0\xAF", &cp), 0);
    assert_int_equal(utf8_decode((const unsigned char *)"\xE0\x80\xAF", &cp),
                     0);
    assert_int_equal(utf8_decode((const unsigned char *)"\xED\xA0\x80", &cp),
                     0);
    assert_int_equal(
        utf8_decode((const unsigned char *)"\xF4\x90\x80\x80", &cp), 0);
    assert_int_equal(utf8_decode((const unsigned char *)"\xFF", &cp), 0);
}

// One invalid byte must not make the whole JSON body unparseable.
static void test_json_escape_replaces_invalid_utf8(void **state) {
    (void)state;
    char buf[64];
    json_escape("a\xFFz", buf, sizeof(buf));
    assert_string_equal(buf, "a?z");
    json_escape("caf\xC3\xA9 \xF0\x9F\x9A\xA8", buf, sizeof(buf));
    assert_string_equal(buf, "caf\xC3\xA9 \xF0\x9F\x9A\xA8");
    // A lead byte whose continuation is missing is dropped on its own; the
    // byte after it is still processed.
    json_escape("\xE2\x80\"", buf, sizeof(buf));
    assert_string_equal(buf, "??\\\"");
}

static void test_json_escape_reports_truncation(void **state) {
    (void)state;
    char buf[16];
    int truncated = -1;
    json_escape_ex("short", buf, sizeof(buf), &truncated);
    assert_int_equal(truncated, 0);
    assert_string_equal(buf, "short");

    json_escape_ex("this text is far too long", buf, sizeof(buf), &truncated);
    assert_int_equal(truncated, 1);
    assert_true(strlen(buf) < sizeof(buf));

    char none[1];
    json_escape_ex("x", none, 0, &truncated);
    assert_int_equal(truncated, 1);
}

static void render_value(ps_markup_t markup, const char *value, char *buf,
                         size_t size) {
    buf[0] = '\0';
    ps_strbuf_t sb = {.buf = buf, .size = size};
    sb_put_value(&sb, markup, value);
    assert_int_equal(sb.overflow, 0);
}

// Characters that change layout instead of content never reach the client:
// a line separator would start a forged row, a bidi override would reorder
// the visible text, zero-width characters hide content.
static void test_value_strips_layout_controls(void **state) {
    (void)state;
    char buf[128];
    render_value(PS_MARKUP_DISCORD,
                 "a\xE2\x80\xA8"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a?b"); // U+2028 LINE SEPARATOR
    render_value(PS_MARKUP_DISCORD,
                 "a\xE2\x80\xA9"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a?b"); // U+2029 PARAGRAPH SEPARATOR
    render_value(PS_MARKUP_DISCORD,
                 "a\xE2\x80\xAE"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a?b"); // U+202E RIGHT-TO-LEFT OVERRIDE
    render_value(PS_MARKUP_DISCORD,
                 "a\xE2\x81\xA6"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a?b"); // U+2066 LEFT-TO-RIGHT ISOLATE
    render_value(PS_MARKUP_DISCORD,
                 "a\xE2\x80\x8B"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a?b"); // U+200B ZERO WIDTH SPACE
    render_value(PS_MARKUP_DISCORD,
                 "a\xEF\xBB\xBF"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a?b"); // U+FEFF
    render_value(PS_MARKUP_DISCORD,
                 "a\xC2\x85"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a?b"); // U+0085 NEXT LINE (C1)
    render_value(PS_MARKUP_DISCORD, "a\r\n\tb\x7f", buf, sizeof(buf));
    assert_string_equal(buf, "a???b?");
    render_value(PS_MARKUP_DISCORD,
                 "a\xFF\xC3"
                 "b",
                 buf, sizeof(buf));
    assert_string_equal(buf, "a??b"); // malformed UTF-8
}

// Ordinary non-ASCII text (an operator's provider tag, say) is preserved.
static void test_value_keeps_legitimate_unicode(void **state) {
    (void)state;
    char buf[128];
    const char *vn = "m\xC3\xA1y ch\xE1\xBB\xA7 Vi\xE1\xBB\x87t";
    render_value(PS_MARKUP_TELEGRAM, vn, buf, sizeof(buf));
    assert_string_equal(buf, vn);
    render_value(PS_MARKUP_SLACK, "\xE6\x97\xA5\xE6\x9C\xAC", buf, sizeof(buf));
    assert_string_equal(buf, "\xE6\x97\xA5\xE6\x9C\xAC");
}

static void test_render_compact_is_one_code_span(void **state) {
    (void)state;
    char buf[PS_CHAT_TEXT_MAX];
    const char *line = "[WARN]   auth.login_failure user=bob src=192.0.2.1:22";

    assert_int_equal(render_compact(line, PS_MARKUP_TELEGRAM, buf, sizeof(buf)),
                     0);
    assert_string_equal(
        buf,
        "<code>[WARN]   auth.login_failure user=bob src=192.0.2.1:22</code>");

    static const ps_markup_t backtick_markups[] = {
        PS_MARKUP_SLACK, PS_MARKUP_WHATSAPP, PS_MARKUP_DISCORD};
    for (size_t i = 0;
         i < sizeof(backtick_markups) / sizeof(backtick_markups[0]); i++) {
        assert_int_equal(
            render_compact(line, backtick_markups[i], buf, sizeof(buf)), 0);
        assert_string_equal(
            buf, "`[WARN]   auth.login_failure user=bob src=192.0.2.1:22`");
    }

    char small[16];
    assert_int_equal(
        render_compact(line, PS_MARKUP_DISCORD, small, sizeof(small)), -1);
}

// A username is one space-free token, which is enough to write a masked
// link, a bare URL, a mention or a bot command. In the compact line it must
// stay inside the code span, where no platform acts on it.
static void test_render_compact_keeps_links_and_mentions_inert(void **state) {
    (void)state;
    char buf[PS_CHAT_TEXT_MAX];
    const char *line = "[WARN]   auth.login_failure "
                       "user=[reset](https://evil.example)`@everyone`"
                       "<!channel>&/start src=192.0.2.1:22";

    assert_int_equal(render_compact(line, PS_MARKUP_DISCORD, buf, sizeof(buf)),
                     0);
    // Exactly the opening and closing backtick: nothing can end the span.
    int ticks = 0;
    for (const char *p = buf; *p; p++)
        ticks += *p == '`';
    assert_int_equal(ticks, 2);
    assert_int_equal(buf[0], '`');
    assert_int_equal(buf[strlen(buf) - 1], '`');
    assert_non_null(strstr(buf, "'@everyone'"));

    assert_int_equal(render_compact(line, PS_MARKUP_SLACK, buf, sizeof(buf)),
                     0);
    assert_null(strchr(buf, '<'));
    assert_null(strchr(buf, '>'));
    assert_non_null(strstr(buf, "&lt;!channel&gt;&amp;/start"));

    assert_int_equal(render_compact(line, PS_MARKUP_TELEGRAM, buf, sizeof(buf)),
                     0);
    assert_non_null(strstr(buf, "&lt;!channel&gt;&amp;/start"));
    assert_int_equal(strncmp(buf, "<code>", 6), 0);
    assert_string_equal(buf + strlen(buf) - 7, "</code>");
    // The only tags present are the wrapper itself.
    assert_null(strchr(buf + 6, '<') == buf + strlen(buf) - 7
                    ? NULL
                    : strchr(buf + 6, '<'));
}

// --- Property test: no input can break out of its code span ---
//
// Feeds pseudo-random usernames, hostnames and tags, weighted towards the
// characters that are syntax somewhere, through every renderer and checks
// the structural invariants that make the output safe, instead of checking
// particular strings.

static uint32_t prng_state = 0x9E3779B9u;
static uint32_t prng_next(void) {
    prng_state = prng_state * 1664525u + 1013904223u;
    return prng_state >> 8;
}

static void fill_hostile(char *dst, size_t size) {
    static const char syntax[] = "```<>&&*_~[]()|\\\"'@!#/:;\n\r\t -=.";
    static const char *const multi[] = {
        "\xE2\x80\xA8", "\xE2\x80\xAE", "\xE2\x80\x8B",
        "\xC2\x85",     "\xC3\xA9",     "\xF0\x9F\x9A\xA8",
        "</code>",      "<b>",          "&lt;",
        "&amp;",        "<!channel>",   "@everyone",
        "](http://e)",  "\xEF\xBB\xBF",
    };
    size_t len = prng_next() % size;
    size_t i = 0;
    while (i < len) {
        uint32_t r = prng_next();
        if (r % 4 == 0) {
            const char *m =
                multi[(r >> 4) % (sizeof(multi) / sizeof(multi[0]))];
            size_t n = strlen(m);
            if (i + n >= size)
                break;
            memcpy(dst + i, m, n);
            i += n;
        } else if (r % 4 == 1) {
            dst[i++] = syntax[(r >> 4) % (sizeof(syntax) - 1)];
        } else {
            unsigned char c = (unsigned char)(r >> 4);
            dst[i++] = c ? (char)c : 'x'; // any byte, including invalid UTF-8
        }
    }
    dst[i < size ? i : size - 1] = '\0';
}

static int count_sub(const char *s, const char *needle) {
    int n = 0;
    size_t len = strlen(needle);
    for (const char *p = strstr(s, needle); p; p = strstr(p + len, needle))
        n++;
    return n;
}

static void assert_safe_output(const char *out, ps_markup_t markup,
                               int expected_spans, int expected_newlines) {
    // 1. Well-formed UTF-8, and no layout-changing code point other than the
    //    newlines the renderer itself wrote.
    int newlines = 0;
    for (const unsigned char *p = (const unsigned char *)out; *p;) {
        uint32_t cp;
        int n = utf8_decode(p, &cp);
        assert_true(n > 0);
        if (cp == '\n')
            newlines++;
        else
            assert_false(is_unsafe_display_codepoint(cp));
        p += n;
    }
    assert_int_equal(newlines, expected_newlines);

    if (markup == PS_MARKUP_TELEGRAM) {
        // 2a. HTML: the only tags are the renderer's own, properly paired, and
        //     every '&' starts one of the three entities we emit.
        assert_int_equal(count_sub(out, "<code>"), expected_spans);
        assert_int_equal(count_sub(out, "</code>"), expected_spans);
        int lt = 0;
        int gt = 0;
        for (const char *p = out; *p; p++) {
            lt += *p == '<';
            gt += *p == '>';
            if (*p == '&')
                assert_true(strncmp(p, "&amp;", 5) == 0 ||
                            strncmp(p, "&lt;", 4) == 0 ||
                            strncmp(p, "&gt;", 4) == 0);
        }
        int tags =
            2 * expected_spans + count_sub(out, "<b>") + count_sub(out, "</b>");
        assert_int_equal(lt, tags);
        assert_int_equal(gt, tags);
        assert_int_equal(count_sub(out, "<b>"), count_sub(out, "</b>"));
    } else {
        // 2b. Backtick markups: exactly one opening and one closing backtick
        //     per span, so no value can end its span early.
        int ticks = 0;
        for (const char *p = out; *p; p++)
            ticks += *p == '`';
        assert_int_equal(ticks, 2 * expected_spans);
        if (markup == PS_MARKUP_SLACK) {
            assert_null(strchr(out, '<'));
            assert_null(strchr(out, '>'));
        }
    }
}

static void test_property_no_input_escapes_its_code_span(void **state) {
    (void)state;
    static const ps_markup_t markups[] = {PS_MARKUP_TELEGRAM, PS_MARKUP_SLACK,
                                          PS_MARKUP_WHATSAPP,
                                          PS_MARKUP_DISCORD};
    static char out[8192];
    ps_config_t cfg;
    make_cfg_default(&cfg);
    prng_state = 0x9E3779B9u;

    for (int iter = 0; iter < 20000; iter++) {
        ps_pam_event_t e = make_login_failed();
        fill_hostile(e.username, sizeof(e.username));
        fill_hostile(e.hostname, sizeof(e.hostname));
        fill_hostile(cfg.provider, sizeof(cfg.provider));
        fill_hostile(cfg.service_name, sizeof(cfg.service_name));

        ps_pretty_msg_t m;
        build_pretty_login_after_failures(&cfg, &e, 3, 300, &m);
        char compact[1024];
        format_event_text(&cfg, &e, compact, sizeof(compact));

        for (size_t k = 0; k < sizeof(markups) / sizeof(markups[0]); k++) {
            assert_int_equal(render_pretty(&m, markups[k], out, sizeof(out)),
                             0);
            // one newline group before the note and before every row
            assert_safe_output(out, markups[k], m.row_count, m.row_count + 1);

            assert_int_equal(
                render_compact(compact, markups[k], out, sizeof(out)), 0);
            assert_safe_output(out, markups[k], 1, 0);

            // Whatever was rendered also survives JSON escaping intact.
            static char esc[32768];
            int truncated;
            json_escape_ex(out, esc, sizeof(esc), &truncated);
            assert_int_equal(truncated, 0);
            for (const unsigned char *p = (const unsigned char *)esc; *p; p++)
                assert_true(*p >= 0x20);
        }
    }
}

// --- Microsoft Teams: Adaptive Card body ---

// A small strict JSON checker for the Teams body. It fails on anything that
// is not well-formed JSON, records every object key and every "type" value,
// and checks every decoded string for control characters, malformed UTF-8
// and the code points sanitising is meant to remove. If an untrusted value
// ever broke out of its string, the result would be invalid JSON, an unknown
// key, or an unknown "type".
typedef struct {
    const char *p;
    int text_runs;
    int bad;
} jv_t;

static void jv_ws(jv_t *v) {
    while (*v->p == ' ' || *v->p == '\n' || *v->p == '\r' || *v->p == '\t')
        v->p++;
}

static int jv_hex(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// Parse a string at v->p (which must be '"') into out, decoded.
static void jv_string(jv_t *v, char *out, size_t size) {
    size_t n = 0;
    if (*v->p != '"') {
        v->bad = 1;
        return;
    }
    v->p++;
    while (*v->p && *v->p != '"') {
        unsigned char c = (unsigned char)*v->p;
        if (c < 0x20) { // raw control characters are not allowed in JSON
            v->bad = 1;
            return;
        }
        if (c == '\\') {
            v->p++;
            char e = *v->p;
            if (e == 'u') {
                int cp = 0;
                for (int k = 1; k <= 4; k++) {
                    int h = jv_hex(v->p[k]);
                    if (h < 0) {
                        v->bad = 1;
                        return;
                    }
                    cp = cp * 16 + h;
                }
                v->p += 5;
                // the card text must not need any \u escape at all
                (void)cp;
                v->bad = 1;
                return;
            }
            if (e != '"' && e != '\\' && e != '/') {
                v->bad = 1; // \n, \t, ... would be control characters
                return;
            }
            c = (unsigned char)e;
        }
        if (n + 1 < size)
            out[n++] = (char)c;
        v->p++;
    }
    if (*v->p != '"') {
        v->bad = 1;
        return;
    }
    v->p++;
    out[n] = '\0';

    for (const unsigned char *s = (const unsigned char *)out; *s;) {
        uint32_t cp;
        int len = utf8_decode(s, &cp);
        if (len == 0 || is_unsafe_display_codepoint(cp)) {
            v->bad = 1;
            return;
        }
        s += len;
    }
}

static void jv_value(jv_t *v, const char *key);

static void jv_object(jv_t *v) {
    static const char *const keys[] = {
        "type",    "attachments", "contentType", "contentUrl", "content",
        "$schema", "version",     "body",        "inlines",    "text",
        "weight",  "fontType",    "spacing"};
    v->p++; // '{'
    jv_ws(v);
    if (*v->p == '}') {
        v->p++;
        return;
    }
    while (!v->bad) {
        char key[32];
        jv_ws(v);
        jv_string(v, key, sizeof(key));
        if (v->bad)
            return;
        int known = 0;
        for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
            known |= strcmp(key, keys[i]) == 0;
        if (!known) {
            v->bad = 1;
            return;
        }
        jv_ws(v);
        if (*v->p != ':') {
            v->bad = 1;
            return;
        }
        v->p++;
        jv_ws(v);
        jv_value(v, key);
        jv_ws(v);
        if (*v->p == ',') {
            v->p++;
            continue;
        }
        if (*v->p == '}') {
            v->p++;
            return;
        }
        v->bad = 1;
    }
}

static void jv_array(jv_t *v) {
    v->p++; // '['
    jv_ws(v);
    if (*v->p == ']') {
        v->p++;
        return;
    }
    while (!v->bad) {
        jv_ws(v);
        jv_value(v, NULL);
        jv_ws(v);
        if (*v->p == ',') {
            v->p++;
            continue;
        }
        if (*v->p == ']') {
            v->p++;
            return;
        }
        v->bad = 1;
    }
}

static void jv_value(jv_t *v, const char *key) {
    static char str[4096];
    if (*v->p == '{') {
        jv_object(v);
    } else if (*v->p == '[') {
        jv_array(v);
    } else if (*v->p == '"') {
        jv_string(v, str, sizeof(str));
        if (!v->bad && key && strcmp(key, "type") == 0) {
            if (strcmp(str, "TextRun") == 0)
                v->text_runs++;
            else if (strcmp(str, "message") != 0 &&
                     strcmp(str, "AdaptiveCard") != 0 &&
                     strcmp(str, "RichTextBlock") != 0)
                v->bad = 1; // e.g. a TextBlock, which would parse markdown
        }
    } else if (strncmp(v->p, "null", 4) == 0) {
        v->p += 4;
    } else {
        v->bad = 1; // the card has no numbers or booleans
    }
}

// Returns the number of TextRuns, or -1 if body is not a valid card.
static int teams_card_text_runs(const char *body) {
    jv_t v = {.p = body, .text_runs = 0, .bad = 0};
    jv_ws(&v);
    if (*v.p != '{')
        return -1;
    jv_value(&v, NULL);
    jv_ws(&v);
    if (v.bad || *v.p != '\0')
        return -1;
    return v.text_runs;
}

static void test_teams_card_pretty_shape(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_success();
    ps_pretty_msg_t m;
    build_pretty_login_after_failures(&cfg, &e, 7, 300, &m);

    static char body[8192];
    assert_int_equal(render_teams_card(&m, NULL, body, sizeof(body)), 0);

    // the envelope a Workflows "Send webhook alerts to a channel" flow reads
    static const char envelope[] =
        "{\"type\":\"message\",\"attachments\":[{"
        "\"contentType\":"
        "\"application/vnd.microsoft.card.adaptive\"";
    assert_true(strncmp(body, envelope, strlen(envelope)) == 0);
    assert_non_null(strstr(body, "\"type\":\"AdaptiveCard\""));
    // headline + note + a label run and a value run per row
    assert_int_equal(teams_card_text_runs(body), 2 + 2 * m.row_count);
    assert_non_null(strstr(body, " Login after failed attempts\","
                                 "\"weight\":\"Bolder\""));
    assert_non_null(strstr(body, "{\"type\":\"TextRun\",\"text\":\"Failures: "
                                 "\",\"weight\":\"Bolder\"},{\"type\":"
                                 "\"TextRun\",\"text\":\"7 in 300s\","
                                 "\"fontType\":\"Monospace\"}"));
    // never a TextBlock, the element type that parses markdown
    assert_null(strstr(body, "\"type\":\"TextBlock\""));
}

static void test_teams_card_compact(void **state) {
    (void)state;
    static char body[8192];
    const char *line = "[WARN]   auth.login_failure user=bob src=192.0.2.1:22";
    assert_int_equal(render_teams_card(NULL, line, body, sizeof(body)), 0);
    assert_int_equal(teams_card_text_runs(body), 1);
    assert_non_null(strstr(body, "{\"type\":\"TextRun\",\"text\":\"[WARN]   "
                                 "auth.login_failure user=bob "
                                 "src=192.0.2.1:22\",\"fontType\":"
                                 "\"Monospace\"}"));
    // an empty compact text still gives a valid card
    assert_int_equal(render_teams_card(NULL, "", body, sizeof(body)), 0);
    assert_int_equal(teams_card_text_runs(body), 1);
}

// Markdown links, mentions, JSON breakouts and control characters in a
// username stay inert text of the one TextRun they belong to.
static void test_teams_card_neutralises_hostile_values(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();
    snprintf(e.username, sizeof(e.username), "%s",
             "[x](https://evil)\"},{\"type\":\"TextBlock\"\n<at>a</at>\\");
    ps_pretty_msg_t m;
    build_pretty_event(&cfg, &e, &m);

    static char body[8192];
    assert_int_equal(render_teams_card(&m, NULL, body, sizeof(body)), 0);
    assert_int_equal(teams_card_text_runs(body),
                     1 + (m.note != NULL) + 2 * m.row_count);
    assert_non_null(strstr(body, "\"text\":\"[x](https://evil)\\\"},{\\\"type"
                                 "\\\":\\\"TextBlock\\\"?<at>a</at>\\\\\""));
}

static void test_teams_card_overflow_reported(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_failed();
    ps_pretty_msg_t m;
    build_pretty_event(&cfg, &e, &m);
    char small[200];
    assert_int_equal(render_teams_card(&m, NULL, small, sizeof(small)), -1);
    assert_int_equal(render_teams_card(NULL, "x", small, 0), -1);
}

// Random hostile values never produce an invalid card, an unknown key or
// element type, or a control character, and the pretty card always fits the
// buffer send_teams uses.
static void test_property_teams_card_is_always_safe(void **state) {
    (void)state;
    static char body[8192];
    ps_config_t cfg;
    make_cfg_default(&cfg);
    prng_state = 0x2545F491u;

    for (int iter = 0; iter < 20000; iter++) {
        ps_pam_event_t e = make_login_failed();
        fill_hostile(e.username, sizeof(e.username));
        fill_hostile(e.hostname, sizeof(e.hostname));
        fill_hostile(cfg.provider, sizeof(cfg.provider));
        fill_hostile(cfg.service_name, sizeof(cfg.service_name));

        ps_pretty_msg_t m;
        build_pretty_login_after_failures(&cfg, &e, 3, 300, &m);
        assert_int_equal(render_teams_card(&m, NULL, body, sizeof(body)), 0);
        assert_int_equal(teams_card_text_runs(body),
                         1 + (m.note != NULL) + 2 * m.row_count);

        char compact[1024];
        format_event_text(&cfg, &e, compact, sizeof(compact));
        assert_int_equal(render_teams_card(NULL, compact, body, sizeof(body)),
                         0);
        assert_int_equal(teams_card_text_runs(body), 1);
    }
}

// --- Login-after-failures formatting ---

static void test_format_login_after_failures_text(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", NULL);
    ps_pam_event_t e = make_login_success();

    char buf[1024];
    format_login_after_failures_text(&cfg, &e, 7, 300, buf, sizeof(buf));

    assert_non_null(strstr(buf, "[CRIT]   auth.login_after_failures"));
    assert_non_null(strstr(buf, "user=alice"));
    assert_non_null(strstr(buf, "src=192.0.2.1:22"));
    assert_non_null(strstr(buf, "failures=7 window=300s"));
    assert_non_null(strstr(buf, "host=webserver01"));
    assert_non_null(strstr(buf, "auth=publickey"));
    assert_non_null(strstr(buf, "pid=1234"));
    assert_non_null(strstr(buf, " provider=aws"));
}

static void test_format_login_after_failures_json(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "hetzner", "web");
    ps_pam_event_t e = make_login_success();

    char buf[2048];
    format_login_after_failures_json(&cfg, NULL, &e, 7, 300, buf, sizeof(buf));

    assert_non_null(strstr(buf, "\"action\":\"login_after_failures\""));
    assert_non_null(strstr(
        buf, "\"category\":[\"authentication\",\"intrusion_detection\"]"));
    assert_non_null(strstr(buf, "\"kind\":\"alert\""));
    assert_non_null(strstr(buf, "\"outcome\":\"success\""));
    assert_non_null(strstr(buf, "\"severity\":9"));
    assert_non_null(strstr(buf, "\"user\":{\"name\":\"alice\"}"));
    assert_non_null(
        strstr(buf, "\"source\":{\"ip\":\"192.0.2.1\",\"port\":22}"));
    assert_non_null(strstr(buf, "\"event_type\":\"LOGIN_AFTER_FAILURES\""));
    assert_non_null(strstr(buf, "\"failures\":7,\"window_sec\":300"));
    assert_non_null(strstr(
        buf, "\"labels\":{\"provider\":\"hetzner\",\"service_name\":\"web\"}"));
    assert_int_equal(buf[strlen(buf) - 1], '}');
}

// A hostile username must not be able to break out of the JSON string.
static void test_format_login_after_failures_json_escapes(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_success();
    snprintf(e.username, sizeof(e.username), "%s", "a\"b\\c");

    char buf[2048];
    format_login_after_failures_json(&cfg, NULL, &e, 3, 60, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"user\":{\"name\":\"a\\\"b\\\\c\"}"));
}

static void test_notify_login_after_failures_no_channels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_success();
    ps_notify_login_after_failures(&cfg, NULL, &e, 5, 300);
}

// --- Test alert (--test-alert) ---

static void test_format_test_text(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, NULL, "web-api");

    char buf[1024];
    format_test_text(&cfg, "web-01", 1700000000000000ULL, buf, sizeof(buf));
    assert_non_null(strstr(buf, "[INFO]   pamsignal.test_alert host=web-01"));
    assert_non_null(strstr(buf, " service_name=web-api"));
    assert_non_null(strstr(buf, "--test-alert"));
}

static void test_format_test_json(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);

    char buf[2048];
    format_test_json(&cfg, "web\"01", 1700000000000000ULL, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"action\":\"test_alert\""));
    assert_non_null(strstr(buf, "\"event_type\":\"TEST_ALERT\""));
    assert_non_null(strstr(buf, "\"host\":{\"hostname\":\"web\\\"01\"}"));
    assert_null(strstr(buf, "\"labels\""));
    assert_int_equal(buf[strlen(buf) - 1], '}');
}

// With no channel configured there is nothing to test: -1, and no curl is
// ever forked.
static void test_notify_test_no_channels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    assert_int_equal(ps_notify_test(&cfg, "host", 1700000000000000ULL), -1);
    assert_int_equal(sync_dispatch, 0);
}

static void test_notify_local_brute_no_channels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_notify_local_brute_force(&cfg, NULL, PS_SERVICE_SUDO, "alice", "root", 5,
                                60, "host", 1700000000000000ULL, 12345);
}

// --- Per-key cooldown ---

static void reset_cooldown(void) {
    memset(cooldown_slots, 0, sizeof(cooldown_slots));
}

static int used_cooldown_slots(void) {
    int n = 0;
    for (size_t i = 0; i < PS_EVENT_COOLDOWN_SLOTS; i++)
        n += cooldown_slots[i].used;
    return n;
}

// Repeats of the same event take one slot: the first dispatches, the rest
// are suppressed within the window.
static void test_notify_event_cooldown_repeat(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.alert_cooldown_sec = 3600;
    reset_cooldown();

    ps_pam_event_t e = make_login_failed();
    ps_notify_event(&cfg, &e);
    ps_notify_event(&cfg, &e);
    ps_notify_event(&cfg, &e);
    assert_int_equal(used_cooldown_slots(), 1);
}

static void test_cooldown_same_key_suppressed_then_released(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.alert_cooldown_sec = 60;
    reset_cooldown();

    ps_pam_event_t e = make_login_success();
    assert_true(event_cooled_down_at(&cfg, &e, 1000));
    assert_false(event_cooled_down_at(&cfg, &e, 1001));
    assert_false(event_cooled_down_at(&cfg, &e, 1059));
    assert_true(event_cooled_down_at(&cfg, &e, 1060));
    // The window restarts from the alert that was sent, not the suppressed
    // ones.
    assert_false(event_cooled_down_at(&cfg, &e, 1100));
}

// The bug this replaced: one alert silenced every other login for the whole
// window. An admin's login must not hide an attacker's.
static void test_cooldown_other_user_or_source_not_suppressed(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.alert_cooldown_sec = 60;
    reset_cooldown();

    ps_pam_event_t admin = make_login_success();
    assert_true(event_cooled_down_at(&cfg, &admin, 1000));

    ps_pam_event_t attacker = make_login_success();
    snprintf(attacker.username, sizeof(attacker.username), "root");
    snprintf(attacker.source_ip, sizeof(attacker.source_ip), "203.0.113.50");
    assert_true(event_cooled_down_at(&cfg, &attacker, 1001));

    ps_pam_event_t same_user_new_ip = make_login_success();
    snprintf(same_user_new_ip.source_ip, sizeof(same_user_new_ip.source_ip),
             "198.51.100.7");
    assert_true(event_cooled_down_at(&cfg, &same_user_new_ip, 1002));

    ps_pam_event_t other_type = make_login_failed(); // same user and IP
    assert_true(event_cooled_down_at(&cfg, &other_type, 1003));
}

static void test_cooldown_zero_never_suppresses(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.alert_cooldown_sec = 0;
    reset_cooldown();

    ps_pam_event_t e = make_session_open();
    assert_true(event_cooled_down_at(&cfg, &e, 1000));
    assert_true(event_cooled_down_at(&cfg, &e, 1000));
    assert_int_equal(used_cooldown_slots(), 0);
}

// A full table evicts the least recently alerted key; that key is then
// treated as new, so eviction can only let an alert through early.
static void test_cooldown_full_table_evicts_oldest(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.alert_cooldown_sec = 3600;
    reset_cooldown();

    ps_pam_event_t e = make_login_failed();
    for (int i = 0; i <= PS_EVENT_COOLDOWN_SLOTS; i++) {
        snprintf(e.source_ip, sizeof(e.source_ip), "10.0.%d.%d", i / 256,
                 i % 256);
        assert_true(event_cooled_down_at(&cfg, &e, 1000 + i));
    }
    assert_int_equal(used_cooldown_slots(), PS_EVENT_COOLDOWN_SLOTS);

    // 10.0.0.0 (time 1000) was the oldest and has been evicted.
    snprintf(e.source_ip, sizeof(e.source_ip), "10.0.0.0");
    assert_true(event_cooled_down_at(&cfg, &e, 2000));
    // 10.0.0.5 is still tracked and still cooling down.
    snprintf(e.source_ip, sizeof(e.source_ip), "10.0.0.5");
    assert_false(event_cooled_down_at(&cfg, &e, 2000));
}

// --- enable_notification_type gating ---
//
// We probe gating without a live HTTP channel by observing the file-static
// cooldown table: a real dispatch through ps_notify_event records a key,
// a gated-off call leaves the table empty. Same proxy for brute-force using
// time(NULL) bookkeeping is not available, so we rely on the absence of
// crash + the gating expression being identical to the one we already
// proved through event_notify_bit().

static void test_event_notify_bit_mapping(void **state) {
    (void)state;
    assert_int_equal(event_notify_bit(PS_EVENT_LOGIN_SUCCESS),
                     PS_NOTIFY_LOGIN_SUCCESS);
    assert_int_equal(event_notify_bit(PS_EVENT_LOGIN_FAILED),
                     PS_NOTIFY_LOGIN_FAILED);
    assert_int_equal(event_notify_bit(PS_EVENT_SESSION_OPEN),
                     PS_NOTIFY_SESSION_OPEN);
    assert_int_equal(event_notify_bit(PS_EVENT_SESSION_CLOSE),
                     PS_NOTIFY_SESSION_CLOSE);
    assert_int_equal(event_notify_bit(PS_EVENT_UNKNOWN), 0);
}

static void test_notify_event_gated_off(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.enable_notification_type = PS_NOTIFY_LOGIN_SUCCESS; // failures off
    cfg.alert_cooldown_sec = 3600;

    reset_cooldown();
    ps_pam_event_t e = make_login_failed();
    ps_notify_event(&cfg, &e);
    // Gated off: nothing was recorded.
    assert_int_equal(used_cooldown_slots(), 0);
}

static void test_notify_event_gated_on(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    cfg.enable_notification_type = PS_NOTIFY_LOGIN_SUCCESS;
    cfg.alert_cooldown_sec = 3600;

    reset_cooldown();
    ps_pam_event_t e = make_login_success();
    ps_notify_event(&cfg, &e);
    // Gated on: dispatch ran and recorded its key.
    assert_int_equal(used_cooldown_slots(), 1);
}

static void test_notify_event_unknown_type_never_dispatches(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg); // all bits set
    cfg.alert_cooldown_sec = 3600;

    reset_cooldown();
    ps_pam_event_t e = make_login_success();
    e.type = PS_EVENT_UNKNOWN;
    ps_notify_event(&cfg, &e);
    assert_int_equal(used_cooldown_slots(), 0);
}

// --- ps_curl_argv (what the curl child runs) ---

static int argv_has(char **argv, const char *arg) {
    for (int i = 0; argv[i]; i++) {
        if (strcmp(argv[i], arg) == 0)
            return i;
    }
    return -1;
}

// Fire-and-forget alerts retry transient failures within a bound.
static void test_curl_argv_async_retries(void **state) {
    (void)state;
    char *argv[PS_CURL_ARGV_MAX];
    char fdpath[] = "/dev/fd/9";
    char body[] = "{}";
    int argc = ps_curl_argv(argv, PS_CURL_ASYNC, fdpath, body);

    assert_true(argc < PS_CURL_ARGV_MAX);
    assert_null(argv[argc]);
    int i = argv_has(argv, "--retry");
    assert_true(i > 0);
    assert_string_equal(argv[i + 1], "3");
    i = argv_has(argv, "--retry-max-time");
    assert_true(i > 0);
    assert_string_equal(argv[i + 1], "60");
    assert_true(argv_has(argv, "--retry-connrefused") > 0);
    // Never every error: a wrong token (401, 403) must not be resent.
    assert_int_equal(argv_has(argv, "--retry-all-errors"), -1);
    assert_int_equal(argv_has(argv, "-f"), -1);
    i = argv_has(argv, "--max-time");
    assert_string_equal(argv[i + 1], "10");
    i = argv_has(argv, "--proto");
    assert_string_equal(argv[i + 1], "=https");
    i = argv_has(argv, "-K");
    assert_ptr_equal(argv[i + 1], fdpath);
    assert_string_equal(argv[argc - 2], "-d");
    assert_ptr_equal(argv[argc - 1], body);
}

// The response body never reaches the child's stdout, which is the
// daemon's stdout and, under systemd, the journal.
static void test_curl_argv_drops_response_body(void **state) {
    (void)state;
    char *argv[PS_CURL_ARGV_MAX];
    char fdpath[] = "/dev/fd/9";
    char body[] = "{}";
    const ps_curl_mode_t modes[] = {PS_CURL_ASYNC, PS_CURL_TEST,
                                    PS_CURL_FORWARD};

    for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
        int argc = ps_curl_argv(argv, modes[m], fdpath, body);
        assert_true(argc < PS_CURL_ARGV_MAX);
        int i = argv_has(argv, "-o");
        assert_true(i > 0);
        assert_string_equal(argv[i + 1], "/dev/null");
        assert_int_equal(argv_has(argv, "--output"), -1);
    }
}

// --test-alert reports at once and the forwarder retries on its own: no
// curl retries in either.
static void test_curl_argv_sync_modes_do_not_retry(void **state) {
    (void)state;
    char *argv[PS_CURL_ARGV_MAX];
    char fdpath[] = "/dev/fd/9";
    char body[] = "{}";

    int argc = ps_curl_argv(argv, PS_CURL_TEST, fdpath, body);
    assert_true(argc < PS_CURL_ARGV_MAX);
    assert_int_equal(argv_has(argv, "--retry"), -1);
    assert_true(argv_has(argv, "-f") > 0);

    argc = ps_curl_argv(argv, PS_CURL_FORWARD, fdpath, body);
    assert_true(argc < PS_CURL_ARGV_MAX);
    assert_int_equal(argv_has(argv, "--retry"), -1);
    assert_true(argv_has(argv, "-D") > 0);
}

// The lifetime cap leaves room for the last attempt curl may start just
// before PS_CURL_RETRY_MAX_SEC, and an alarm set before execv still fires
// in the new program and kills it.
static void test_curl_lifetime_alarm_survives_exec(void **state) {
    (void)state;
    assert_true(PS_CURL_LIFETIME_SEC >=
                PS_CURL_RETRY_MAX_SEC + PS_CURL_TIMEOUT_SEC);

    pid_t pid = fork();
    assert_true(pid >= 0);
    if (pid == 0) {
        signal(SIGALRM, SIG_DFL);
        alarm(1);
        char *args[] = {"sleep", "5", NULL};
        execv("/bin/sleep", args);
        _exit(127);
    }
    int status = 0;
    assert_int_equal(waitpid(pid, &status, 0), pid);
    assert_true(WIFSIGNALED(status));
    assert_int_equal(WTERMSIG(status), SIGALRM);
}

// --- keep_fd_at (fd handed to the curl child) ---

static void test_keep_fd_at_clears_cloexec_in_place(void **state) {
    (void)state;
    // The memfd is created with MFD_CLOEXEC and may itself be fd 9: then
    // dup2 is not used, and the flag must still be cleared.
    int fd = memfd_create("ps-test", MFD_CLOEXEC);
    assert_true(fd >= 0);
    assert_true(fcntl(fd, F_GETFD) & FD_CLOEXEC);
    assert_int_equal(keep_fd_at(fd, fd), 0);
    assert_false(fcntl(fd, F_GETFD) & FD_CLOEXEC);
    close(fd);
}

static void test_keep_fd_at_dups_to_target(void **state) {
    (void)state;
    int fd = memfd_create("ps-test", MFD_CLOEXEC);
    assert_true(fd >= 0);
    int target = fd + 7;
    assert_int_equal(keep_fd_at(fd, target), 0);
    assert_true(fcntl(target, F_GETFD) >= 0);
    assert_false(fcntl(target, F_GETFD) & FD_CLOEXEC);
    close(target);
    close(fd);
}

// --- sudo events ---

static ps_sudo_cmd_t make_sudo(ps_sudo_detail_t detail) {
    ps_sudo_cmd_t c;
    assert_int_equal(
        ps_parse_sudo_line("   alice : TTY=pts/0 ; PWD=/home/alice ; "
                           "USER=root ; COMMAND=/usr/bin/mysql -u root "
                           "-phunter2 db",
                           detail, &c),
        0);
    c.pid = 4242;
    c.uid = 1000;
    c.timestamp_usec = 1700000000000000ULL;
    snprintf(c.hostname, sizeof(c.hostname), "web-01");
    snprintf(c.event_id, sizeof(c.event_id), "abc-1");
    return c;
}

static void test_sudo_json_program(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_sudo_cmd_t c = make_sudo(PS_SUDO_DETAIL_PROGRAM);
    char buf[PS_SUDO_JSON_MAX];
    format_sudo_json(&cfg, PS_SUDO_EV_COMMAND, &c, "abc-1", buf, sizeof(buf));
    assert_string_equal(
        buf, "{\"@timestamp\":\"2023-11-14T22:13:20+0000\","
             "\"event\":{\"id\":\"abc-1\",\"action\":\"sudo_command\","
             "\"category\":[\"process\"],\"kind\":\"event\","
             "\"outcome\":\"success\",\"severity\":3,\"module\":\"pamsignal\","
             "\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"web-01\"},"
             "\"user\":{\"name\":\"alice\",\"target\":{\"name\":\"root\"}},"
             "\"service\":{\"name\":\"sudo\"},"
             "\"process\":{\"pid\":4242,\"user\":{\"id\":\"1000\"},"
             "\"executable\":\"/usr/bin/mysql\"},"
             "\"pamsignal\":{\"event_type\":\"SUDO_COMMAND\","
             "\"sudo\":{\"detail\":\"program\",\"tty\":\"pts/0\"},"
             "\"secret_rules\":[\"secret_option\"]}}");
    assert_null(strstr(buf, "hunter2"));
}

static void test_sudo_json_redacted_and_full(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    char buf[PS_SUDO_JSON_MAX];
    ps_sudo_cmd_t c = make_sudo(PS_SUDO_DETAIL_REDACTED);
    format_sudo_json(&cfg, PS_SUDO_EV_COMMAND, &c, "abc-1", buf, sizeof(buf));
    assert_non_null(
        strstr(buf, "\"command_line\":\"/usr/bin/mysql -u root -p[REDACTED] "
                    "db\",\"working_directory\":\"/home/alice\"}"));
    assert_non_null(strstr(buf, "\"detail\":\"redacted\""));
    assert_null(strstr(buf, "hunter2"));

    c = make_sudo(PS_SUDO_DETAIL_FULL);
    format_sudo_json(&cfg, PS_SUDO_EV_COMMAND, &c, "abc-1", buf, sizeof(buf));
    assert_non_null(strstr(buf, "-phunter2 db\""));
    assert_non_null(strstr(buf, "\"detail\":\"full\""));
}

static void test_sudo_json_denied_and_forged(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    char buf[PS_SUDO_JSON_MAX];
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line("bob : user NOT in sudoers ; "
                                        "TTY=pts/1 ; PWD=/ ; USER=root ; "
                                        "COMMAND=/bin/sh",
                                        PS_SUDO_DETAIL_PROGRAM, &c),
                     0);
    format_sudo_json(&cfg, PS_SUDO_EV_DENIED, &c, "d-1", buf, sizeof(buf));
    assert_non_null(strstr(
        buf, "\"category\":[\"authentication\",\"intrusion_detection\"],"
             "\"kind\":\"alert\",\"outcome\":\"failure\",\"severity\":8"));
    assert_non_null(strstr(buf, "},\"reason\":\"not_in_sudoers\"}}"));

    assert_int_equal(ps_parse_sudo_line("alice : PWD=/x ; USER=a ; "
                                        "COMMAND=/b ; USER=root ; "
                                        "COMMAND=/bin/sh",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_FORGED);
    format_sudo_json(&cfg, PS_SUDO_EV_FORGED, &c, "f-1", buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"user\":{\"name\":\"alice\"},"));
    assert_null(strstr(buf, "target"));
    assert_null(strstr(buf, "executable"));
    assert_null(strstr(buf, "command_line"));
    assert_non_null(strstr(buf, "\"event_type\":\"SUDO_LOG_FORGED\""));
}

// The longest fields, every byte needing an escape, still give a complete
// object within PS_SUDO_JSON_MAX.
static void test_sudo_json_worst_case(void **state) {
    (void)state;
    char quotes[64];
    memset(quotes, '"', sizeof(quotes) - 1);
    quotes[sizeof(quotes) - 1] = '\0';
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, quotes, quotes);

    ps_sudo_cmd_t c;
    memset(&c, 0, sizeof(c));
    c.status = PS_SUDO_DENIED;
    c.reason = PS_SUDO_REASON_NOT_ON_HOST;
    c.detail = PS_SUDO_DETAIL_FULL;
    c.truncated = 1;
    c.secret_rules = PS_SECRET_ALL;
    memset(c.actor, '"', sizeof(c.actor) - 1);
    memset(c.target, '"', sizeof(c.target) - 1);
    memset(c.tty, '"', sizeof(c.tty) - 1);
    memset(c.cwd, '"', sizeof(c.cwd) - 1);
    memset(c.env, '"', sizeof(c.env) - 1);
    memset(c.program, '"', sizeof(c.program) - 1);
    memset(c.args, '"', sizeof(c.args) - 1);
    memset(c.hostname, '"', sizeof(c.hostname) - 1);
    char id[PS_EVENT_ID_MAX];
    memset(id, 'a', sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';

    char buf[PS_SUDO_JSON_MAX];
    for (int k = 0; k < PS_SUDO_EV_COUNT; k++) {
        format_sudo_json(&cfg, (ps_sudo_event_t)k, &c, id, buf, sizeof(buf));
        assert_true(strlen(buf) > 0);
        assert_int_equal(buf[strlen(buf) - 1], '}');
        assert_non_null(strstr(buf, "\\\"\"}}"));
        assert_non_null(strstr(buf, "\"truncated\":true"));
    }
    // Too small a buffer gives nothing rather than broken JSON.
    format_sudo_json(&cfg, PS_SUDO_EV_DENIED, &c, id, buf, 2048);
    assert_string_equal(buf, "");
}

static void test_sudo_text(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", NULL);
    ps_sudo_cmd_t c = make_sudo(PS_SUDO_DETAIL_FULL);
    char buf[2048];
    format_sudo_text(&cfg, PS_SUDO_EV_SECRET, &c, buf, sizeof(buf));
    assert_string_equal(buf, "[WARN]   auth.secret_on_command_line "
                             "actor=alice target=root program=/usr/bin/mysql "
                             "rules=secret_option host=web-01 pid=4242 "
                             "ts=2023-11-14T22:13:20+0000 provider=aws");
    // Chat text never carries the arguments, whatever the detail level.
    assert_null(strstr(buf, "hunter2"));

    c.status = PS_SUDO_DENIED;
    c.reason = PS_SUDO_REASON_NOT_ALLOWED;
    format_sudo_text(&cfg, PS_SUDO_EV_DENIED, &c, buf, sizeof(buf));
    assert_non_null(strstr(buf, "[ALERT]  auth.sudo_denied actor=alice "
                                "target=root reason=command_not_allowed "
                                "program=/usr/bin/mysql host=web-01"));
    format_sudo_text(&cfg, PS_SUDO_EV_FORGED, &c, buf, sizeof(buf));
    assert_string_equal(buf, "[ALERT]  auth.sudo_log_forged actor=alice "
                             "host=web-01 pid=4242 "
                             "ts=2023-11-14T22:13:20+0000 provider=aws");
}

static void test_sudo_pretty(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_sudo_cmd_t c = make_sudo(PS_SUDO_DETAIL_FULL);
    ps_pretty_msg_t m;
    build_pretty_sudo(&cfg, PS_SUDO_EV_SECRET, &c, &m);
    assert_string_equal(m.title, "Secret on the command line");
    assert_non_null(m.note);
    char buf[PS_CHAT_TEXT_MAX];
    assert_int_equal(render_pretty(&m, PS_MARKUP_TELEGRAM, buf, sizeof(buf)),
                     0);
    assert_non_null(strstr(buf, "<b>Rules:</b> <code>secret_option</code>"));
    assert_non_null(strstr(buf, "<b>Program:</b> <code>/usr/bin/mysql</code>"));
    assert_null(strstr(buf, "hunter2"));

    build_pretty_sudo(&cfg, PS_SUDO_EV_FORGED, &c, &m);
    assert_string_equal(m.title, "Forged sudo log line");
    for (int i = 0; i < m.row_count; i++)
        assert_string_not_equal(m.rows[i].label, "Program");
}

// --- Fail2Ban ---

static ps_f2b_event_t make_f2b_ban(void) {
    ps_f2b_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.action = PS_F2B_BAN;
    snprintf(ev.jail, sizeof(ev.jail), "sshd");
    snprintf(ev.ip, sizeof(ev.ip), "203.0.113.7");
    ev.failures = 5;
    ev.bantime_sec = 600;
    return ev;
}

static void test_f2b_json_ban(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", NULL);
    ps_f2b_event_t ev = make_f2b_ban();
    char buf[2048];
    format_f2b_json(&cfg, &ev, "abc-ban", "web-01", 1700000000000000ULL, buf,
                    sizeof(buf));
    assert_string_equal(
        buf, "{\"@timestamp\":\"2023-11-14T22:13:20+0000\","
             "\"event\":{\"id\":\"abc-ban\",\"action\":\"ip_banned\","
             "\"category\":[\"network\",\"intrusion_detection\"],"
             "\"kind\":\"event\",\"outcome\":\"unknown\",\"severity\":3,"
             "\"module\":\"pamsignal\",\"dataset\":\"pamsignal.events\"},"
             "\"host\":{\"hostname\":\"web-01\"},"
             "\"source\":{\"ip\":\"203.0.113.7\"},"
             "\"pamsignal\":{\"event_type\":\"IP_BANNED\","
             "\"fail2ban\":{\"jail\":\"sshd\",\"failures\":5,"
             "\"bantime_sec\":600,\"restored\":false}},"
             "\"labels\":{\"provider\":\"aws\"}}");

    // Permanent, restored, failures unknown.
    ev.failures = -1;
    ev.bantime_sec = -1;
    ev.restored = 1;
    format_f2b_json(&cfg, &ev, NULL, "web-01", 1700000000000000ULL, buf,
                    sizeof(buf));
    assert_non_null(strstr(buf, "\"fail2ban\":{\"jail\":\"sshd\","
                                "\"bantime_sec\":-1,\"restored\":true}}"));
    assert_null(strstr(buf, "\"failures\""));
    assert_null(strstr(buf, "\"id\""));

    ev.bantime_sec = PS_F2B_BANTIME_UNKNOWN;
    format_f2b_json(&cfg, &ev, NULL, "web-01", 1700000000000000ULL, buf,
                    sizeof(buf));
    assert_null(strstr(buf, "\"bantime_sec\""));
}

static void test_f2b_json_unban(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_f2b_event_t ev = make_f2b_ban();
    ev.action = PS_F2B_UNBAN;
    char buf[2048];
    format_f2b_json(&cfg, &ev, NULL, "web\"01", 1700000000000000ULL, buf,
                    sizeof(buf));
    assert_non_null(strstr(buf, "\"action\":\"ip_unbanned\""));
    assert_non_null(strstr(buf, "\"event_type\":\"IP_UNBANNED\""));
    assert_non_null(strstr(buf, "\"fail2ban\":{\"jail\":\"sshd\"}}"));
    assert_non_null(strstr(buf, "\"hostname\":\"web\\\"01\""));
    assert_null(strstr(buf, "\"restored\""));
    assert_int_equal(buf[strlen(buf) - 1], '}');

    // Too small a buffer gives nothing rather than broken JSON.
    format_f2b_json(&cfg, &ev, NULL, "web-01", 1700000000000000ULL, buf, 64);
    assert_string_equal(buf, "");
}

static ps_f2b_ban_info_t make_ban_info(int still) {
    ps_f2b_ban_info_t b;
    memset(&b, 0, sizeof(b));
    snprintf(b.jail, sizeof(b.jail), "sshd");
    b.banned_usec = 1699999000000000ULL; // 2023-11-14T21:56:40+0000
    b.still_banned = still;
    b.ended_usec = still ? 0 : 1699999600000000ULL; // 22:06:40
    return b;
}

static void test_banned_login_text(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, "aws", NULL);
    ps_pam_event_t e = make_login_with_key();
    ps_f2b_ban_info_t b = make_ban_info(1);
    char buf[1024];
    format_banned_login_text(&cfg, &e, &b, buf, sizeof(buf));
    assert_string_equal(
        buf, "[CRIT]   auth.login_from_banned_ip user=alice src=192.0.2.1:22 "
             "jail=sshd banned=2023-11-14T21:56:40+0000 ban_end=active "
             "host=webserver01 service=sshd auth=publickey key=" TEST_FP
             " key_type=ED25519 pid=1234 ts=2023-11-14T22:13:20+0000 "
             "provider=aws");

    b = make_ban_info(0);
    b.banned_usec = 0;
    e = make_login_success();
    format_banned_login_text(&cfg, &e, &b, buf, sizeof(buf));
    assert_non_null(
        strstr(buf, "banned=unknown ban_end=2023-11-14T22:06:40+0000 host="));
    assert_null(strstr(buf, "key="));
}

static void test_banned_login_json(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_with_key();
    ps_f2b_ban_info_t b = make_ban_info(1);
    char buf[4096];
    format_banned_login_json(&cfg, "abc", &e, &b, 86400, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"event\":{\"id\":\"abc\","
                                "\"action\":\"login_from_banned_ip\","
                                "\"category\":[\"authentication\","
                                "\"intrusion_detection\"],"
                                "\"kind\":\"alert\",\"outcome\":\"success\","
                                "\"severity\":9,"));
    assert_non_null(
        strstr(buf, "\"source\":{\"ip\":\"192.0.2.1\",\"port\":22}"));
    assert_non_null(strstr(buf, "\"event_type\":\"LOGIN_FROM_BANNED_IP\""));
    assert_non_null(strstr(buf, "\"ssh_key\":{\"type\":\"ED25519\","
                                "\"fingerprint\":\"" TEST_FP "\"}"));
    assert_non_null(strstr(buf, "\"fail2ban\":{\"jail\":\"sshd\","
                                "\"banned_at\":\"2023-11-14T21:56:40+0000\","
                                "\"still_banned\":true,"
                                "\"window_sec\":86400}}}"));

    b = make_ban_info(0);
    b.banned_usec = 0;
    e = make_login_success();
    format_banned_login_json(&cfg, NULL, &e, &b, 3600, buf, sizeof(buf));
    assert_non_null(strstr(buf, "\"fail2ban\":{\"jail\":\"sshd\","
                                "\"still_banned\":false,"
                                "\"ended_at\":\"2023-11-14T22:06:40+0000\","
                                "\"window_sec\":3600}}}"));
    assert_null(strstr(buf, "\"ssh_key\""));
    assert_null(strstr(buf, "\"banned_at\""));
}

static void test_banned_login_json_worst_case(void **state) {
    (void)state;
    char quotes[64];
    memset(quotes, '"', sizeof(quotes) - 1);
    quotes[sizeof(quotes) - 1] = '\0';
    ps_config_t cfg;
    make_cfg_with_labels(&cfg, quotes, quotes);
    ps_pam_event_t e = make_login_with_key();
    memset(e.username, '"', sizeof(e.username) - 1);
    memset(e.hostname, '"', sizeof(e.hostname) - 1);
    memset(e.ssh_key_type, '"', sizeof(e.ssh_key_type) - 1);
    memset(e.ssh_key_fingerprint, '"', sizeof(e.ssh_key_fingerprint) - 1);
    memset(e.source_ip, '9', sizeof(e.source_ip) - 1);
    e.port = 65535;
    e.pid = 2147483647;
    ps_f2b_ban_info_t b = make_ban_info(0);
    memset(b.jail, 'j', sizeof(b.jail) - 1);
    char id[PS_EVENT_ID_MAX];
    memset(id, 'a', sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';

    char buf[4096];
    format_banned_login_json(&cfg, id, &e, &b, PS_MAX_BANNED_IP_WINDOW_SEC, buf,
                             sizeof(buf));
    assert_true(strlen(buf) > 0);
    assert_int_equal(buf[strlen(buf) - 1], '}');
    assert_non_null(strstr(buf, "\"window_sec\":2592000}"));
}

static void test_banned_login_pretty(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_pam_event_t e = make_login_with_key();
    ps_f2b_ban_info_t b = make_ban_info(1);
    ps_pretty_msg_t m;
    build_pretty_banned_login(&cfg, &e, &b, &m);
    assert_string_equal(m.title, "Login from a banned IP");
    assert_string_equal(m.note, "Fail2Ban still bans this address");
    char buf[PS_CHAT_TEXT_MAX];
    assert_int_equal(render_pretty(&m, PS_MARKUP_TELEGRAM, buf, sizeof(buf)),
                     0);
    assert_non_null(strstr(
        buf, "<b>Ban:</b> <code>sshd since 2023-11-14 21:56 +0000, still "
             "active</code>"));
    assert_non_null(strstr(buf, "<b>Key:</b>"));

    b = make_ban_info(0);
    b.banned_usec = 0;
    build_pretty_banned_login(&cfg, &e, &b, &m);
    assert_string_equal(m.note, "Fail2Ban banned this address before");
    assert_int_equal(render_pretty(&m, PS_MARKUP_TELEGRAM, buf, sizeof(buf)),
                     0);
    assert_non_null(strstr(
        buf, "<b>Ban:</b> <code>sshd, unknown to 2023-11-14 22:06 +0000"));
    assert_true(m.row_count <= PS_PRETTY_MAX_ROWS);
}

// Turned off, or no channel set: nothing is sent and nothing crashes.
static void test_notify_fail2ban_no_channels(void **state) {
    (void)state;
    ps_config_t cfg;
    make_cfg_default(&cfg);
    ps_f2b_event_t ev = make_f2b_ban();
    ps_notify_fail2ban(&cfg, &ev, NULL, "web-01", 1700000000000000ULL);
    ps_notify_fail2ban(&cfg, NULL, NULL, "web-01", 1700000000000000ULL);
    ps_pam_event_t e = make_login_success();
    ps_f2b_ban_info_t b = make_ban_info(1);
    ps_notify_banned_ip_login(&cfg, NULL, &e, &b, 86400, 1);
    cfg.enable_notification_type &= ~PS_NOTIFY_BANNED_IP_LOGIN;
    ps_notify_banned_ip_login(&cfg, NULL, &e, &b, 86400, 1);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_keep_fd_at_clears_cloexec_in_place),
        cmocka_unit_test(test_keep_fd_at_dups_to_target),
        cmocka_unit_test(test_curl_argv_async_retries),
        cmocka_unit_test(test_curl_argv_drops_response_body),
        cmocka_unit_test(test_curl_argv_sync_modes_do_not_retry),
        cmocka_unit_test(test_curl_lifetime_alarm_survives_exec),
        // json_escape
        cmocka_unit_test(test_json_escape_plain),
        cmocka_unit_test(test_json_escape_quotes),
        cmocka_unit_test(test_json_escape_backslash),
        cmocka_unit_test(test_json_escape_control_chars),
        cmocka_unit_test(test_json_escape_low_control),
        cmocka_unit_test(test_json_escape_empty),
        cmocka_unit_test(test_json_escape_truncation),
        // format_event_json
        cmocka_unit_test(test_format_event_json_login_failed),
        cmocka_unit_test(test_format_event_json_event_id),
        cmocka_unit_test(test_format_event_json_session_event_id),
        cmocka_unit_test(test_format_detection_json_event_id),
        cmocka_unit_test(test_format_heartbeat_json),
        cmocka_unit_test(test_format_event_id_json_rejects_unexpected),
        cmocka_unit_test(test_format_event_json_login_success),
        cmocka_unit_test(test_format_event_json_ssh_key),
        cmocka_unit_test(test_format_event_text_ssh_key),
        cmocka_unit_test(test_format_event_json_session_open),
        cmocka_unit_test(test_format_event_json_session_actor),
        cmocka_unit_test(test_format_event_json_with_provider),
        cmocka_unit_test(test_format_event_json_with_service_name),
        cmocka_unit_test(test_format_event_json_with_both_labels),
        cmocka_unit_test(test_format_event_json_special_chars_username),
        cmocka_unit_test(test_format_event_json_ipv6),
        // format_brute_json
        cmocka_unit_test(test_format_brute_json_basic),
        cmocka_unit_test(test_format_brute_json_with_labels),
        cmocka_unit_test(test_format_brute_json_ipv6),
        // format_local_brute_json
        cmocka_unit_test(test_format_local_brute_json_sudo),
        cmocka_unit_test(test_format_local_brute_json_su),
        cmocka_unit_test(test_format_local_brute_json_with_labels),
        // format_event_text
        cmocka_unit_test(test_format_event_text_login_failed),
        cmocka_unit_test(test_format_event_text_session_open),
        cmocka_unit_test(test_format_event_text_session_actor),
        cmocka_unit_test(test_format_event_text_with_context),
        // Public API smoke tests
        cmocka_unit_test(test_notify_event_no_channels),
        cmocka_unit_test(test_notify_brute_no_channels),
        cmocka_unit_test(test_notify_local_brute_no_channels),
        cmocka_unit_test(test_format_json_labels_worst_case_not_truncated),
        cmocka_unit_test(test_pretty_event_rows),
        cmocka_unit_test(test_pretty_event_ssh_key_row),
        cmocka_unit_test(test_sudo_json_program),
        cmocka_unit_test(test_sudo_json_redacted_and_full),
        cmocka_unit_test(test_sudo_json_denied_and_forged),
        cmocka_unit_test(test_sudo_json_worst_case),
        cmocka_unit_test(test_f2b_json_ban),
        cmocka_unit_test(test_f2b_json_unban),
        cmocka_unit_test(test_banned_login_text),
        cmocka_unit_test(test_banned_login_json),
        cmocka_unit_test(test_banned_login_json_worst_case),
        cmocka_unit_test(test_banned_login_pretty),
        cmocka_unit_test(test_notify_fail2ban_no_channels),
        cmocka_unit_test(test_sudo_text),
        cmocka_unit_test(test_sudo_pretty),
        cmocka_unit_test(test_pretty_sudo_session_rows),
        cmocka_unit_test(test_pretty_su_session_rows),
        cmocka_unit_test(test_pretty_session_titles_per_service),
        cmocka_unit_test(test_pretty_time_is_spaced),
        cmocka_unit_test(test_pretty_session_and_local_events_have_no_source),
        cmocka_unit_test(test_render_pretty_markup_per_platform),
        cmocka_unit_test(test_render_pretty_note_line),
        cmocka_unit_test(test_render_pretty_neutralises_hostile_values),
        cmocka_unit_test(test_render_pretty_control_chars_and_empty_value),
        cmocka_unit_test(test_render_pretty_overflow_reported),
        cmocka_unit_test(test_pretty_rows_capped),
        cmocka_unit_test(test_sb_put_entity_escaped),
        cmocka_unit_test(test_notify_pretty_no_channels),
        cmocka_unit_test(test_utf8_decode),
        cmocka_unit_test(test_json_escape_replaces_invalid_utf8),
        cmocka_unit_test(test_json_escape_reports_truncation),
        cmocka_unit_test(test_value_strips_layout_controls),
        cmocka_unit_test(test_value_keeps_legitimate_unicode),
        cmocka_unit_test(test_render_compact_is_one_code_span),
        cmocka_unit_test(test_render_compact_keeps_links_and_mentions_inert),
        cmocka_unit_test(test_property_no_input_escapes_its_code_span),
        cmocka_unit_test(test_teams_card_pretty_shape),
        cmocka_unit_test(test_teams_card_compact),
        cmocka_unit_test(test_teams_card_neutralises_hostile_values),
        cmocka_unit_test(test_teams_card_overflow_reported),
        cmocka_unit_test(test_property_teams_card_is_always_safe),
        cmocka_unit_test(test_format_login_after_failures_text),
        cmocka_unit_test(test_format_login_after_failures_json),
        cmocka_unit_test(test_format_login_after_failures_json_escapes),
        cmocka_unit_test(test_notify_login_after_failures_no_channels),
        cmocka_unit_test(test_format_test_text),
        cmocka_unit_test(test_format_test_json),
        cmocka_unit_test(test_notify_test_no_channels),
        cmocka_unit_test(test_notify_event_cooldown_repeat),
        cmocka_unit_test(test_cooldown_same_key_suppressed_then_released),
        cmocka_unit_test(test_cooldown_other_user_or_source_not_suppressed),
        cmocka_unit_test(test_cooldown_zero_never_suppresses),
        cmocka_unit_test(test_cooldown_full_table_evicts_oldest),
        // enable_notification_type gating
        cmocka_unit_test(test_event_notify_bit_mapping),
        cmocka_unit_test(test_notify_event_gated_off),
        cmocka_unit_test(test_notify_event_gated_on),
        cmocka_unit_test(test_notify_event_unknown_type_never_dispatches),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
