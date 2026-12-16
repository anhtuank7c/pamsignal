// Tests for the brute-force tracker in journal_watch.c.
//
// We #include the source file directly so the suite can inspect file-static
// state (fail_table, fail_table_count, fail_table_capacity) and call the
// file-static ps_track_failed_login helper without having to expose them in
// the public header. The matching meson target therefore must NOT also link
// src/journal_watch.c; that would yield duplicate symbols.

#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

// Stubs for the signal-handler flags defined in init.c. The tests never
// invoke ps_journal_watch_run() (which is the only consumer), but the linker
// still wants definitions for these externs referenced through init.h.
volatile sig_atomic_t running = 0;
volatile sig_atomic_t reload_requested = 0;

// Include-the-source-file pattern lets us drive file-static fail_table state
// and ps_track_failed_login without exposing them in the public header.
// NOLINTNEXTLINE(bugprone-suspicious-include)
#include "../src/journal_watch.c"

// --- Fixtures ---

static void setup_config(int threshold, int window_sec, int max_ips,
                         int cooldown_sec) {
    ps_config_defaults(&g_config);
    g_config.fail_threshold = threshold;
    g_config.fail_window_sec = window_sec;
    g_config.max_tracked_ips = max_ips;
    g_config.alert_cooldown_sec = cooldown_sec;
}

static ps_pam_event_t make_failed_login(const char *ip, const char *user,
                                        uint64_t ts_usec) {
    ps_pam_event_t e;
    memset(&e, 0, sizeof(e));
    e.type = PS_EVENT_LOGIN_FAILED;
    e.auth_method = PS_AUTH_PASSWORD;
    e.service = PS_SERVICE_SSHD;
    snprintf(e.username, sizeof(e.username), "%s", user);
    snprintf(e.source_ip, sizeof(e.source_ip), "%s", ip);
    e.timestamp_usec = ts_usec;
    return e;
}

// sudo/su auth-failure event with no rhost. The tracker keys on ruser
// (event.username) when service is sudo/su and source_ip is empty.
static ps_pam_event_t make_failed_sudo(const char *actor, const char *target,
                                       uint64_t ts_usec) {
    ps_pam_event_t e;
    memset(&e, 0, sizeof(e));
    e.type = PS_EVENT_LOGIN_FAILED;
    e.auth_method = PS_AUTH_PASSWORD;
    e.service = PS_SERVICE_SUDO;
    snprintf(e.username, sizeof(e.username), "%s", actor);
    snprintf(e.target_username, sizeof(e.target_username), "%s", target);
    e.timestamp_usec = ts_usec;
    return e;
}

static int teardown(void **state) {
    (void)state;
    free(fail_table);
    fail_table = NULL;
    fail_table_count = 0;
    fail_table_capacity = 0;
    return 0;
}

// --- ps_fail_table_init ---

static void test_init_zero_capacity_rejected(void **state) {
    (void)state;
    assert_int_equal(ps_fail_table_init(0), PS_ERR_INIT);
}

static void test_init_negative_capacity_rejected(void **state) {
    (void)state;
    assert_int_equal(ps_fail_table_init(-1), PS_ERR_INIT);
}

static void test_init_positive_capacity(void **state) {
    (void)state;
    assert_int_equal(ps_fail_table_init(8), PS_OK);
    assert_non_null(fail_table);
    assert_int_equal(fail_table_capacity, 8);
    assert_int_equal(fail_table_count, 0);
}

static void test_init_preserves_previous_table(void **state) {
    (void)state;
    assert_int_equal(ps_fail_table_init(4), PS_OK);
    setup_config(3, 60, 4, 0);
    ps_pam_event_t e = make_failed_login("192.0.2.1", "alice", 1000000);
    ps_track_failed_login(&e);
    assert_int_equal(fail_table_count, 1);

    // Reinit with a different capacity must preserve the table.
    assert_int_equal(ps_fail_table_init(16), PS_OK);
    assert_int_equal(fail_table_capacity, 16);
    assert_int_equal(fail_table_count, 1);
    assert_string_equal(fail_table[0].key, "192.0.2.1");
}

// --- ps_track_failed_login: counting ---

static void test_track_first_attempt_creates_entry(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    ps_pam_event_t e = make_failed_login("192.0.2.1", "alice", 1000000);
    ps_track_failed_login(&e);

    assert_int_equal(fail_table_count, 1);
    assert_string_equal(fail_table[0].key, "192.0.2.1");
    assert_int_equal(fail_table[0].count, 1);
    assert_int_equal(fail_table[0].first_attempt_usec, 1000000);
}

static void test_track_increments_for_same_ip(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    for (int i = 0; i < 3; i++) {
        ps_pam_event_t e = make_failed_login(
            "192.0.2.1", "alice", 1000000ULL + (uint64_t)i * 1000000);
        ps_track_failed_login(&e);
    }

    assert_int_equal(fail_table_count, 1);
    assert_int_equal(fail_table[0].count, 3);
}

static void test_track_separates_ips(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    ps_pam_event_t e1 = make_failed_login("192.0.2.1", "alice", 1000000);
    ps_pam_event_t e2 = make_failed_login("192.0.2.2", "bob", 2000000);
    ps_pam_event_t e3 = make_failed_login("192.0.2.1", "alice", 3000000);

    ps_track_failed_login(&e1);
    ps_track_failed_login(&e2);
    ps_track_failed_login(&e3);

    assert_int_equal(fail_table_count, 2);
    // Order matches insertion: 192.0.2.1 first.
    assert_string_equal(fail_table[0].key, "192.0.2.1");
    assert_int_equal(fail_table[0].count, 2);
    assert_string_equal(fail_table[1].key, "192.0.2.2");
    assert_int_equal(fail_table[1].count, 1);
}

static void test_track_skips_empty_ip(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    ps_pam_event_t e = make_failed_login("", "alice", 1000000);
    ps_track_failed_login(&e);

    assert_int_equal(fail_table_count, 0);
}

// --- ps_track_failed_login: window expiration ---

static void test_track_window_expires_resets_counter(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0); // 60-second window
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    uint64_t t0 = 1000000;
    uint64_t t_outside_window = t0 + (61ULL * 1000000); // 61 seconds later

    ps_pam_event_t e1 = make_failed_login("192.0.2.1", "alice", t0);
    ps_pam_event_t e2 = make_failed_login("192.0.2.1", "alice", t0 + 1000000);
    ps_pam_event_t e3 =
        make_failed_login("192.0.2.1", "alice", t_outside_window);

    ps_track_failed_login(&e1);
    ps_track_failed_login(&e2);
    assert_int_equal(fail_table[0].count, 2);

    ps_track_failed_login(&e3);
    // Window expired: counter restarts at 1 with first_attempt = e3 time.
    assert_int_equal(fail_table[0].count, 1);
    assert_int_equal(fail_table[0].first_attempt_usec, t_outside_window);
}

// --- Threshold + per-IP cooldown ---

static void test_track_threshold_resets_count_and_arms_cooldown(void **state) {
    (void)state;
    setup_config(3, 60, 8, 60);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    uint64_t t0 = 1000000;
    for (int i = 0; i < 3; i++) {
        ps_pam_event_t e =
            make_failed_login("192.0.2.1", "alice", t0 + (uint64_t)i * 1000000);
        ps_track_failed_login(&e);
    }

    // Threshold reached: count is reset to 0 and the cooldown timestamp is
    // armed at the breaching event's timestamp.
    assert_int_equal(fail_table[0].count, 0);
    assert_int_equal(fail_table[0].last_brute_alert_usec, t0 + 2ULL * 1000000);
    assert_int_equal(fail_table[0].first_attempt_usec, t0 + 2ULL * 1000000);
}

static void test_track_per_ip_cooldown_suppresses_repeat_alert(void **state) {
    (void)state;
    setup_config(2, 60, 8, 60); // threshold=2, cooldown=60s
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    uint64_t t0 = 1000000;
    // First breach.
    ps_pam_event_t e1 = make_failed_login("192.0.2.1", "alice", t0);
    ps_pam_event_t e2 = make_failed_login("192.0.2.1", "alice", t0 + 1000000);
    ps_track_failed_login(&e1);
    ps_track_failed_login(&e2);
    uint64_t alert_ts_after_first_breach = fail_table[0].last_brute_alert_usec;
    assert_int_equal(alert_ts_after_first_breach, t0 + 1000000);

    // Two more attempts well within cooldown (10s later): second breach.
    uint64_t t_within_cooldown = t0 + 10ULL * 1000000;
    ps_pam_event_t e3 =
        make_failed_login("192.0.2.1", "alice", t_within_cooldown);
    ps_pam_event_t e4 =
        make_failed_login("192.0.2.1", "alice", t_within_cooldown + 1000000);
    ps_track_failed_login(&e3);
    ps_track_failed_login(&e4);

    // Cooldown gate held: last_brute_alert_usec must NOT have advanced.
    assert_int_equal(fail_table[0].last_brute_alert_usec,
                     alert_ts_after_first_breach);
}

static void test_track_per_ip_cooldown_releases_after_window(void **state) {
    (void)state;
    setup_config(2, 600, 8, 60); // threshold=2, cooldown=60s
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    uint64_t t0 = 1000000;
    ps_track_failed_login(&(ps_pam_event_t){.type = PS_EVENT_LOGIN_FAILED,
                                            .source_ip = "192.0.2.1",
                                            .timestamp_usec = t0});
    ps_track_failed_login(&(ps_pam_event_t){.type = PS_EVENT_LOGIN_FAILED,
                                            .source_ip = "192.0.2.1",
                                            .timestamp_usec = t0 + 1000000});
    uint64_t first_alert = fail_table[0].last_brute_alert_usec;

    // Breach again outside cooldown window (61s later).
    uint64_t t_after_cooldown = t0 + 61ULL * 1000000;
    ps_track_failed_login(
        &(ps_pam_event_t){.type = PS_EVENT_LOGIN_FAILED,
                          .source_ip = "192.0.2.1",
                          .timestamp_usec = t_after_cooldown});
    ps_track_failed_login(
        &(ps_pam_event_t){.type = PS_EVENT_LOGIN_FAILED,
                          .source_ip = "192.0.2.1",
                          .timestamp_usec = t_after_cooldown + 1000000});

    // Cooldown released: last_brute_alert_usec advanced to the new breach.
    assert_int_not_equal(fail_table[0].last_brute_alert_usec, first_alert);
    assert_int_equal(fail_table[0].last_brute_alert_usec,
                     t_after_cooldown + 1000000);
}

// --- Eviction when capacity full ---

static void test_track_evicts_oldest_when_full(void **state) {
    (void)state;
    setup_config(10, 600, 3, 0); // capacity = 3
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    uint64_t t = 1000000;
    ps_pam_event_t e1 = make_failed_login("192.0.2.1", "a", t);
    ps_pam_event_t e2 = make_failed_login("192.0.2.2", "b", t + 1000000);
    ps_pam_event_t e3 = make_failed_login("192.0.2.3", "c", t + 2000000);
    ps_track_failed_login(&e1);
    ps_track_failed_login(&e2);
    ps_track_failed_login(&e3);
    assert_int_equal(fail_table_count, 3);

    // Touch entry 0 so its last_attempt is fresher than entries 1 and 2.
    ps_pam_event_t e1_again = make_failed_login("192.0.2.1", "a", t + 3000000);
    ps_track_failed_login(&e1_again);

    // New IP arrives; table is full, oldest by last_attempt_usec is 192.0.2.2.
    ps_pam_event_t e4 = make_failed_login("192.0.2.4", "d", t + 4000000);
    ps_track_failed_login(&e4);

    // Capacity unchanged; 192.0.2.2 must be gone.
    assert_int_equal(fail_table_count, 3);
    int found_evicted_victim = 0;
    int found_new_entry = 0;
    for (int i = 0; i < fail_table_count; i++) {
        if (strcmp(fail_table[i].key, "192.0.2.2") == 0)
            found_evicted_victim = 1;
        if (strcmp(fail_table[i].key, "192.0.2.4") == 0)
            found_new_entry = 1;
    }
    assert_int_equal(found_evicted_victim, 0);
    assert_int_equal(found_new_entry, 1);
}

// --- ps_track_failed_login: sudo/su local-actor path ---

static void test_track_sudo_first_attempt_creates_local_entry(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    ps_pam_event_t e = make_failed_sudo("alice", "root", 1000000);
    ps_track_failed_login(&e);

    assert_int_equal(fail_table_count, 1);
    assert_int_equal(fail_table[0].key_type, PS_FAIL_KEY_LOCAL_USER);
    assert_string_equal(fail_table[0].key, "alice");
    assert_string_equal(fail_table[0].target_username, "root");
    assert_int_equal(fail_table[0].service, PS_SERVICE_SUDO);
    assert_int_equal(fail_table[0].count, 1);
}

static void test_track_sudo_increments_for_same_actor(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    for (int i = 0; i < 4; i++) {
        ps_pam_event_t e = make_failed_sudo("alice", "root",
                                            1000000ULL + (uint64_t)i * 1000000);
        ps_track_failed_login(&e);
    }

    assert_int_equal(fail_table_count, 1);
    assert_int_equal(fail_table[0].count, 4);
}

// An IP "alice" (contrived but legal as a string) and a sudo actor "alice"
// share their string but key_type makes them distinct entries. This guards
// against a future regression where the tuple comparison drops to
// string-only.
static void test_track_ip_and_local_user_do_not_collide(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    ps_pam_event_t ip_event = make_failed_login("alice", "root", 1000000);
    // Bypass is_valid_ip on the synthetic IP: make_failed_login already
    // copied it verbatim, and ps_track_failed_login doesn't re-validate.
    ps_pam_event_t sudo_event = make_failed_sudo("alice", "root", 2000000);

    ps_track_failed_login(&ip_event);
    ps_track_failed_login(&sudo_event);

    assert_int_equal(fail_table_count, 2);

    int saw_ip = 0, saw_local = 0;
    for (int i = 0; i < fail_table_count; i++) {
        if (fail_table[i].key_type == PS_FAIL_KEY_IP &&
            strcmp(fail_table[i].key, "alice") == 0)
            saw_ip = 1;
        if (fail_table[i].key_type == PS_FAIL_KEY_LOCAL_USER &&
            strcmp(fail_table[i].key, "alice") == 0)
            saw_local = 1;
    }
    assert_int_equal(saw_ip, 1);
    assert_int_equal(saw_local, 1);
}

static void test_track_sudo_threshold_resets_and_arms_cooldown(void **state) {
    (void)state;
    setup_config(3, 60, 8, 60);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    uint64_t t0 = 1000000;
    for (int i = 0; i < 3; i++) {
        ps_pam_event_t e =
            make_failed_sudo("alice", "root", t0 + (uint64_t)i * 1000000);
        ps_track_failed_login(&e);
    }

    // Threshold (3) crossed → count zeroed, cooldown armed, alert fired.
    assert_int_equal(fail_table_count, 1);
    assert_int_equal(fail_table[0].count, 0);
    assert_int_not_equal(fail_table[0].last_brute_alert_usec, 0);
}

// Empty username AND empty source IP for a sudo event must be skipped; the
// derive_fail_key contract is "must have a trackable identity."
static void test_track_skips_sudo_without_actor(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    ps_pam_event_t e;
    memset(&e, 0, sizeof(e));
    e.type = PS_EVENT_LOGIN_FAILED;
    e.service = PS_SERVICE_SUDO;
    e.timestamp_usec = 1000000;
    // username and source_ip both empty.
    ps_track_failed_login(&e);

    assert_int_equal(fail_table_count, 0);
}

// Sudo with rhost-as-IP exercises the IP path (via derive_fail_key), even
// though the service is sudo. The entry's key_type is IP and the alert
// payload would carry source.ip (the SSH→sudo chain case).
static void test_track_sudo_with_ip_keys_by_ip(void **state) {
    (void)state;
    setup_config(5, 60, 8, 0);
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    ps_pam_event_t e = make_failed_sudo("alice", "root", 1000000);
    snprintf(e.source_ip, sizeof(e.source_ip), "%s", "192.0.2.5");
    ps_track_failed_login(&e);

    assert_int_equal(fail_table_count, 1);
    assert_int_equal(fail_table[0].key_type, PS_FAIL_KEY_IP);
    assert_string_equal(fail_table[0].key, "192.0.2.5");
}

// --- Login-after-failures detection ---

static ps_pam_event_t make_login_success(const char *ip, const char *user,
                                         uint64_t ts_usec) {
    ps_pam_event_t e = make_failed_login(ip, user, ts_usec);
    e.type = PS_EVENT_LOGIN_SUCCESS;
    return e;
}

static void fail_n_times(const char *ip, int n, uint64_t t0) {
    for (int i = 0; i < n; i++) {
        ps_pam_event_t e =
            make_failed_login(ip, "root", t0 + (uint64_t)i * 1000000);
        ps_track_failed_login(&e);
    }
}

static void test_after_failures_flags_success_at_threshold(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 3;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 3, 1000000);
    assert_int_equal(fail_table[0].recent_fails, 3);

    ps_pam_event_t ok = make_login_success("192.0.2.1", "root", 5000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 1);
    // The run is cleared so a second login is not flagged again.
    assert_int_equal(fail_table[0].recent_fails, 0);
    ok.timestamp_usec = 6000000;
    assert_int_equal(ps_check_login_after_failures(&ok), 0);
}

static void test_after_failures_below_threshold_not_flagged(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 3;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 2, 1000000);
    ps_pam_event_t ok = make_login_success("192.0.2.1", "root", 5000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 0);
    // A legitimate success still ends the run: two more typos later must not
    // add up with the earlier two.
    assert_int_equal(fail_table[0].recent_fails, 0);
    fail_n_times("192.0.2.1", 2, 6000000);
    ok.timestamp_usec = 9000000;
    assert_int_equal(ps_check_login_after_failures(&ok), 0);
}

static void test_after_failures_other_ip_not_flagged(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 3;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 5, 1000000);
    ps_pam_event_t ok = make_login_success("192.0.2.2", "root", 7000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 0);
    // The attacker's run is untouched by someone else's login.
    assert_int_equal(fail_table[0].recent_fails, 5);
}

static void test_after_failures_stale_run_not_flagged(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 3;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 5, 1000000);
    // Last failure at t=5s; success more than fail_window_sec (60s) later.
    ps_pam_event_t ok = make_login_success("192.0.2.1", "root", 66000001);
    assert_int_equal(ps_check_login_after_failures(&ok), 0);
}

static void test_after_failures_disabled_when_threshold_zero(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 0;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 9, 1000000);
    ps_pam_event_t ok = make_login_success("192.0.2.1", "root", 10000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 0);
}

// The brute-force threshold zeroes `count` when it fires; the run length
// that feeds this detector must survive that, otherwise an attacker who
// trips the brute-force alert and then gets in would go unflagged.
static void test_after_failures_survives_brute_force_reset(void **state) {
    (void)state;
    setup_config(3, 60, 8, 0);
    g_config.success_after_fail_threshold = 3;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 3, 1000000);
    assert_int_equal(fail_table[0].count, 0);
    assert_int_equal(fail_table[0].recent_fails, 3);

    ps_pam_event_t ok = make_login_success("192.0.2.1", "root", 4000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 1);
}

static void test_after_failures_run_restarts_after_quiet_window(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 3;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 2, 1000000);
    // One more failure after a quiet gap longer than the window starts a new
    // run of length 1 rather than extending the old one to 3.
    ps_pam_event_t late = make_failed_login("192.0.2.1", "root", 100000000);
    ps_track_failed_login(&late);
    assert_int_equal(fail_table[0].recent_fails, 1);

    ps_pam_event_t ok = make_login_success("192.0.2.1", "root", 101000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 0);
}

static void test_after_failures_ignores_local_and_empty_ip(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 2;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    // A local sudo actor named like an IP must not be matched as one.
    for (int i = 0; i < 3; i++) {
        ps_pam_event_t e =
            make_failed_sudo("192.0.2.9", "root", 1000000 + (uint64_t)i);
        ps_track_failed_login(&e);
    }
    ps_pam_event_t ok = make_login_success("192.0.2.9", "root", 2000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 0);

    ps_pam_event_t no_ip = make_login_success("", "root", 2000000);
    assert_int_equal(ps_check_login_after_failures(&no_ip), 0);
}

// A holder of valid credentials looping fail,fail,fail,succeed must not be
// able to flood chat: the detection still returns 1 (journal entry written)
// but the chat cooldown timestamp only advances once the cooldown elapses.
static void test_after_failures_chat_alert_respects_cooldown(void **state) {
    (void)state;
    setup_config(10, 600, 8, 60);
    g_config.success_after_fail_threshold = 3;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);

    fail_n_times("192.0.2.1", 3, 1000000);
    ps_pam_event_t ok = make_login_success("192.0.2.1", "root", 5000000);
    assert_int_equal(ps_check_login_after_failures(&ok), 1);
    assert_int_equal(fail_table[0].last_after_fail_alert_usec, 5000000);

    // Second incident 10s later: inside the 60s cooldown.
    fail_n_times("192.0.2.1", 3, 12000000);
    ok.timestamp_usec = 15000000;
    assert_int_equal(ps_check_login_after_failures(&ok), 1);
    assert_int_equal(fail_table[0].last_after_fail_alert_usec, 5000000);

    // Third incident after the cooldown has elapsed: alerts again.
    fail_n_times("192.0.2.1", 3, 70000000);
    ok.timestamp_usec = 73000000;
    assert_int_equal(ps_check_login_after_failures(&ok), 1);
    assert_int_equal(fail_table[0].last_after_fail_alert_usec, 73000000);
}

// --- ps_dispatch_event: trusted sources still feed the trackers ---

static void test_dispatch_trusted_source_still_tracked(void **state) {
    (void)state;
    setup_config(10, 60, 8, 0);
    g_config.success_after_fail_threshold = 3;
    g_config.trusted_sources[0] =
        (ps_cidr_t){.family = AF_INET, .addr = {10}, .prefix_len = 8};
    g_config.trusted_sources_count = 1;
    assert_int_equal(ps_fail_table_init(g_config.max_tracked_ips), PS_OK);
    assert_int_equal(ps_config_ip_trusted(&g_config, "10.0.0.5"), 1);

    for (int i = 0; i < 4; i++) {
        ps_pam_event_t e = make_failed_login("10.0.0.5", "root",
                                             1000000 + (uint64_t)i * 1000000);
        ps_dispatch_event(&e);
    }
    assert_int_equal(fail_table_count, 1);
    assert_int_equal(fail_table[0].recent_fails, 4);

    // The success consumes the run, proving the detector ran for a trusted
    // source rather than being skipped along with the routine alert.
    ps_pam_event_t ok = make_login_success("10.0.0.5", "root", 6000000);
    ps_dispatch_event(&ok);
    assert_int_equal(fail_table[0].recent_fails, 0);
}

// --- ps_is_trusted_exe: anti-spoofing _EXE allowlist ----------------

static void test_trusted_exe_accepts_canonical_paths(void **state) {
    (void)state;
    // The five PAM-stack daemons whose auth-event format pamsignal parses,
    // each at the path Debian/Ubuntu/Fedora package them at.
    assert_int_equal(ps_is_trusted_exe("/usr/sbin/sshd"), 1);
    assert_int_equal(ps_is_trusted_exe("/usr/bin/sudo"), 1);
    assert_int_equal(ps_is_trusted_exe("/usr/bin/su"), 1);
    assert_int_equal(ps_is_trusted_exe("/usr/bin/login"), 1);
    assert_int_equal(ps_is_trusted_exe("/usr/lib/systemd/systemd-logind"), 1);
}

static void test_trusted_exe_accepts_sshd_session(void **state) {
    (void)state;
    // OpenSSH 9.8+ split: sshd-session is the per-connection auth process
    // that emits "Failed password" / "Accepted password" entries on Ubuntu
    // 26.04, Fedora 41+, Debian Trixie. Without this entry on the
    // allowlist, pamsignal silently drops every sshd auth event on those
    // distributions: the bug surfaced by tests/scenario.sh on 2026-05-03.
    assert_int_equal(ps_is_trusted_exe("/usr/sbin/sshd-session"), 1);
    assert_int_equal(ps_is_trusted_exe("/usr/lib/openssh/sshd-session"), 1);
}

static void test_trusted_exe_accepts_alternate_system_prefixes(void **state) {
    (void)state;
    // Older Debian / pre-/usr-merge installs and embedded distros put the
    // same binaries at /sbin, /bin, /lib paths.
    assert_int_equal(ps_is_trusted_exe("/sbin/sshd"), 1);
    assert_int_equal(ps_is_trusted_exe("/bin/login"), 1);
    assert_int_equal(ps_is_trusted_exe("/lib/systemd/systemd-logind"), 1);
    assert_int_equal(ps_is_trusted_exe("/lib64/openssh/sshd-session"), 1);
    assert_int_equal(ps_is_trusted_exe("/opt/openssh/bin/sshd"), 1);
}

static void test_trusted_exe_rejects_logger(void **state) {
    (void)state;
    // logger(1) is the canonical journal-injection tool. Its _EXE is
    // /usr/bin/logger which passes the path-prefix filter but fails the
    // basename allowlist.
    assert_int_equal(ps_is_trusted_exe("/usr/bin/logger"), 0);
}

static void test_trusted_exe_rejects_non_system_paths(void **state) {
    (void)state;
    // An attacker who can drop a binary into /tmp or $HOME and run it
    // cannot have its events trusted; the path prefix filter rejects.
    assert_int_equal(ps_is_trusted_exe("/tmp/sshd"), 0);
    assert_int_equal(ps_is_trusted_exe("/home/attacker/sshd"), 0);
    assert_int_equal(ps_is_trusted_exe("/var/tmp/sshd-session"), 0);
    assert_int_equal(ps_is_trusted_exe("/dev/shm/sudo"), 0);
}

static void test_trusted_exe_rejects_basename_imposters(void **state) {
    (void)state;
    // Path prefix passes, but the basename isn't an exact match for any
    // allowlisted daemon.
    assert_int_equal(ps_is_trusted_exe("/usr/bin/sshd-fake"), 0);
    assert_int_equal(ps_is_trusted_exe("/usr/bin/fakesshd"), 0);
    assert_int_equal(ps_is_trusted_exe("/usr/bin/sudoreplay"), 0);
    assert_int_equal(ps_is_trusted_exe("/usr/bin/su-helper"), 0);
    assert_int_equal(ps_is_trusted_exe("/usr/bin/login-helper"), 0);
    assert_int_equal(ps_is_trusted_exe("/usr/lib/systemd/systemd-loginctl"), 0);
}

static void test_trusted_exe_rejects_null_and_empty(void **state) {
    (void)state;
    assert_int_equal(ps_is_trusted_exe(NULL), 0);
    assert_int_equal(ps_is_trusted_exe(""), 0);
}

static void test_trusted_exe_rejects_paths_without_slash(void **state) {
    (void)state;
    // strrchr returning NULL was a real bug class, so make sure the
    // helper handles bare basenames defensively even though the call site
    // never produces them (journald always writes absolute paths).
    assert_int_equal(ps_is_trusted_exe("sshd"), 0);
    assert_int_equal(ps_is_trusted_exe("sshd-session"), 0);
}

// --- Startup gate (issue #52: no replay of pre-start entries) ---

static const sd_id128_t BOOT_A = {{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                   0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                                   0x0f, 0x10}};
static const sd_id128_t BOOT_B = {{0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                                   0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
                                   0xff, 0x00}};

static int teardown_gate(void **state) {
    (void)state;
    start_gate_armed = 0;
    start_boot_known = 0;
    start_mono_usec = 0;
    stale_skipped = 0;
    gate_run_fixed = 0;
    gate_run_usec = 0;
    return 0;
}

static void test_gate_drops_entry_before_start_same_boot(void **state) {
    (void)state;
    assert_int_equal(
        ps_entry_predates_start(BOOT_A, 4999999ULL, BOOT_A, 1, 5000000ULL), 1);
    assert_int_equal(ps_entry_predates_start(BOOT_A, 0, BOOT_A, 1, 5000000ULL),
                     1);
}

static void test_gate_keeps_entry_at_or_after_start_same_boot(void **state) {
    (void)state;
    assert_int_equal(
        ps_entry_predates_start(BOOT_A, 5000000ULL, BOOT_A, 1, 5000000ULL), 0);
    assert_int_equal(
        ps_entry_predates_start(BOOT_A, 5000001ULL, BOOT_A, 1, 5000000ULL), 0);
    assert_int_equal(
        ps_entry_predates_start(BOOT_A, UINT64_MAX, BOOT_A, 1, 5000000ULL), 0);
}

// A previous boot's monotonic clock restarts near zero, but it can also be
// far larger than ours (long uptime before reboot). Either way it is older.
static void test_gate_drops_entry_from_other_boot(void **state) {
    (void)state;
    assert_int_equal(ps_entry_predates_start(BOOT_B, 1, BOOT_A, 1, 5000000ULL),
                     1);
    assert_int_equal(
        ps_entry_predates_start(BOOT_B, UINT64_MAX, BOOT_A, 1, 5000000ULL), 1);
}

// Under the shipped unit the boot ID is hidden (ProcSubset=pid). The gate
// then compares monotonic time only: an entry at or after the start point is
// kept whatever its boot ID, an earlier one is dropped.
static void test_gate_unknown_boot_compares_monotonic_only(void **state) {
    (void)state;
    assert_int_equal(
        ps_entry_predates_start(BOOT_B, 4999999ULL, BOOT_A, 0, 5000000ULL), 1);
    assert_int_equal(
        ps_entry_predates_start(BOOT_B, 5000000ULL, BOOT_A, 0, 5000000ULL), 0);
    assert_int_equal(
        ps_entry_predates_start(BOOT_A, 5000001ULL, BOOT_A, 0, 5000000ULL), 0);
    assert_int_equal(
        ps_entry_predates_start(BOOT_A, 4999999ULL, BOOT_A, 0, 5000000ULL), 1);
}

// Issue #52, third report: an OpenVZ container keeps the boot ID across a
// restart and its monotonic clock starts again. An entry of the earlier run
// has this boot ID and, if that run was up longer, a monotonic stamp after
// the start point; only its run start (realtime minus monotonic) tells it
// apart. RUN_NOW is the current run start, 2026-11-29 in usec.
#define RUN_NOW  1795989268000000LL
#define DAY_USEC 86400000000ULL

static void test_gate_run_keeps_entry_of_current_run(void **state) {
    (void)state;
    uint64_t mono = 12 * DAY_USEC;
    uint64_t rt = (uint64_t)RUN_NOW + mono;
    assert_int_equal(ps_entry_from_other_run(rt, mono, RUN_NOW), 0);
    // Clock jitter between the two stamps, either way, up to the slack.
    assert_int_equal(
        ps_entry_from_other_run(rt + PS_GATE_RUN_SLACK_USEC, mono, RUN_NOW), 0);
    assert_int_equal(
        ps_entry_from_other_run(rt - PS_GATE_RUN_SLACK_USEC, mono, RUN_NOW), 0);
}

static void test_gate_run_drops_entry_of_earlier_run(void **state) {
    (void)state;
    // Earlier run: started 30 days before the current one, up 17 days, so
    // its last entries carry a monotonic stamp 5 days past ours.
    int64_t run_old = RUN_NOW - (int64_t)(30 * DAY_USEC);
    uint64_t mono = 17 * DAY_USEC;
    uint64_t rt = (uint64_t)run_old + mono;
    assert_int_equal(ps_entry_from_other_run(rt, mono, RUN_NOW), 1);
    // One microsecond past the slack on either side is another run.
    uint64_t cur = (uint64_t)RUN_NOW + mono;
    assert_int_equal(ps_entry_from_other_run(cur + PS_GATE_RUN_SLACK_USEC + 1,
                                             mono, RUN_NOW),
                     1);
    assert_int_equal(ps_entry_from_other_run(cur - PS_GATE_RUN_SLACK_USEC - 1,
                                             mono, RUN_NOW),
                     1);
}

// Stamps come from journal files; extreme values must not overflow.
static void test_gate_run_extreme_stamps(void **state) {
    (void)state;
    assert_int_equal(ps_entry_from_other_run(0, UINT64_MAX, INT64_MAX), 1);
    assert_int_equal(ps_entry_from_other_run(UINT64_MAX, 0, INT64_MIN), 1);
    assert_int_equal(ps_entry_from_other_run(UINT64_MAX, 0, INT64_MAX), 0);
}

static void test_gate_run_now_reads_clocks_or_fixed_value(void **state) {
    (void)state;
    int64_t run = 0;

    gate_run_fixed = 0;
    uint64_t rt = ps_clock_usec(CLOCK_REALTIME);
    uint64_t mono = ps_clock_usec(CLOCK_MONOTONIC);
    assert_int_equal(ps_gate_run_now(&run), 0);
    int64_t expect = ps_run_start(rt, mono);
    int64_t low = expect - 1000000;
    int64_t high = expect + 1000000;
    assert_true(run > low);
    assert_true(run < high);

    gate_run_fixed = 1;
    gate_run_usec = 42;
    assert_int_equal(ps_gate_run_now(&run), 0);
    assert_true(run == 42);

    // Arming the daemon's gate always returns to the live clocks.
    ps_start_gate_arm();
    assert_int_equal(gate_run_fixed, 0);
}

// When disarmed the gate must fail open without touching the journal handle.
static void test_gate_disarmed_accepts_everything(void **state) {
    (void)state;
    start_gate_armed = 0;
    assert_int_equal(ps_entry_is_stale(NULL), 0);
}

static void test_gate_arm_records_current_boot_and_clock(void **state) {
    (void)state;
    stale_skipped = 7;

    struct timespec before;
    assert_int_equal(clock_gettime(CLOCK_MONOTONIC, &before), 0);
    uint64_t before_usec = ((uint64_t)before.tv_sec * 1000000ULL) +
                           ((uint64_t)before.tv_nsec / 1000ULL);

    ps_start_gate_arm();

    assert_int_equal(start_gate_armed, 1);
    assert_int_equal(start_boot_known, 1);
    assert_int_equal(stale_skipped, 0);
    assert_true(start_mono_usec >= before_usec);

    sd_id128_t boot;
    assert_int_equal(sd_id128_get_boot(&boot), 0);
    assert_true(sd_id128_equal(boot, start_boot_id));

    // An entry stamped just before arming, in this boot, is stale; one
    // stamped at the recorded start point is not.
    assert_int_equal(ps_entry_predates_start(boot, before_usec - 1,
                                             start_boot_id, 1, start_mono_usec),
                     1);
    assert_int_equal(ps_entry_predates_start(boot, start_mono_usec,
                                             start_boot_id, 1, start_mono_usec),
                     0);
}

// The unit passes the boot ID via %b (32 lowercase hex digits). UUID form
// is accepted too; anything else, or an all-zero ID, is rejected so a bad
// value cannot narrow the journal match to a boot that never logs.
static void test_parse_boot_id_accepts_hex_and_uuid(void **state) {
    (void)state;
    sd_id128_t id = {{0}};
    assert_int_equal(ps_parse_boot_id("0102030405060708090a0b0c0d0e0f10", &id),
                     0);
    assert_true(sd_id128_equal(id, BOOT_A));
    assert_int_equal(
        ps_parse_boot_id("f1f2f3f4-f5f6-f7f8-f9fa-fbfcfdfeff00", &id), 0);
    assert_true(sd_id128_equal(id, BOOT_B));
}

static void test_parse_boot_id_rejects_bad_values(void **state) {
    (void)state;
    sd_id128_t id = BOOT_A;
    assert_true(ps_parse_boot_id(NULL, &id) < 0);
    assert_true(ps_parse_boot_id("", &id) < 0);
    assert_true(ps_parse_boot_id("%b", &id) < 0);
    assert_true(ps_parse_boot_id("0102030405060708090a0b0c0d0e0f", &id) < 0);
    assert_true(ps_parse_boot_id("0102030405060708090a0b0c0d0e0f1011", &id) <
                0);
    assert_true(ps_parse_boot_id("zz02030405060708090a0b0c0d0e0f10", &id) < 0);
    assert_true(ps_parse_boot_id("00000000000000000000000000000000", &id) < 0);
    assert_true(ps_parse_boot_id("0102030405060708090a0b0c0d0e0f10", NULL) < 0);
    // Rejections leave the output untouched.
    assert_true(sd_id128_equal(id, BOOT_A));
}

// --- Journal diagnosis (--diagnose-journal) ---

#define CURSOR_A                                                        \
    "s=0102030405060708090a0b0c0d0e0f10;i=1f3b;"                        \
    "b=f1f2f3f4f5f6f7f8f9fafbfcfdfeff00;m=191ba63fa40;t=662496fcb6800;" \
    "x=be02f3b65890389f"

static void test_cursor_parse_reads_all_parts(void **state) {
    (void)state;
    ps_cursor_info_t ci;
    assert_int_equal(ps_cursor_parse(CURSOR_A, &ci), 0);
    assert_true(sd_id128_equal(ci.seqnum_id, BOOT_A));
    assert_true(sd_id128_equal(ci.boot_id, BOOT_B));
    assert_true(ci.seqnum == 0x1f3bULL);
    assert_true(ci.monotonic == 0x191ba63fa40ULL);
    assert_true(ci.realtime == 0x662496fcb6800ULL);
}

// The cursor comes from libsystemd, but the parser must still fail closed
// on anything it does not recognise instead of reporting zeroed fields.
static void test_cursor_parse_rejects_incomplete_or_malformed(void **state) {
    (void)state;
    ps_cursor_info_t ci;
    assert_true(ps_cursor_parse(NULL, &ci) < 0);
    assert_true(ps_cursor_parse(CURSOR_A, NULL) < 0);
    assert_true(ps_cursor_parse("", &ci) < 0);
    assert_true(ps_cursor_parse("garbage", &ci) < 0);
    // Realtime part missing.
    assert_true(ps_cursor_parse("s=0102030405060708090a0b0c0d0e0f10;i=1;"
                                "b=f1f2f3f4f5f6f7f8f9fafbfcfdfeff00;m=2",
                                &ci) < 0);
    // Non-hex number.
    assert_true(ps_cursor_parse("s=0102030405060708090a0b0c0d0e0f10;i=zz;"
                                "b=f1f2f3f4f5f6f7f8f9fafbfcfdfeff00;m=2;t=3",
                                &ci) < 0);
    // Value longer than any ID or 64-bit number.
    assert_true(
        ps_cursor_parse("s=0102030405060708090a0b0c0d0e0f100102030405060708;"
                        "i=1;b=f1f2f3f4f5f6f7f8f9fafbfcfdfeff00;m=2;t=3",
                        &ci) < 0);
}

// --- Event identity ---

static void test_event_id_from_cursor(void **state) {
    (void)state;
    char id[PS_EVENT_ID_MAX];
    assert_int_equal(ps_event_id_from_cursor(CURSOR_A, id, sizeof(id)), 0);
    assert_string_equal(id,
                        "0102030405060708090a0b0c0d0e0f10-0000000000001f3b");

    // Same cursor, same ID: a replayed entry dedupes on the receiver.
    char again[PS_EVENT_ID_MAX];
    assert_int_equal(ps_event_id_from_cursor(CURSOR_A, again, sizeof(again)),
                     0);
    assert_string_equal(id, again);
}

static void test_event_id_from_cursor_fails_closed(void **state) {
    (void)state;
    char id[PS_EVENT_ID_MAX];
    strcpy(id, "stale");
    assert_true(ps_event_id_from_cursor("garbage", id, sizeof(id)) < 0);
    assert_string_equal(id, "");
    assert_true(ps_event_id_from_cursor(NULL, id, sizeof(id)) < 0);
    assert_string_equal(id, "");

    // 49 characters do not fit in 40: no truncated ID is returned.
    char small[40];
    assert_true(ps_event_id_from_cursor(CURSOR_A, small, sizeof(small)) < 0);
    assert_string_equal(small, "");
    assert_true(ps_event_id_from_cursor(CURSOR_A, NULL, 0) < 0);
}

// Without a usable cursor the ID is random, 32 hex digits and no dash, so
// it cannot collide with a cursor ID; a buffer too small gets no ID.
static void test_event_id_or_random(void **state) {
    (void)state;
    char id[PS_EVENT_ID_MAX];
    ps_event_id_or_random(CURSOR_A, id, sizeof(id));
    assert_string_equal(id,
                        "0102030405060708090a0b0c0d0e0f10-0000000000001f3b");

    const char *bad[] = {NULL, "garbage"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char a[PS_EVENT_ID_MAX];
        char b[PS_EVENT_ID_MAX];
        ps_event_id_or_random(bad[i], a, sizeof(a));
        ps_event_id_or_random(bad[i], b, sizeof(b));
        assert_int_equal(strlen(a), 32);
        assert_int_equal(strspn(a, "0123456789abcdef"), 32);
        assert_string_not_equal(a, b);
    }

    char small[SD_ID128_STRING_MAX - 1];
    strcpy(small, "stale");
    ps_event_id_or_random(NULL, small, sizeof(small));
    assert_string_equal(small, "");
    ps_event_id_or_random(NULL, NULL, 0);
}

static void test_derived_event_id(void **state) {
    (void)state;
    char id[PS_EVENT_ID_MAX];
    ps_derived_event_id("abc-01", "-bf", id, sizeof(id));
    assert_string_equal(id, "abc-01-bf");

    // No base, no derived ID.
    ps_derived_event_id("", "-bf", id, sizeof(id));
    assert_string_equal(id, "");
    ps_derived_event_id(NULL, "-bf", id, sizeof(id));
    assert_string_equal(id, "");

    // Would not fit: empty rather than truncated.
    char small[8];
    ps_derived_event_id("abc-01", "-laf", small, sizeof(small));
    assert_string_equal(small, "");

    // The longest real ID plus the longest suffix fits PS_EVENT_ID_MAX.
    char base[PS_EVENT_ID_MAX];
    assert_int_equal(ps_event_id_from_cursor(CURSOR_A, base, sizeof(base)), 0);
    ps_derived_event_id(base, "-laf", id, sizeof(id));
    assert_int_equal(strlen(id), strlen(base) + 4);
}

static void test_stream_id_is_stable_hex(void **state) {
    (void)state;
    const char *a = ps_stream_id();
    const char *b = ps_stream_id();
    assert_ptr_equal(a, b);
    assert_int_equal(strlen(a), 32);
    for (const char *c = a; *c; c++)
        assert_non_null(strchr("0123456789abcdef", *c));
}

static void test_entry_stamp_counts_up(void **state) {
    (void)state;
    stream_seq = 0;
    ps_entry_stamp_t first, second;
    ps_entry_stamp(&first, 1700000000123456ULL);
    ps_entry_stamp(&second, 0);
    assert_string_equal(first.seq, "1");
    assert_string_equal(first.ts, "1700000000123456");
    assert_string_equal(second.seq, "2");
    assert_string_equal(second.ts, "0");

    // UINT64_MAX still fits the buffers.
    stream_seq = UINT64_MAX - 1;
    ps_entry_stamp(&first, UINT64_MAX);
    assert_string_equal(first.seq, "18446744073709551615");
    assert_string_equal(first.ts, "18446744073709551615");
    stream_seq = 0;
}

static void test_parse_hex_u64(void **state) {
    (void)state;
    uint64_t v = 7;
    assert_int_equal(ps_parse_hex_u64("0", &v), 0);
    assert_true(v == 0);
    assert_int_equal(ps_parse_hex_u64("ffffffffffffffff", &v), 0);
    assert_true(v == UINT64_MAX);
    assert_true(ps_parse_hex_u64("", &v) < 0);
    assert_true(ps_parse_hex_u64(NULL, &v) < 0);
    assert_true(ps_parse_hex_u64("12g", &v) < 0);
    assert_true(ps_parse_hex_u64("1ffffffffffffffff", &v) < 0);
    // strtoull accepts these; a cursor field never contains them.
    assert_true(ps_parse_hex_u64("-1", &v) < 0);
    assert_true(ps_parse_hex_u64("+1", &v) < 0);
    assert_true(ps_parse_hex_u64(" 1", &v) < 0);
    assert_true(ps_parse_hex_u64("0x1", &v) < 0);
}

static ps_cursor_info_t make_ci(sd_id128_t seqnum_id, sd_id128_t boot,
                                uint64_t seqnum, uint64_t mono, uint64_t rt) {
    ps_cursor_info_t ci = {.seqnum_id = seqnum_id,
                           .boot_id = boot,
                           .seqnum = seqnum,
                           .monotonic = mono,
                           .realtime = rt};
    return ci;
}

// Realtime minus monotonic identifies one run of the system: two entries
// with the same boot ID but different run starts were not written in the
// same run (the issue #52 lab layout).
static void test_cursor_run_start(void **state) {
    (void)state;
    ps_cursor_info_t a = make_ci(BOOT_A, BOOT_A, 1, 5000000ULL, 105000000ULL);
    ps_cursor_info_t b = make_ci(BOOT_A, BOOT_A, 2, 9000000ULL, 109000000ULL);
    ps_cursor_info_t c = make_ci(BOOT_A, BOOT_A, 3, 9000000ULL, 909000000ULL);
    assert_true(ps_cursor_run_start(&a) == 100000000LL);
    assert_true(ps_cursor_run_start(&a) == ps_cursor_run_start(&b));
    assert_true(ps_cursor_run_start(&c) != ps_cursor_run_start(&a));
    // A wall clock that was never set must not wrap.
    ps_cursor_info_t d = make_ci(BOOT_A, BOOT_A, 4, 9000000ULL, 1000ULL);
    assert_true(ps_cursor_run_start(&d) < 0);
}

// Stamps come from journal files the caller may have chosen, so the signed
// difference must saturate, never overflow.
static void test_usec_diff_saturates(void **state) {
    (void)state;
    assert_true(ps_usec_diff(10, 3) == 7);
    assert_true(ps_usec_diff(3, 10) == -7);
    assert_true(ps_usec_diff(5, 5) == 0);
    assert_true(ps_usec_diff(UINT64_MAX, 0) == INT64_MAX);
    assert_true(ps_usec_diff(0, UINT64_MAX) == INT64_MIN);
    assert_true(ps_usec_diff((uint64_t)INT64_MAX, 0) == INT64_MAX);
}

// Only the files journald writes to are read; archived, corrupt and remote
// files never receive new entries.
static void test_active_journal_names(void **state) {
    (void)state;
    assert_int_equal(ps_is_active_journal_name("system.journal"), 1);
    assert_int_equal(ps_is_active_journal_name("user-1000.journal"), 1);
    assert_int_equal(ps_is_active_journal_name("user-4294967294.journal"), 1);
    assert_int_equal(ps_is_active_journal_name("system@0123-0001-0002.journal"),
                     0);
    assert_int_equal(ps_is_active_journal_name("user-1000@abc.journal"), 0);
    assert_int_equal(ps_is_active_journal_name("system.journal~"), 0);
    assert_int_equal(ps_is_active_journal_name("system@x.journal~"), 0);
    assert_int_equal(ps_is_active_journal_name("remote-host.journal"), 0);
    assert_int_equal(ps_is_active_journal_name("user-.journal"), 0);
    assert_int_equal(ps_is_active_journal_name("user-12345678901.journal"), 0);
    assert_int_equal(ps_is_active_journal_name("user-1000.journal.bak"), 0);
    assert_int_equal(ps_is_active_journal_name(""), 0);
    assert_int_equal(ps_is_active_journal_name(NULL), 0);
}

// journald copies runtime entries into the persistent journal with their
// timestamps; the copy must not be alerted a second time. Two equal
// entries in the same file are both real and are both read.
static void test_recent_seen_drops_copies(void **state) {
    (void)state;
    ps_journal_watch_t *w = calloc(1, sizeof(*w));
    assert_non_null(w);

    ps_entry_key_t a = {.boot = BOOT_A,
                        .mono = 10,
                        .rt = 20,
                        .msg_hash = 30,
                        .dev = 1,
                        .ino = 7};
    ps_entry_key_t copy = a;
    copy.ino = 8;
    assert_int_equal(ps_recent_seen(w, &a), 0);
    assert_int_equal(ps_recent_seen(w, &copy), 1);
    assert_int_equal(ps_recent_seen(w, &a), 0);

    ps_entry_key_t other_dev = a;
    other_dev.dev = 2;
    assert_int_equal(ps_recent_seen(w, &other_dev), 1);

    ps_entry_key_t b = copy;
    b.msg_hash = 31;
    assert_int_equal(ps_recent_seen(w, &b), 0);

    ps_entry_key_t c = copy;
    c.boot = BOOT_B;
    assert_int_equal(ps_recent_seen(w, &c), 0);

    // The ring is bounded: after PS_RECENT_MAX other entries, a is gone.
    for (unsigned i = 0; i < PS_RECENT_MAX; i++) {
        ps_entry_key_t k = {.boot = BOOT_A, .mono = 1000 + i, .rt = 1};
        assert_int_equal(ps_recent_seen(w, &k), 0);
    }
    assert_true(w->recent_count == PS_RECENT_MAX);
    assert_int_equal(ps_recent_seen(w, &copy), 0);
    free(w);
}

// User journals cannot take the slots kept for system.journal, which
// carries sshd and login events.
static void test_watch_slots_reserved_for_system_journal(void **state) {
    (void)state;
    ps_journal_watch_t *w = calloc(1, sizeof(*w));
    assert_non_null(w);

    w->source_count = 0;
    assert_int_equal(ps_watch_has_slot(w, 0), 1);
    w->source_count = PS_USER_SOURCES_MAX - 1;
    assert_int_equal(ps_watch_has_slot(w, 0), 1);
    w->source_count = PS_USER_SOURCES_MAX;
    assert_int_equal(ps_watch_has_slot(w, 0), 0);
    assert_int_equal(ps_watch_has_slot(w, 1), 1);
    w->source_count = PS_SOURCES_MAX - 1;
    assert_int_equal(ps_watch_has_slot(w, 1), 1);
    w->source_count = PS_SOURCES_MAX;
    assert_int_equal(ps_watch_has_slot(w, 1), 0);
    assert_true(PS_USER_SOURCES_MAX >= 2 * PS_DIRS_MAX);
    free(w);
}

// Diagnosis reports may be posted in public: the machine ID in a path is
// masked wherever it appears, and a short buffer truncates cleanly.
static void test_mask_machine_id(void **state) {
    (void)state;
    char buf[PS_PATH_MAX];

    ps_mask_machine_id("/var/log/journal/0123456789abcdef0123456789ABCDEF", buf,
                       sizeof(buf));
    assert_string_equal(buf, "/var/log/journal/MACHINE-ID");
    ps_mask_machine_id("/tmp/0123456789abcdef0123456789abcdef/x/", buf,
                       sizeof(buf));
    assert_string_equal(buf, "/tmp/MACHINE-ID/x/");
    // 31 or 33 hex digits, or a non-hex digit: not a machine ID.
    ps_mask_machine_id("/a/0123456789abcdef0123456789abcde", buf, sizeof(buf));
    assert_string_equal(buf, "/a/0123456789abcdef0123456789abcde");
    ps_mask_machine_id("/a/0123456789abcdef0123456789abcdef0", buf,
                       sizeof(buf));
    assert_string_equal(buf, "/a/0123456789abcdef0123456789abcdef0");
    ps_mask_machine_id("/a/0123456789abcdef0123456789abcdeg", buf, sizeof(buf));
    assert_string_equal(buf, "/a/0123456789abcdef0123456789abcdeg");
    ps_mask_machine_id("", buf, sizeof(buf));
    assert_string_equal(buf, "");

    char small[8];
    ps_mask_machine_id("/var/log/journal", small, sizeof(small));
    assert_string_equal(small, "/var/");
}

static void test_cursor_drop_hash(void **state) {
    (void)state;
    char cursor[] = "s=1;i=2;b=3;m=4;t=5;x=6";
    ps_cursor_drop_hash(cursor);
    assert_string_equal(cursor, "s=1;i=2;b=3;m=4;t=5");
    char plain[] = "s=1;i=2";
    ps_cursor_drop_hash(plain);
    assert_string_equal(plain, "s=1;i=2");
}

static void count_entry(sd_journal *j, void *ctx) {
    (void)j;
    (*(int *)ctx)++;
}

// Counts this process's open file descriptors.
static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    assert_non_null(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.')
            n++;
    }
    closedir(d);
    return n;
}

// A flush copies /run entries into /var with their boot ID and monotonic
// time. Only persistent-directory entries at or before the newest runtime
// entry of the same boot are copies.
static void test_flush_copy_rule(void **state) {
    (void)state;
    ps_journal_watch_t w;
    memset(&w, 0, sizeof(w));
    w.dir_count = PS_DIRS_MAX;
    sd_id128_t boot = {.bytes = {1}};
    sd_id128_t other = {.bytes = {2}};
    ps_entry_key_t k = {.boot = boot, .mono = 500};

    // Nothing read from /run yet: nothing in /var is a copy.
    assert_int_equal(ps_flush_copy(&w, PS_DIR_PERSISTENT, &k), 0);

    ps_runtime_mark(&w, PS_DIR_RUNTIME, &k);
    assert_int_equal(w.have_runtime_mark, 1);
    assert_int_equal(w.runtime_mono, 500);

    // At or before the mark, same boot: a copy.
    assert_int_equal(ps_flush_copy(&w, PS_DIR_PERSISTENT, &k), 1);
    k.mono = 100;
    assert_int_equal(ps_flush_copy(&w, PS_DIR_PERSISTENT, &k), 1);
    // After the mark: written to /var after the flush.
    k.mono = 501;
    assert_int_equal(ps_flush_copy(&w, PS_DIR_PERSISTENT, &k), 0);
    // Another boot: not comparable.
    k.boot = other;
    k.mono = 100;
    assert_int_equal(ps_flush_copy(&w, PS_DIR_PERSISTENT, &k), 0);
    // Entries in /run itself are never copies.
    k.boot = boot;
    assert_int_equal(ps_flush_copy(&w, PS_DIR_RUNTIME, &k), 0);
}

// The mark only moves forward, only from the runtime directory, and an
// entry from another boot replaces it.
static void test_runtime_mark_updates(void **state) {
    (void)state;
    ps_journal_watch_t w;
    memset(&w, 0, sizeof(w));
    w.dir_count = PS_DIRS_MAX;
    sd_id128_t boot = {.bytes = {1}};
    sd_id128_t other = {.bytes = {2}};
    ps_entry_key_t k = {.boot = boot, .mono = 500};

    ps_runtime_mark(&w, PS_DIR_PERSISTENT, &k);
    assert_int_equal(w.have_runtime_mark, 0);

    ps_runtime_mark(&w, PS_DIR_RUNTIME, &k);
    k.mono = 300;
    ps_runtime_mark(&w, PS_DIR_RUNTIME, &k);
    assert_int_equal(w.runtime_mono, 500);
    k.mono = 700;
    ps_runtime_mark(&w, PS_DIR_RUNTIME, &k);
    assert_int_equal(w.runtime_mono, 700);

    k.boot = other;
    k.mono = 10;
    ps_runtime_mark(&w, PS_DIR_RUNTIME, &k);
    assert_true(sd_id128_equal(w.runtime_boot, other));
    assert_int_equal(w.runtime_mono, 10);
}

// With one directory (--journal-dir alone) there is no runtime directory,
// so the rule never applies; the ring of recent entries still does.
static void test_flush_copy_needs_two_dirs(void **state) {
    (void)state;
    ps_journal_watch_t w;
    memset(&w, 0, sizeof(w));
    w.dir_count = 1;
    ps_entry_key_t k = {.boot = {.bytes = {1}}, .mono = 500};

    ps_runtime_mark(&w, PS_DIR_RUNTIME, &k);
    assert_int_equal(w.have_runtime_mark, 0);
    w.have_runtime_mark = 1;
    w.runtime_boot = k.boot;
    w.runtime_mono = 900;
    assert_int_equal(ps_flush_copy(&w, PS_DIR_PERSISTENT, &k), 0);
}

// A heartbeat is due at once, then every interval; 0 turns them off.
static void test_heartbeat_due(void **state) {
    (void)state;
    const uint64_t sec = 1000000ULL;
    assert_int_equal(ps_heartbeat_due(5 * sec, 0, 300), 1);
    assert_int_equal(ps_heartbeat_due(5 * sec, 0, 0), 0);
    assert_int_equal(ps_heartbeat_due(5 * sec, 0, -1), 0);
    assert_int_equal(ps_heartbeat_due(304 * sec, 5 * sec, 300), 0);
    assert_int_equal(ps_heartbeat_due(305 * sec, 5 * sec, 300), 1);
    // An interval shortened by SIGHUP counts from the last heartbeat.
    assert_int_equal(ps_heartbeat_due(70 * sec, 5 * sec, 60), 1);
    // A clock that went backwards must not stop heartbeats.
    assert_int_equal(ps_heartbeat_due(1 * sec, 5 * sec, 300), 1);
    // The largest interval does not overflow.
    assert_int_equal(ps_heartbeat_due(86404 * sec, 5 * sec, 86400), 0);
    assert_int_equal(ps_heartbeat_due(86405 * sec, 5 * sec, 86400), 1);
}

// Heartbeat IDs are the stream plus a fixed-width count, and pass the
// webhook's event ID check (hex digits, letters and dashes).
static void test_heartbeat_id(void **state) {
    (void)state;
    char buf[PS_EVENT_ID_MAX];
    const char *stream = "0123456789abcdef0123456789abcdef";
    assert_int_equal(ps_heartbeat_id(stream, 26, buf, sizeof(buf)), 0);
    assert_string_equal(buf,
                        "0123456789abcdef0123456789abcdef-hb-000000000000001a");

    char small[16] = "x";
    assert_int_equal(ps_heartbeat_id(stream, 1, small, sizeof(small)), -1);
    assert_string_equal(small, "");
    assert_int_equal(ps_heartbeat_id("", 1, buf, sizeof(buf)), -1);
    assert_string_equal(buf, "");
    assert_int_equal(ps_heartbeat_id(NULL, 1, buf, sizeof(buf)), -1);
    assert_int_equal(ps_heartbeat_id(stream, 1, NULL, 0), -1);
}

// Journal files are opened through /proc/self/fd, which a test host has.
static void test_proc_fd_check(void **state) {
    (void)state;
    assert_int_equal(ps_proc_fd_check(), 0);
}

// A directory scan opens only active journal files, skips what is not a
// journal, and tolerates a directory that does not exist yet.
static void test_watch_scan_skips_non_journals(void **state) {
    (void)state;
    int fds_before = count_open_fds();
    char dir[] = "/tmp/pamsignal-scan-XXXXXX";
    assert_non_null(mkdtemp(dir));

    char path[256];
    snprintf(path, sizeof(path), "%s/system.journal", dir);
    FILE *f = fopen(path, "w");
    assert_non_null(f);
    fputs("not a journal file\n", f);
    fclose(f);
    snprintf(path, sizeof(path), "%s/system@old.journal", dir);
    f = fopen(path, "w");
    assert_non_null(f);
    fclose(f);

    ps_journal_watch_t *w = NULL;
    int calls = 0;
    assert_int_equal(ps_watch_new(&w, dir, NULL, 1), 0);
    ps_watch_scan(w, 1, count_entry, &calls);
    assert_int_equal(w->source_count, 0);
    ps_watch_step(w, 0, count_entry, &calls);
    assert_int_equal(calls, 0);
    ps_watch_free(w);
    // A file that fails to open must not leave its descriptor behind.
    assert_int_equal(count_open_fds(), fds_before);

    snprintf(path, sizeof(path), "%s/system.journal", dir);
    unlink(path);
    snprintf(path, sizeof(path), "%s/system@old.journal", dir);
    unlink(path);
    rmdir(dir);

    // Gone directory: nothing to read, no crash, retried on later scans.
    assert_int_equal(ps_watch_new(&w, dir, NULL, 1), 0);
    ps_watch_scan(w, 1, count_entry, &calls);
    assert_int_equal(w->source_count, 0);
    ps_watch_free(w);
}

// A file that appears before journald has written its header cannot be
// opened yet. When the scan was woken by the directory changing, it is
// retried every PS_RETRY_USEC for a while instead of at the next periodic
// scan; a file that stays unreadable falls back to the periodic scan.
static void test_watch_retries_file_without_header(void **state) {
    (void)state;
    char dir[] = "/tmp/pamsignal-retry-XXXXXX";
    assert_non_null(mkdtemp(dir));

    ps_journal_watch_t *w = NULL;
    int calls = 0;
    assert_int_equal(ps_watch_new(&w, dir, NULL, 1), 0);
    ps_watch_scan(w, 1, count_entry, &calls);
    assert_true(w->retry_until_usec == 0);

    // journald has created the file, not written it yet.
    char path[256];
    snprintf(path, sizeof(path), "%s/system.journal", dir);
    FILE *f = fopen(path, "w");
    assert_non_null(f);
    fclose(f);

    w->need_scan = 1;
    ps_watch_scan(w, 0, count_entry, &calls);
    assert_int_equal(w->source_count, 0);
    assert_int_equal(w->open_failed, 1);
    assert_true(w->retry_until_usec > w->last_scan_usec);

    // No directory event follows, yet the next step scans again.
    uint64_t last = w->last_scan_usec;
    struct timespec pause = {.tv_nsec = (long)(PS_RETRY_USEC * 1000ULL)};
    nanosleep(&pause, NULL);
    ps_watch_step(w, 0, count_entry, &calls);
    assert_true(w->last_scan_usec > last);
    assert_true(w->retry_until_usec != 0);

    // Once the window is over, only the periodic scan retries.
    w->retry_until_usec = ps_clock_usec(CLOCK_MONOTONIC) - 1;
    last = w->last_scan_usec;
    ps_watch_step(w, 0, count_entry, &calls);
    assert_true(w->last_scan_usec == last);
    assert_true(w->retry_until_usec == 0);

    // A periodic scan that fails again does not open a new window.
    ps_watch_scan(w, 0, count_entry, &calls);
    assert_int_equal(w->open_failed, 1);
    assert_true(w->retry_until_usec == 0);

    // A scan that opens everything closes the window.
    w->need_scan = 1;
    ps_watch_scan(w, 0, count_entry, &calls);
    assert_true(w->retry_until_usec != 0);
    unlink(path);
    w->need_scan = 1;
    ps_watch_scan(w, 0, count_entry, &calls);
    assert_int_equal(w->open_failed, 0);
    assert_true(w->retry_until_usec == 0);

    assert_int_equal(calls, 0);
    ps_watch_free(w);
    rmdir(dir);
}

static void test_diag_time_formats_utc(void **state) {
    (void)state;
    char buf[32];
    ps_diag_time(0, buf, sizeof(buf));
    assert_string_equal(buf, "1970-01-01T00:00:00Z");
    ps_diag_time(1796920000000000ULL, buf, sizeof(buf));
    assert_string_equal(buf, "2026-12-10T16:26:40Z");
    ps_diag_run_time(-1, buf, sizeof(buf));
    assert_string_equal(buf, "before-1970");
}

// An unreadable directory or a malformed boot ID is an error, not a
// CLEAN verdict.
static void test_diagnose_reports_errors(void **state) {
    (void)state;
    FILE *sink = fopen("/dev/null", "w");
    assert_non_null(sink);

    ps_diagnose_opts_t missing = {.journal_dir = "/nonexistent/pamsignal-lab"};
    assert_int_equal(ps_journal_diagnose(&missing, sink), 1);
    assert_int_equal(ps_journal_diagnose(NULL, sink), 1);
    assert_int_equal(ps_journal_diagnose(&missing, NULL), 1);

    ps_diagnose_opts_t bad_boot = {.journal_dir = "/tmp", .boot_id = "zz"};
    assert_int_equal(ps_journal_diagnose(&bad_boot, sink), 1);
    fclose(sink);
}

// An empty journal directory has nothing to replay: the rehearsal runs to
// the end and uses the start point given on the command line.
static void test_diagnose_empty_directory_is_clean(void **state) {
    (void)state;
    char dir[] = "/tmp/pamsignal-diag-XXXXXX";
    assert_non_null(mkdtemp(dir));

    FILE *sink = fopen("/dev/null", "w");
    assert_non_null(sink);
    ps_diagnose_opts_t opts = {.journal_dir = dir,
                               .boot_id = "0102030405060708090a0b0c0d0e0f10",
                               .start_mono_usec = 42,
                               .have_start_mono = 1,
                               .start_rt_usec = 1000042,
                               .have_start_rt = 1,
                               .follow_sec = 1};
    // --follow runs the event loop while `running` is set.
    running = 1;
    uint64_t before = ps_clock_usec(CLOCK_MONOTONIC);
    assert_int_equal(ps_journal_diagnose(&opts, sink), 0);
    assert_true(ps_clock_usec(CLOCK_MONOTONIC) - before >= 900000ULL);
    running = 0;
    assert_true(start_boot_known);
    assert_true(sd_id128_equal(start_boot_id, BOOT_A));
    assert_true(start_mono_usec == 42);
    // --start-realtime fixes the run start the gate expects.
    assert_int_equal(gate_run_fixed, 1);
    assert_true(gate_run_usec == 1000000);
    fclose(sink);
    rmdir(dir);
}

// --- sudo entries without _EXE ---

static void test_uid_may_name(void **state) {
    (void)state;
    memset(uid_cache, 0, sizeof(uid_cache));
    uint64_t t = 1000000000ULL;
    // Root may name anyone.
    assert_true(ps_uid_may_name(0, "alice", t));
    // Others only the account of their uid; nobody is 65534 on Debian,
    // Ubuntu, Fedora and Alma.
    assert_true(ps_uid_may_name(65534, "nobody", t));
    assert_false(ps_uid_may_name(65534, "root", t));
    assert_false(ps_uid_may_name(65534, "", t));
    assert_false(ps_uid_may_name(3999999, "nobody", t));

    // The lookup is cached, then refreshed after a minute.
    int used = 0;
    for (int i = 0; i < PS_UID_CACHE_SLOTS; i++)
        used += uid_cache[i].used;
    assert_int_equal(used, 2);
    assert_true(ps_uid_may_name(65534, "nobody", t + 1000000));
    used = 0;
    for (int i = 0; i < PS_UID_CACHE_SLOTS; i++)
        used += uid_cache[i].used;
    assert_int_equal(used, 2);
    assert_true(ps_uid_may_name(65534, "nobody", t + PS_UID_CACHE_USEC));

    // A full cache replaces the oldest lookup.
    for (uid_t u = 4000000; u < 4000000 + 2 * PS_UID_CACHE_SLOTS; u++)
        assert_false(ps_uid_may_name(u, "x", t + PS_UID_CACHE_USEC + u));
    assert_true(ps_uid_may_name(65534, "nobody", t + 2 * PS_UID_CACHE_USEC));
}

// --- sudo chat cooldown ---

static void test_sudo_chat_cooldown(void **state) {
    (void)state;
    setup_config(5, 300, 16, 60);
    memset(sudo_cooldown, 0, sizeof(sudo_cooldown));
    uint64_t t = 1000000000ULL;
    assert_true(ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "bob", "/bin/x", t));
    assert_false(
        ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "bob", "/bin/x", t + 1000000));
    // Another actor, or another event for the same actor, is not held back.
    assert_true(
        ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "eve", "/bin/x", t + 1000000));
    assert_true(
        ps_sudo_chat_allowed(PS_SUDO_EV_SECRET, "bob", "/bin/x", t + 1000000));
    // So is another program: a harmless denial does not hide a later one.
    assert_true(
        ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "bob", "/bin/sh", t + 1000000));
    // After the cooldown it goes through again.
    assert_true(ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "bob", "/bin/x",
                                     t + 61000000ULL));

    // A full table replaces the least recently alerted key.
    memset(sudo_cooldown, 0, sizeof(sudo_cooldown));
    char name[16];
    for (int i = 0; i < PS_SUDO_COOLDOWN_SLOTS; i++) {
        snprintf(name, sizeof(name), "u%d", i);
        assert_true(ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, name, "/bin/x",
                                         t + (uint64_t)i));
    }
    assert_true(
        ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "new", "/bin/x", t + 100));
    // u0 was the oldest and is gone; u1 is still held back.
    assert_true(
        ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "u0", "/bin/x", t + 200));
    assert_false(
        ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "u2", "/bin/x", t + 300));

    // A cooldown of 0 lets everything through.
    g_config.alert_cooldown_sec = 0;
    assert_true(ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "bob", "/bin/x", t));
    assert_true(ps_sudo_chat_allowed(PS_SUDO_EV_DENIED, "bob", "/bin/x", t));
}

// --- login_from_banned_ip ---

#define F2B_SEC 1000000ULL

static void f2b_note(ps_f2b_action_t action, const char *ip, long long bantime,
                     uint64_t ts) {
    ps_f2b_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.action = action;
    snprintf(ev.jail, sizeof(ev.jail), "sshd");
    assert_int_equal(ps_ip_normalize(ip, ev.ip, sizeof(ev.ip)), 0);
    ev.failures = -1;
    ev.bantime_sec = bantime;
    ps_f2b_table_note(&f2b_table, &ev, ts, NULL);
}

static void test_banned_ip_login_flagged(void **state) {
    (void)state;
    setup_config(5, 300, 100, 60);
    memset(&f2b_table, 0, sizeof(f2b_table));
    const uint64_t t0 = 1700000000000000ULL;
    f2b_note(PS_F2B_BAN, "203.0.113.7", 600, t0);

    // During the ban.
    ps_pam_event_t ok =
        make_login_success("203.0.113.7", "alice", t0 + 60 * F2B_SEC);
    assert_int_equal(ps_check_login_from_banned_ip(&ok), 1);
    ps_f2b_slot_t *s =
        ps_f2b_table_hit(&f2b_table, "203.0.113.7", t0 + 60 * F2B_SEC, 1);
    assert_non_null(s);
    assert_true(s->alert_usec == t0 + 60 * F2B_SEC);

    // Inside the chat cooldown: still flagged, chat mark unchanged.
    ok.timestamp_usec = t0 + 90 * F2B_SEC;
    assert_int_equal(ps_check_login_from_banned_ip(&ok), 1);
    assert_true(s->alert_usec == t0 + 60 * F2B_SEC);
    ok.timestamp_usec = t0 + 120 * F2B_SEC;
    assert_int_equal(ps_check_login_from_banned_ip(&ok), 1);
    assert_true(s->alert_usec == t0 + 120 * F2B_SEC);

    // A day after the ban ended is still flagged by default; past it, not.
    ok.timestamp_usec = t0 + 600 * F2B_SEC + 86400ULL * F2B_SEC;
    assert_int_equal(ps_check_login_from_banned_ip(&ok), 1);
    ok.timestamp_usec += 1;
    assert_int_equal(ps_check_login_from_banned_ip(&ok), 0);
}

static void test_banned_ip_login_not_flagged(void **state) {
    (void)state;
    setup_config(5, 300, 100, 60);
    memset(&f2b_table, 0, sizeof(f2b_table));
    const uint64_t t0 = 1700000000000000ULL;
    f2b_note(PS_F2B_BAN, "203.0.113.7", -1, t0);

    ps_pam_event_t other =
        make_login_success("203.0.113.8", "alice", t0 + F2B_SEC);
    assert_int_equal(ps_check_login_from_banned_ip(&other), 0);
    ps_pam_event_t local = make_login_success("", "alice", t0 + F2B_SEC);
    assert_int_equal(ps_check_login_from_banned_ip(&local), 0);

    // Turned off.
    g_config.banned_ip_window_sec = 0;
    ps_pam_event_t ok =
        make_login_success("203.0.113.7", "alice", t0 + F2B_SEC);
    assert_int_equal(ps_check_login_from_banned_ip(&ok), 0);

    // trusted_sources does not hide it.
    setup_config(5, 300, 100, 60);
    g_config.trusted_sources[0] =
        (ps_cidr_t){.family = AF_INET, .addr = {203, 0, 113}, .prefix_len = 24};
    g_config.trusted_sources_count = 1;
    assert_int_equal(ps_config_ip_trusted(&g_config, "203.0.113.7"), 1);
    assert_int_equal(ps_check_login_from_banned_ip(&ok), 1);
}

// ip_banned / ip_unbanned webhooks: 30 a minute, then a new minute.
static void test_f2b_post_budget(void **state) {
    (void)state;
    ps_f2b_budget_t b = {0};
    const uint64_t t0 = 5000000ULL;
    for (int i = 0; i < PS_F2B_POSTS_PER_MIN; i++)
        assert_int_equal(ps_f2b_post_allowed(&b, t0 + (uint64_t)i), 1);
    assert_int_equal(ps_f2b_post_allowed(&b, t0 + 1000), 0);
    assert_int_equal(ps_f2b_post_allowed(&b, t0 + PS_F2B_MINUTE_USEC - 1), 0);
    assert_int_equal(ps_f2b_post_allowed(&b, t0 + PS_F2B_MINUTE_USEC), 1);
    assert_int_equal(b.count, 1);
    // A clock that went back starts a new minute instead of blocking.
    assert_int_equal(ps_f2b_post_allowed(&b, t0 - 1), 1);
    assert_int_equal(b.count, 1);
}

static void test_f2b_may_warn(void **state) {
    (void)state;
    uint64_t last = 0;
    const uint64_t t0 = 7000000ULL;
    assert_int_equal(ps_f2b_may_warn(&last, t0), 1);
    assert_int_equal(ps_f2b_may_warn(&last, t0 + 1), 0);
    assert_int_equal(ps_f2b_may_warn(&last, t0 + PS_F2B_MINUTE_USEC - 1), 0);
    assert_int_equal(ps_f2b_may_warn(&last, t0 + PS_F2B_MINUTE_USEC), 1);
    // A clock that went back does not silence it.
    assert_int_equal(ps_f2b_may_warn(&last, t0), 1);
}

// Entries from the action are trusted by _UID, which journald sets.
static void test_f2b_identifier_is_auth_source(void **state) {
    (void)state;
    int found = 0;
    for (size_t i = 0;
         i < sizeof(ps_auth_identifiers) / sizeof(ps_auth_identifiers[0]); i++)
        found |= strcmp(ps_auth_identifiers[i], PS_F2B_IDENTIFIER) == 0;
    assert_true(found);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_teardown(test_init_zero_capacity_rejected, teardown),
        cmocka_unit_test_teardown(test_init_negative_capacity_rejected,
                                  teardown),
        cmocka_unit_test_teardown(test_init_positive_capacity, teardown),
        cmocka_unit_test_teardown(test_init_preserves_previous_table, teardown),
        cmocka_unit_test_teardown(test_track_first_attempt_creates_entry,
                                  teardown),
        cmocka_unit_test_teardown(test_track_increments_for_same_ip, teardown),
        cmocka_unit_test_teardown(test_track_separates_ips, teardown),
        cmocka_unit_test_teardown(test_track_skips_empty_ip, teardown),
        cmocka_unit_test_teardown(test_track_window_expires_resets_counter,
                                  teardown),
        cmocka_unit_test_teardown(
            test_track_threshold_resets_count_and_arms_cooldown, teardown),
        cmocka_unit_test_teardown(
            test_track_per_ip_cooldown_suppresses_repeat_alert, teardown),
        cmocka_unit_test_teardown(
            test_track_per_ip_cooldown_releases_after_window, teardown),
        cmocka_unit_test_teardown(test_track_evicts_oldest_when_full, teardown),
        cmocka_unit_test_teardown(
            test_track_sudo_first_attempt_creates_local_entry, teardown),
        cmocka_unit_test_teardown(test_track_sudo_increments_for_same_actor,
                                  teardown),
        cmocka_unit_test_teardown(test_track_ip_and_local_user_do_not_collide,
                                  teardown),
        cmocka_unit_test_teardown(
            test_track_sudo_threshold_resets_and_arms_cooldown, teardown),
        cmocka_unit_test_teardown(test_track_skips_sudo_without_actor,
                                  teardown),
        cmocka_unit_test_teardown(test_track_sudo_with_ip_keys_by_ip, teardown),
        cmocka_unit_test_teardown(
            test_after_failures_flags_success_at_threshold, teardown),
        cmocka_unit_test_teardown(
            test_after_failures_below_threshold_not_flagged, teardown),
        cmocka_unit_test_teardown(test_after_failures_other_ip_not_flagged,
                                  teardown),
        cmocka_unit_test_teardown(test_after_failures_stale_run_not_flagged,
                                  teardown),
        cmocka_unit_test_teardown(
            test_after_failures_disabled_when_threshold_zero, teardown),
        cmocka_unit_test_teardown(
            test_after_failures_survives_brute_force_reset, teardown),
        cmocka_unit_test_teardown(
            test_after_failures_run_restarts_after_quiet_window, teardown),
        cmocka_unit_test_teardown(
            test_after_failures_ignores_local_and_empty_ip, teardown),
        cmocka_unit_test_teardown(
            test_after_failures_chat_alert_respects_cooldown, teardown),
        cmocka_unit_test_teardown(test_dispatch_trusted_source_still_tracked,
                                  teardown),
        cmocka_unit_test(test_banned_ip_login_flagged),
        cmocka_unit_test(test_banned_ip_login_not_flagged),
        cmocka_unit_test(test_f2b_identifier_is_auth_source),
        cmocka_unit_test(test_f2b_post_budget),
        cmocka_unit_test(test_f2b_may_warn),
        cmocka_unit_test(test_sudo_chat_cooldown),
        cmocka_unit_test(test_uid_may_name),
        cmocka_unit_test(test_trusted_exe_accepts_canonical_paths),
        cmocka_unit_test(test_trusted_exe_accepts_sshd_session),
        cmocka_unit_test(test_trusted_exe_accepts_alternate_system_prefixes),
        cmocka_unit_test(test_trusted_exe_rejects_logger),
        cmocka_unit_test(test_trusted_exe_rejects_non_system_paths),
        cmocka_unit_test(test_trusted_exe_rejects_basename_imposters),
        cmocka_unit_test(test_trusted_exe_rejects_null_and_empty),
        cmocka_unit_test(test_trusted_exe_rejects_paths_without_slash),
        cmocka_unit_test(test_gate_drops_entry_before_start_same_boot),
        cmocka_unit_test(test_gate_keeps_entry_at_or_after_start_same_boot),
        cmocka_unit_test(test_gate_drops_entry_from_other_boot),
        cmocka_unit_test(test_gate_unknown_boot_compares_monotonic_only),
        cmocka_unit_test(test_gate_run_keeps_entry_of_current_run),
        cmocka_unit_test(test_gate_run_drops_entry_of_earlier_run),
        cmocka_unit_test(test_gate_run_extreme_stamps),
        cmocka_unit_test_teardown(test_gate_run_now_reads_clocks_or_fixed_value,
                                  teardown_gate),
        cmocka_unit_test(test_parse_boot_id_accepts_hex_and_uuid),
        cmocka_unit_test(test_parse_boot_id_rejects_bad_values),
        cmocka_unit_test_teardown(test_gate_disarmed_accepts_everything,
                                  teardown_gate),
        cmocka_unit_test_teardown(test_gate_arm_records_current_boot_and_clock,
                                  teardown_gate),
        cmocka_unit_test(test_cursor_parse_reads_all_parts),
        cmocka_unit_test(test_cursor_parse_rejects_incomplete_or_malformed),
        cmocka_unit_test(test_event_id_from_cursor),
        cmocka_unit_test(test_event_id_from_cursor_fails_closed),
        cmocka_unit_test(test_event_id_or_random),
        cmocka_unit_test(test_derived_event_id),
        cmocka_unit_test(test_stream_id_is_stable_hex),
        cmocka_unit_test(test_entry_stamp_counts_up),
        cmocka_unit_test(test_parse_hex_u64),
        cmocka_unit_test(test_cursor_run_start),
        cmocka_unit_test(test_usec_diff_saturates),
        cmocka_unit_test(test_active_journal_names),
        cmocka_unit_test(test_recent_seen_drops_copies),
        cmocka_unit_test(test_watch_slots_reserved_for_system_journal),
        cmocka_unit_test(test_mask_machine_id),
        cmocka_unit_test(test_cursor_drop_hash),
        cmocka_unit_test(test_proc_fd_check),
        cmocka_unit_test(test_flush_copy_rule),
        cmocka_unit_test(test_runtime_mark_updates),
        cmocka_unit_test(test_flush_copy_needs_two_dirs),
        cmocka_unit_test(test_heartbeat_due),
        cmocka_unit_test(test_heartbeat_id),
        cmocka_unit_test(test_watch_scan_skips_non_journals),
        cmocka_unit_test(test_watch_retries_file_without_header),
        cmocka_unit_test(test_diag_time_formats_utc),
        cmocka_unit_test_teardown(test_diagnose_reports_errors, teardown_gate),
        cmocka_unit_test_teardown(test_diagnose_empty_directory_is_clean,
                                  teardown_gate),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
