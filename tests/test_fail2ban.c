#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "fail2ban.h"

// --- A fake journal entry for ps_f2b_parse ---

typedef struct {
    const char *name;
    const char *value;
} field_t;

typedef struct {
    field_t f[12];
    int n;
} entry_t;

static int entry_get(void *ctx, const char *field, char *buf, size_t size) {
    const entry_t *e = ctx;
    for (int i = 0; i < e->n; i++) {
        if (strcmp(e->f[i].name, field) != 0)
            continue;
        size_t len = strlen(e->f[i].value);
        if (len >= size)
            return -1;
        memcpy(buf, e->f[i].value, len + 1);
        return 0;
    }
    return -1;
}

static void entry_set(entry_t *e, const char *name, const char *value) {
    for (int i = 0; i < e->n; i++) {
        if (strcmp(e->f[i].name, name) == 0) {
            e->f[i].value = value;
            return;
        }
    }
    e->f[e->n].name = name;
    e->f[e->n].value = value;
    e->n++;
}

static void entry_drop(entry_t *e, const char *name) {
    for (int i = 0; i < e->n; i++) {
        if (strcmp(e->f[i].name, name) == 0) {
            e->f[i] = e->f[e->n - 1];
            e->n--;
            return;
        }
    }
}

static entry_t ban_entry(void) {
    entry_t e = {0};
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_ACTION", "ban");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_JAIL", "sshd");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_IP", "203.0.113.7");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_FAILURES", "5");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_BANTIME", "600");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_RESTORED", "0");
    return e;
}

// --- ps_f2b_parse ---

static void test_parse_ban(void **state) {
    (void)state;
    entry_t e = ban_entry();
    ps_f2b_event_t ev;
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
    assert_int_equal(ev.action, PS_F2B_BAN);
    assert_string_equal(ev.jail, "sshd");
    assert_string_equal(ev.ip, "203.0.113.7");
    assert_int_equal(ev.failures, 5);
    assert_int_equal(ev.bantime_sec, 600);
    assert_int_equal(ev.restored, 0);
}

static void test_parse_unban(void **state) {
    (void)state;
    entry_t e = {0};
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_ACTION", "unban");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_JAIL", "recidive");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_IP", "2001:DB8:0:0::1");
    // Ban-only fields on an unban are ignored.
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_FAILURES", "3");
    ps_f2b_event_t ev;
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
    assert_int_equal(ev.action, PS_F2B_UNBAN);
    assert_string_equal(ev.jail, "recidive");
    assert_string_equal(ev.ip, "2001:db8::1");
    assert_int_equal(ev.failures, -1);
    assert_int_equal(ev.bantime_sec, PS_F2B_BANTIME_UNKNOWN);
}

static void test_parse_permanent_and_restored(void **state) {
    (void)state;
    entry_t e = ban_entry();
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_BANTIME", "-1");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_RESTORED", "1");
    ps_f2b_event_t ev;
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
    assert_int_equal(ev.bantime_sec, -1);
    assert_int_equal(ev.restored, 1);
}

static void test_parse_required_fields(void **state) {
    (void)state;
    ps_f2b_event_t ev;
    const char *required[] = {"PAMSIGNAL_FAIL2BAN_ACTION",
                              "PAMSIGNAL_FAIL2BAN_JAIL",
                              "PAMSIGNAL_FAIL2BAN_IP"};
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); i++) {
        entry_t e = ban_entry();
        entry_drop(&e, required[i]);
        assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), -1);
    }

    entry_t e = ban_entry();
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_ACTION", "flush");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), -1);

    e = ban_entry();
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_IP", "not-an-ip");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), -1);

    e = ban_entry();
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_IP", "203.0.113.7 ");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), -1);

    e = ban_entry();
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_JAIL", "ssh d");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), -1);
    assert_string_equal(ev.jail, "");
}

static void test_parse_bad_optional_fields(void **state) {
    (void)state;
    ps_f2b_event_t ev;
    const char *bad_num[] = {"",  "abc", "5x", "-5", "99999999999999999999",
                             " 5"};
    for (size_t i = 0; i < sizeof(bad_num) / sizeof(bad_num[0]); i++) {
        entry_t e = ban_entry();
        entry_set(&e, "PAMSIGNAL_FAIL2BAN_FAILURES", bad_num[i]);
        entry_set(&e, "PAMSIGNAL_FAIL2BAN_BANTIME", bad_num[i]);
        assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
        assert_int_equal(ev.failures, -1);
        assert_int_equal(ev.bantime_sec, PS_F2B_BANTIME_UNKNOWN);
    }

    entry_t e = ban_entry();
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_BANTIME", "-2");
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_RESTORED", "yes");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
    assert_int_equal(ev.bantime_sec, PS_F2B_BANTIME_UNKNOWN);
    assert_int_equal(ev.restored, 0);

    // 100 years is the cap.
    e = ban_entry();
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_BANTIME", "3153600000");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
    assert_true(ev.bantime_sec == 3153600000LL);
    entry_set(&e, "PAMSIGNAL_FAIL2BAN_BANTIME", "3153600001");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
    assert_int_equal(ev.bantime_sec, PS_F2B_BANTIME_UNKNOWN);

    // Missing optional fields are unknown, not an error.
    e = ban_entry();
    entry_drop(&e, "PAMSIGNAL_FAIL2BAN_FAILURES");
    entry_drop(&e, "PAMSIGNAL_FAIL2BAN_BANTIME");
    entry_drop(&e, "PAMSIGNAL_FAIL2BAN_RESTORED");
    assert_int_equal(ps_f2b_parse(entry_get, &e, &ev), 0);
    assert_int_equal(ev.failures, -1);
    assert_int_equal(ev.bantime_sec, PS_F2B_BANTIME_UNKNOWN);
    assert_int_equal(ev.restored, 0);
}

// --- ps_f2b_jail_valid, ps_ip_normalize, ps_f2b_action_str ---

static void test_jail_valid(void **state) {
    (void)state;
    assert_true(ps_f2b_jail_valid("sshd"));
    assert_true(ps_f2b_jail_valid("nginx-http-auth"));
    assert_true(ps_f2b_jail_valid("my_jail.v2"));
    assert_false(ps_f2b_jail_valid(NULL));
    assert_false(ps_f2b_jail_valid(""));
    assert_false(ps_f2b_jail_valid("ssh d"));
    assert_false(ps_f2b_jail_valid("sshd\n"));
    assert_false(ps_f2b_jail_valid("a\"b"));
    assert_false(ps_f2b_jail_valid("<b>"));

    char name[PS_F2B_JAIL_MAX + 1];
    memset(name, 'a', sizeof(name));
    name[PS_F2B_JAIL_MAX - 1] = '\0'; // 63 characters
    assert_true(ps_f2b_jail_valid(name));
    name[PS_F2B_JAIL_MAX - 1] = 'a';
    name[PS_F2B_JAIL_MAX] = '\0'; // 64 characters
    assert_false(ps_f2b_jail_valid(name));
}

static void test_ip_normalize(void **state) {
    (void)state;
    char out[PS_F2B_IP_MAX];
    assert_int_equal(ps_ip_normalize("192.0.2.1", out, sizeof(out)), 0);
    assert_string_equal(out, "192.0.2.1");
    assert_int_equal(ps_ip_normalize("2001:0DB8::0001", out, sizeof(out)), 0);
    assert_string_equal(out, "2001:db8::1");
    // An IPv4-mapped address is the IPv4 host.
    assert_int_equal(ps_ip_normalize("::ffff:192.0.2.1", out, sizeof(out)), 0);
    assert_string_equal(out, "192.0.2.1");
    assert_int_equal(ps_ip_normalize("::FFFF:c000:0201", out, sizeof(out)), 0);
    assert_string_equal(out, "192.0.2.1");
    // Other IPv6 forms that embed an IPv4 address stay IPv6.
    assert_int_equal(ps_ip_normalize("64:ff9b::192.0.2.1", out, sizeof(out)),
                     0);
    assert_string_equal(out, "64:ff9b::c000:201");

    assert_int_equal(ps_ip_normalize("192.0.2", out, sizeof(out)), -1);
    assert_string_equal(out, "");
    assert_int_equal(ps_ip_normalize("host.example", out, sizeof(out)), -1);
    assert_int_equal(ps_ip_normalize("", out, sizeof(out)), -1);
    assert_int_equal(ps_ip_normalize(NULL, out, sizeof(out)), -1);
    assert_int_equal(ps_ip_normalize("192.0.2.1", NULL, 10), -1);
    assert_int_equal(ps_ip_normalize("192.0.2.1", out, 0), -1);

    char small[8];
    assert_int_equal(ps_ip_normalize("192.0.2.100", small, sizeof(small)), -1);
    assert_string_equal(small, "");
}

static void test_action_str(void **state) {
    (void)state;
    assert_string_equal(ps_f2b_action_str(PS_F2B_BAN), "ban");
    assert_string_equal(ps_f2b_action_str(PS_F2B_UNBAN), "unban");
}

// --- The ban table ---

#define SEC 1000000ULL
#define T0  (1765000000ULL * SEC)

static ps_f2b_table_t *table_new(void) {
    ps_f2b_table_t *t = calloc(1, sizeof(*t));
    assert_non_null(t);
    return t;
}

static ps_f2b_event_t mk(ps_f2b_action_t action, const char *ip,
                         long long bantime) {
    ps_f2b_event_t ev = {0};
    ev.action = action;
    snprintf(ev.jail, sizeof(ev.jail), "%s", "sshd");
    assert_int_equal(ps_ip_normalize(ip, ev.ip, sizeof(ev.ip)), 0);
    ev.failures = 5;
    ev.bantime_sec = bantime;
    return ev;
}

static void test_table_active_ban(void **state) {
    (void)state;
    ps_f2b_table_t *t = table_new();
    ps_f2b_event_t ban = mk(PS_F2B_BAN, "203.0.113.7", 600);
    ps_f2b_table_note(t, &ban, T0, NULL);

    uint64_t window = 3600 * SEC;
    ps_f2b_slot_t *s =
        ps_f2b_table_hit(t, "203.0.113.7", T0 + 60 * SEC, window);
    assert_non_null(s);
    assert_string_equal(s->jail, "sshd");
    assert_true(ps_f2b_ban_end(s) == T0 + 600 * SEC);

    ps_f2b_ban_info_t info;
    ps_f2b_ban_info(s, T0 + 60 * SEC, &info);
    assert_string_equal(info.jail, "sshd");
    assert_true(info.banned_usec == T0);
    assert_int_equal(info.still_banned, 1);
    assert_true(info.ended_usec == 0);

    // Unknown IPs and other IPs miss.
    assert_null(ps_f2b_table_hit(t, "203.0.113.8", T0 + 60 * SEC, window));
    assert_null(ps_f2b_table_hit(t, "bogus", T0 + 60 * SEC, window));
    free(t);
}

static void test_table_window(void **state) {
    (void)state;
    ps_f2b_table_t *t = table_new();
    ps_f2b_event_t ban = mk(PS_F2B_BAN, "203.0.113.7", 600);
    ps_f2b_table_note(t, &ban, T0, NULL);
    uint64_t end = T0 + 600 * SEC;
    uint64_t window = 3600 * SEC;

    // Expired by bantime, inside the window.
    ps_f2b_slot_t *s = ps_f2b_table_hit(t, "203.0.113.7", end + SEC, window);
    assert_non_null(s);
    ps_f2b_ban_info_t info;
    ps_f2b_ban_info(s, end + SEC, &info);
    assert_int_equal(info.still_banned, 0);
    assert_true(info.ended_usec == end);

    // Exactly at the edge of the window, then past it.
    assert_non_null(ps_f2b_table_hit(t, "203.0.113.7", end + window, window));
    assert_null(ps_f2b_table_hit(t, "203.0.113.7", end + window + 1, window));

    // A window of 0 turns the check off, even during the ban.
    assert_null(ps_f2b_table_hit(t, "203.0.113.7", T0 + SEC, 0));

    // A login before the ban does not count.
    assert_null(ps_f2b_table_hit(t, "203.0.113.7", T0 - SEC, window));
    free(t);
}

static void test_table_unban(void **state) {
    (void)state;
    ps_f2b_table_t *t = table_new();
    ps_f2b_event_t ban = mk(PS_F2B_BAN, "203.0.113.7", 600);
    ps_f2b_event_t unban = mk(PS_F2B_UNBAN, "203.0.113.7", 0);
    ps_f2b_table_note(t, &ban, T0, NULL);
    ps_f2b_table_note(t, &unban, T0 + 30 * SEC, NULL);

    uint64_t window = 60 * SEC;
    ps_f2b_slot_t *s =
        ps_f2b_table_hit(t, "203.0.113.7", T0 + 40 * SEC, window);
    assert_non_null(s);
    assert_true(ps_f2b_ban_end(s) == T0 + 30 * SEC);
    ps_f2b_ban_info_t info;
    ps_f2b_ban_info(s, T0 + 40 * SEC, &info);
    assert_int_equal(info.still_banned, 0);
    assert_true(info.ended_usec == T0 + 30 * SEC);
    // The unban ends the ban early: the bantime no longer matters.
    assert_null(ps_f2b_table_hit(t, "203.0.113.7", T0 + 91 * SEC, window));

    // Banned again after the unban.
    ps_f2b_table_note(t, &ban, T0 + 100 * SEC, NULL);
    s = ps_f2b_table_hit(t, "203.0.113.7", T0 + 101 * SEC, window);
    assert_non_null(s);
    ps_f2b_ban_info(s, T0 + 101 * SEC, &info);
    assert_int_equal(info.still_banned, 1);
    free(t);
}

static void test_table_order_independent(void **state) {
    (void)state;
    ps_f2b_event_t ban = mk(PS_F2B_BAN, "203.0.113.7", 600);
    ps_f2b_event_t unban = mk(PS_F2B_UNBAN, "203.0.113.7", 0);
    ps_f2b_table_t *a = table_new();
    ps_f2b_table_t *b = table_new();
    ps_f2b_table_note(a, &ban, T0, NULL);
    ps_f2b_table_note(a, &unban, T0 + 30 * SEC, NULL);
    ps_f2b_table_note(b, &unban, T0 + 30 * SEC, NULL);
    ps_f2b_table_note(b, &ban, T0, NULL);
    // An older ban read late does not replace a newer one.
    ps_f2b_event_t old = mk(PS_F2B_BAN, "203.0.113.7", -1);
    ps_f2b_table_note(a, &old, T0 - 1000 * SEC, NULL);

    uint64_t now = T0 + 40 * SEC;
    ps_f2b_slot_t *sa = ps_f2b_table_hit(a, "203.0.113.7", now, 60 * SEC);
    ps_f2b_slot_t *sb = ps_f2b_table_hit(b, "203.0.113.7", now, 60 * SEC);
    assert_non_null(sa);
    assert_non_null(sb);
    assert_true(sa->ban_usec == sb->ban_usec);
    assert_true(sa->unban_usec == sb->unban_usec);
    assert_true(sa->bantime_sec == sb->bantime_sec);
    assert_true(ps_f2b_ban_end(sa) == ps_f2b_ban_end(sb));
    free(a);
    free(b);
}

static void test_table_permanent_and_unknown(void **state) {
    (void)state;
    ps_f2b_table_t *t = table_new();
    ps_f2b_event_t perm = mk(PS_F2B_BAN, "198.51.100.1", -1);
    ps_f2b_event_t unknown =
        mk(PS_F2B_BAN, "198.51.100.2", PS_F2B_BANTIME_UNKNOWN);
    ps_f2b_table_note(t, &perm, T0, NULL);
    ps_f2b_table_note(t, &unknown, T0, NULL);

    uint64_t later = T0 + 365ULL * 86400 * SEC;
    ps_f2b_slot_t *s = ps_f2b_table_hit(t, "198.51.100.1", later, SEC);
    assert_non_null(s);
    assert_true(ps_f2b_ban_end(s) == UINT64_MAX);
    ps_f2b_ban_info_t info;
    ps_f2b_ban_info(s, later, &info);
    assert_int_equal(info.still_banned, 1);

    // An unknown length counts as ending when it began.
    s = ps_f2b_table_hit(t, "198.51.100.2", T0 + 10 * SEC, 60 * SEC);
    assert_non_null(s);
    assert_true(ps_f2b_ban_end(s) == T0);
    assert_null(ps_f2b_table_hit(t, "198.51.100.2", T0 + 61 * SEC, 60 * SEC));

    // A huge bantime saturates instead of wrapping.
    ps_f2b_slot_t big = {0};
    big.used = 1;
    big.ban_usec = UINT64_MAX - SEC;
    big.bantime_sec = 3153600000LL;
    assert_true(ps_f2b_ban_end(&big) == UINT64_MAX);
    free(t);
}

static void test_table_unban_only(void **state) {
    (void)state;
    // The ban came before pamsignal started; only its unban was seen.
    ps_f2b_table_t *t = table_new();
    ps_f2b_event_t unban = mk(PS_F2B_UNBAN, "203.0.113.9", 0);
    snprintf(unban.jail, sizeof(unban.jail), "%s", "recidive");
    ps_f2b_table_note(t, &unban, T0, NULL);
    ps_f2b_slot_t *s = ps_f2b_table_hit(t, "203.0.113.9", T0 + SEC, 60 * SEC);
    assert_non_null(s);
    assert_string_equal(s->jail, "recidive");
    ps_f2b_ban_info_t info;
    ps_f2b_ban_info(s, T0 + SEC, &info);
    assert_true(info.banned_usec == 0);
    assert_int_equal(info.still_banned, 0);
    assert_true(info.ended_usec == T0);
    free(t);
}

static void test_table_ipv6_forms(void **state) {
    (void)state;
    ps_f2b_table_t *t = table_new();
    ps_f2b_event_t ban = mk(PS_F2B_BAN, "2001:db8::1", 600);
    ps_f2b_table_note(t, &ban, T0, NULL);
    assert_non_null(ps_f2b_table_hit(t, "2001:0DB8:0000::0001", T0 + SEC, SEC));
    // Banned as IPv4, logging in through a dual-stack socket.
    ps_f2b_event_t v4 = mk(PS_F2B_BAN, "192.0.2.9", 600);
    ps_f2b_table_note(t, &v4, T0, NULL);
    assert_non_null(ps_f2b_table_hit(t, "::ffff:192.0.2.9", T0 + SEC, SEC));
    free(t);
}

static void test_table_eviction(void **state) {
    (void)state;
    ps_f2b_table_t *t = table_new();
    char ip[PS_F2B_IP_MAX];
    // Fill every slot: 10.0.x.y banned for 600 s at T0 + i seconds, so the
    // bans end in the same order. The last one is permanent.
    for (int i = 0; i < PS_F2B_SLOTS; i++) {
        snprintf(ip, sizeof(ip), "10.0.%d.%d", i / 256, i % 256);
        ps_f2b_event_t ev = mk(PS_F2B_BAN, ip, i == 0 ? -1 : 600);
        assert_int_equal(
            ps_f2b_table_note(t, &ev, T0 + (uint64_t)i * SEC, NULL),
            PS_F2B_NOTE_INSERTED);
    }
    // An IP already in the table is updated, not added.
    ps_f2b_event_t again = mk(PS_F2B_BAN, "10.0.0.2", 600);
    assert_int_equal(ps_f2b_table_note(t, &again, T0 + 50 * SEC, NULL),
                     PS_F2B_NOTE_UPDATED);

    // A new IP drops the ban that ended first: 10.0.0.1 (10.0.0.0 is
    // permanent, 10.0.0.2 was banned again).
    ps_f2b_event_t extra = mk(PS_F2B_BAN, "192.0.2.200", -1);
    uint64_t now = T0 + 200000 * SEC;
    uint64_t end = 0;
    assert_int_equal(ps_f2b_table_note(t, &extra, now, &end),
                     PS_F2B_NOTE_EVICTED);
    assert_true(end == T0 + 601 * SEC);
    uint64_t wide = 200000 * SEC;
    assert_non_null(ps_f2b_table_hit(t, "192.0.2.200", now, SEC));
    assert_null(ps_f2b_table_hit(t, "10.0.0.1", now, wide));
    assert_non_null(ps_f2b_table_hit(t, "10.0.0.0", now, SEC));
    assert_non_null(ps_f2b_table_hit(t, "10.0.0.2", now, wide));
    assert_non_null(ps_f2b_table_hit(t, "10.0.0.3", now, wide));

    // NULL evicted_end is allowed.
    ps_f2b_event_t extra2 = mk(PS_F2B_BAN, "192.0.2.201", -1);
    assert_int_equal(ps_f2b_table_note(t, &extra2, now, NULL),
                     PS_F2B_NOTE_EVICTED);
    assert_null(ps_f2b_table_hit(t, "10.0.0.3", now, wide));

    // Bad input is ignored.
    assert_int_equal(ps_f2b_table_note(t, NULL, now, NULL),
                     PS_F2B_NOTE_IGNORED);
    ps_f2b_event_t empty = {0};
    assert_int_equal(ps_f2b_table_note(t, &empty, now, NULL),
                     PS_F2B_NOTE_IGNORED);
    assert_int_equal(ps_f2b_table_note(NULL, &extra, now, NULL),
                     PS_F2B_NOTE_IGNORED);
    assert_null(ps_f2b_table_hit(NULL, "192.0.2.200", now, SEC));
    free(t);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_parse_ban),
        cmocka_unit_test(test_parse_unban),
        cmocka_unit_test(test_parse_permanent_and_restored),
        cmocka_unit_test(test_parse_required_fields),
        cmocka_unit_test(test_parse_bad_optional_fields),
        cmocka_unit_test(test_jail_valid),
        cmocka_unit_test(test_ip_normalize),
        cmocka_unit_test(test_action_str),
        cmocka_unit_test(test_table_active_ban),
        cmocka_unit_test(test_table_window),
        cmocka_unit_test(test_table_unban),
        cmocka_unit_test(test_table_order_independent),
        cmocka_unit_test(test_table_permanent_and_unknown),
        cmocka_unit_test(test_table_unban_only),
        cmocka_unit_test(test_table_ipv6_forms),
        cmocka_unit_test(test_table_eviction),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
