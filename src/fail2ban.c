#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "fail2ban.h"

int ps_f2b_jail_valid(const char *s) {
    if (!s || !s[0])
        return 0;
    size_t n = 0;
    for (; s[n]; n++) {
        char c = s[n];
        if (n + 1 >= PS_F2B_JAIL_MAX)
            return 0;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return 1;
}

int ps_ip_normalize(const char *in, char *out, size_t size) {
    unsigned char addr[16];
    if (!in || !out || size == 0)
        return -1;
    out[0] = '\0';
    int family = AF_INET;
    const unsigned char *bytes = addr;
    if (inet_pton(AF_INET, in, addr) != 1) {
        family = AF_INET6;
        if (inet_pton(AF_INET6, in, addr) != 1)
            return -1;
        // An IPv4-mapped address (::ffff:192.0.2.1) is the IPv4 host a
        // dual-stack socket reports; one host, one form.
        static const unsigned char mapped[12] = {0, 0, 0, 0, 0,    0,
                                                 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(addr, mapped, sizeof(mapped)) == 0) {
            family = AF_INET;
            bytes = addr + 12;
        }
    }
    if (size > (size_t)INT_MAX ||
        !inet_ntop(family, bytes, out, (socklen_t)size)) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

const char *ps_f2b_action_str(ps_f2b_action_t action) {
    return action == PS_F2B_UNBAN ? "unban" : "ban";
}

// Parses a decimal integer in [lo, hi]; the whole string must be the
// number, with no leading space or plus sign. Returns 0, or -1.
static int parse_ll(const char *s, long long lo, long long hi, long long *out) {
    if (!((s[0] >= '0' && s[0] <= '9') || s[0] == '-'))
        return -1;
    char *end;
    errno = 0;
    long long v = strtoll(s, &end, 10);
    if (*end != '\0' || errno == ERANGE || v < lo || v > hi)
        return -1;
    *out = v;
    return 0;
}

int ps_f2b_parse(ps_f2b_get_t get, void *ctx, ps_f2b_event_t *out) {
    char buf[64];
    memset(out, 0, sizeof(*out));
    out->failures = -1;
    out->bantime_sec = PS_F2B_BANTIME_UNKNOWN;

    if (get(ctx, "PAMSIGNAL_FAIL2BAN_ACTION", buf, sizeof(buf)) < 0)
        return -1;
    if (strcmp(buf, "ban") == 0)
        out->action = PS_F2B_BAN;
    else if (strcmp(buf, "unban") == 0)
        out->action = PS_F2B_UNBAN;
    else
        return -1;

    if (get(ctx, "PAMSIGNAL_FAIL2BAN_JAIL", out->jail, sizeof(out->jail)) < 0 ||
        !ps_f2b_jail_valid(out->jail)) {
        out->jail[0] = '\0';
        return -1;
    }
    if (get(ctx, "PAMSIGNAL_FAIL2BAN_IP", buf, sizeof(buf)) < 0 ||
        ps_ip_normalize(buf, out->ip, sizeof(out->ip)) < 0)
        return -1;

    if (out->action != PS_F2B_BAN)
        return 0;
    long long v;
    if (get(ctx, "PAMSIGNAL_FAIL2BAN_FAILURES", buf, sizeof(buf)) == 0 &&
        parse_ll(buf, 0, INT_MAX, &v) == 0)
        out->failures = (int)v;
    // Fail2Ban's bantime is whole seconds, -1 for a permanent ban; with
    // bantime.increment it can grow large, so up to 100 years.
    if (get(ctx, "PAMSIGNAL_FAIL2BAN_BANTIME", buf, sizeof(buf)) == 0 &&
        parse_ll(buf, -1, 3153600000LL, &v) == 0)
        out->bantime_sec = v;
    if (get(ctx, "PAMSIGNAL_FAIL2BAN_RESTORED", buf, sizeof(buf)) == 0 &&
        strcmp(buf, "1") == 0)
        out->restored = 1;
    return 0;
}

// --- Recent bans ---

static ps_f2b_slot_t *table_find(ps_f2b_table_t *t, const char *ip) {
    for (int i = 0; i < PS_F2B_SLOTS; i++) {
        if (t->slot[i].used && strcmp(t->slot[i].ip, ip) == 0)
            return &t->slot[i];
    }
    return NULL;
}

int ps_f2b_table_note(ps_f2b_table_t *t, const ps_f2b_event_t *ev,
                      uint64_t ts_usec, uint64_t *evicted_end) {
    if (!t || !ev || !ev->ip[0])
        return PS_F2B_NOTE_IGNORED;
    int ret = PS_F2B_NOTE_UPDATED;
    ps_f2b_slot_t *s = table_find(t, ev->ip);
    if (!s) {
        // A free slot, else the one whose ban ended first: a permanent
        // ban is the last to go.
        ps_f2b_slot_t *victim = NULL;
        uint64_t victim_end = UINT64_MAX;
        for (int i = 0; i < PS_F2B_SLOTS; i++) {
            ps_f2b_slot_t *c = &t->slot[i];
            if (!c->used) {
                victim = c;
                break;
            }
            uint64_t end = ps_f2b_ban_end(c);
            if (!victim || end < victim_end) {
                victim = c;
                victim_end = end;
            }
        }
        if (victim->used) {
            ret = PS_F2B_NOTE_EVICTED;
            if (evicted_end)
                *evicted_end = victim_end;
        } else {
            ret = PS_F2B_NOTE_INSERTED;
        }
        s = victim;
        memset(s, 0, sizeof(*s));
        s->used = 1;
        memcpy(s->ip, ev->ip, sizeof(s->ip));
        s->bantime_sec = PS_F2B_BANTIME_UNKNOWN;
    }
    if (ev->action == PS_F2B_BAN) {
        if (ts_usec >= s->ban_usec) {
            s->ban_usec = ts_usec;
            memcpy(s->jail, ev->jail, sizeof(s->jail));
            s->bantime_sec = ev->bantime_sec;
        }
    } else if (ts_usec >= s->unban_usec) {
        // An unban without a ban seen (it came before pamsignal started)
        // still says the IP was banned until now.
        s->unban_usec = ts_usec;
        if (!s->jail[0])
            memcpy(s->jail, ev->jail, sizeof(s->jail));
    }
    return ret;
}

uint64_t ps_f2b_ban_end(const ps_f2b_slot_t *s) {
    if (s->unban_usec >= s->ban_usec)
        return s->unban_usec;
    if (s->bantime_sec == -1)
        return UINT64_MAX;
    if (s->bantime_sec > 0) {
        uint64_t len = (uint64_t)s->bantime_sec * 1000000ULL;
        return s->ban_usec > UINT64_MAX - len ? UINT64_MAX : s->ban_usec + len;
    }
    return s->ban_usec;
}

ps_f2b_slot_t *ps_f2b_table_hit(ps_f2b_table_t *t, const char *ip,
                                uint64_t now_usec, uint64_t window_usec) {
    char norm[PS_F2B_IP_MAX];
    if (!t || window_usec == 0 || ps_ip_normalize(ip, norm, sizeof(norm)) < 0)
        return NULL;
    ps_f2b_slot_t *s = table_find(t, norm);
    if (!s || (s->ban_usec == 0 && s->unban_usec == 0) ||
        s->ban_usec > now_usec)
        return NULL;
    uint64_t end = ps_f2b_ban_end(s);
    if (end >= now_usec || now_usec - end <= window_usec)
        return s;
    return NULL;
}

void ps_f2b_ban_info(const ps_f2b_slot_t *s, uint64_t now_usec,
                     ps_f2b_ban_info_t *out) {
    memset(out, 0, sizeof(*out));
    memcpy(out->jail, s->jail, sizeof(out->jail));
    out->banned_usec = s->ban_usec;
    uint64_t end = ps_f2b_ban_end(s);
    out->still_banned = end > now_usec;
    out->ended_usec = out->still_banned ? 0 : end;
}
