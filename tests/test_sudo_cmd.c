#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "sudo_cmd.h"

// --- ps_parse_sudo_line: lines as sudo 1.9.9 to 1.9.17 write them ---

static void test_parse_plain(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(
        ps_parse_sudo_line("   alice : TTY=pts/0 ; PWD=/home/alice ; "
                           "USER=root ; COMMAND=/usr/bin/apt install nginx",
                           PS_SUDO_DETAIL_FULL, &c),
        0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_string_equal(c.actor, "alice");
    assert_string_equal(c.target, "root");
    assert_string_equal(c.tty, "pts/0");
    assert_string_equal(c.cwd, "/home/alice");
    assert_string_equal(c.program, "/usr/bin/apt");
    assert_string_equal(c.args, "install nginx");
    assert_int_equal(c.secret_rules, 0);
    assert_int_equal(c.truncated, 0);
}

static void test_parse_no_tty_no_args(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line("   alice : PWD=/ ; USER=bob ; "
                                        "COMMAND=/bin/true",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_string_equal(c.tty, "");
    assert_string_equal(c.target, "bob");
    assert_string_equal(c.program, "/bin/true");
    assert_string_equal(c.args, "");
}

static void test_parse_env_and_group(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(
        ps_parse_sudo_line("alice : TTY=pts/1 ; PWD=/srv ; USER=root ; "
                           "GROUP=adm ; ENV=LANG=C FOO=bar ; "
                           "COMMAND=/usr/bin/env",
                           PS_SUDO_DETAIL_FULL, &c),
        0);
    assert_string_equal(c.env, "LANG=C FOO=bar");
    assert_string_equal(c.program, "/usr/bin/env");
}

static void test_parse_denied(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line("     bob : user NOT in sudoers ; "
                                        "PWD=/ ; USER=root ; COMMAND=/bin/true",
                                        PS_SUDO_DETAIL_PROGRAM, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_DENIED);
    assert_int_equal(c.reason, PS_SUDO_REASON_NOT_IN_SUDOERS);
    assert_string_equal(c.actor, "bob");
    assert_string_equal(c.program, "/bin/true");

    assert_int_equal(ps_parse_sudo_line("alice : command not allowed ; "
                                        "TTY=pts/0 ; PWD=/ ; USER=root ; "
                                        "COMMAND=/usr/bin/vi /etc/shadow",
                                        PS_SUDO_DETAIL_PROGRAM, &c),
                     0);
    assert_int_equal(c.reason, PS_SUDO_REASON_NOT_ALLOWED);
    assert_string_equal(c.args, "");
}

// Failed passwords are counted from pam_unix's lines already; other sudo
// messages are not command lines.
static void test_parse_ignored(void **state) {
    (void)state;
    static const char *const lines[] = {
        "   alice : 3 incorrect password attempts ; PWD=/ ; USER=root ; "
        "COMMAND=/bin/true",
        "pam_unix(sudo:session): session opened for user root(uid=0) by "
        "alice(uid=1000)",
        "   alice : PWD=/ ; USER=root",
        "alice: PWD=/ ; USER=root ; COMMAND=/bin/true",
        " : PWD=/ ; USER=root ; COMMAND=/bin/true",
        "",
    };
    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        ps_sudo_cmd_t c;
        assert_int_equal(ps_parse_sudo_line(lines[i], PS_SUDO_DETAIL_FULL, &c),
                         -1);
    }
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line(NULL, PS_SUDO_DETAIL_FULL, &c), -1);
}

// sudo does not escape " ; ": a directory or an argument can carry text
// that looks like more fields. Measured on sudo 1.9.9, 1.9.13, 1.9.15 and
// 1.9.17.
static void test_parse_forged(void **state) {
    (void)state;
    static const char *const lines[] = {
        // cd "/tmp/a ; USER=evil ; COMMAND=/bin/fake" && sudo /bin/true
        "   alice : PWD=/tmp/a ; USER=evil ; COMMAND=/bin/fake ; USER=root "
        "; COMMAND=/bin/true",
        // sudo /bin/echo 'x ; USER=evil ; COMMAND=/bin/fake'
        "   alice : PWD=/ ; USER=root ; COMMAND=/bin/echo 'x ; USER=evil ; "
        "COMMAND=/bin/fake'",
        // only the command name repeated
        "   alice : PWD=/ ; USER=root ; COMMAND=/bin/rm -rf /x ; "
        "COMMAND=/bin/ls",
        // two ENV=
        "   alice : PWD=/a ; ENV=X=1 ; USER=root ; ENV=Y=2 ; COMMAND=/bin/ls",
        // after a denial
        "     bob : user NOT in sudoers ; PWD=/x ; USER=root ; COMMAND=/a ; "
        "USER=root ; COMMAND=/b",
    };
    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        ps_sudo_cmd_t c;
        assert_int_equal(ps_parse_sudo_line(lines[i], PS_SUDO_DETAIL_FULL, &c),
                         0);
        assert_int_equal(c.status, PS_SUDO_FORGED);
        assert_string_not_equal(c.actor, "");
        assert_string_equal(c.program, "");
        assert_string_equal(c.args, "");
        assert_string_equal(c.target, "");
    }

    // The secret rules still run over a forged line.
    ps_sudo_cmd_t c;
    ps_parse_sudo_line("   alice : PWD=/x ; USER=a ; COMMAND=/b ; USER=root ; "
                       "COMMAND=/usr/bin/env PGPASSWORD=hunter2 psql",
                       PS_SUDO_DETAIL_PROGRAM, &c);
    assert_int_equal(c.status, PS_SUDO_FORGED);
    assert_int_equal(c.secret_rules, PS_SECRET_VARIABLE);
}

// A " ; " that is not followed by a field name is ordinary text.
static void test_parse_semicolon_in_args(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line("alice : PWD=/a ; b ; USER=root ; "
                                        "COMMAND=/bin/sh -c apt update ; apt "
                                        "upgrade",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_string_equal(c.cwd, "/a ; b");
    assert_string_equal(c.args, "-c apt update ; apt upgrade");
}

// sudo -R and -D, captured on sudo 1.9.15: CHROOT= comes before PWD=, and
// -D shows as PWD= with no CWD= field.
static void test_parse_chroot_and_cwd(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line("   alice : CHROOT=/srv/jail ; "
                                        "PWD=/tmp ; USER=root ; "
                                        "COMMAND=/bin/true",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_string_equal(c.cwd, "/tmp");
    assert_string_equal(c.target, "root");
    assert_string_equal(c.program, "/bin/true");

    assert_int_equal(ps_parse_sudo_line("alice : TTY=pts/0 ; CHROOT=/a ; b ; "
                                        "PWD=/ ; USER=root ; COMMAND=/bin/ls",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_string_equal(c.tty, "pts/0");
    assert_string_equal(c.cwd, "/");

    assert_int_equal(ps_parse_sudo_line("alice : command not allowed ; "
                                        "CHROOT=/srv/jail ; PWD=/ ; "
                                        "USER=root ; COMMAND=/bin/sh",
                                        PS_SUDO_DETAIL_PROGRAM, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_DENIED);
    assert_string_equal(c.program, "/bin/sh");

    // Older releases put CHROOT= and CWD= after PWD=.
    assert_int_equal(ps_parse_sudo_line("alice : PWD=/home ; CWD=/tmp ; "
                                        "USER=root ; COMMAND=/bin/true",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_string_equal(c.cwd, "/home");

    // sudo -g: GROUP= between USER= and COMMAND=.
    assert_int_equal(ps_parse_sudo_line("   alice : PWD=/ ; USER=alice ; "
                                        "GROUP=alice ; COMMAND=/bin/true",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_string_equal(c.target, "alice");
    assert_string_equal(c.program, "/bin/true");

    // No PWD= at all.
    assert_int_equal(ps_parse_sudo_line("alice : TTY=pts/0 ; USER=root ; "
                                        "COMMAND=/bin/true",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_string_equal(c.cwd, "");
}

// One USER= and one COMMAND=, but not in sudo's shape: reported, not
// dropped.
static void test_parse_bad_shape(void **state) {
    (void)state;
    static const char *const lines[] = {
        "alice : PWD=/ ; COMMAND=/bin/true ; USER=root",
        "alice : TTY=pts/0 ; junk ; USER=root ; COMMAND=/bin/true",
        "alice : PWD=/ ; USER= ; COMMAND=/bin/true",
        "alice : PWD=/ ; USER=ro ot ; COMMAND=/bin/true",
        "alice : PWD=/ ; USER=root ; COMMAND= /bin/true",
        "alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/true ; x",
    };
    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        ps_sudo_cmd_t c;
        assert_int_equal(ps_parse_sudo_line(lines[i], PS_SUDO_DETAIL_FULL, &c),
                         0);
        if (i == sizeof(lines) / sizeof(lines[0]) - 1) {
            // " ; x" after the command is part of its arguments.
            assert_int_equal(c.status, PS_SUDO_RAN);
            continue;
        }
        assert_int_equal(c.status, PS_SUDO_FORGED);
        assert_string_equal(c.actor, "alice");
        assert_string_equal(c.program, "");
        assert_string_equal(c.target, "");
    }
}

// --- Detail levels ---

#define SECRET_LINE                                                       \
    "   alice : TTY=pts/0 ; PWD=/srv/app ; USER=root ; ENV=MYSQL_PWD=s1 " \
    "; COMMAND=/usr/bin/mysql -uroot -phunter2 appdb"

static void test_detail_program(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(
        ps_parse_sudo_line(SECRET_LINE, PS_SUDO_DETAIL_PROGRAM, &c), 0);
    assert_int_equal(c.detail, PS_SUDO_DETAIL_PROGRAM);
    assert_string_equal(c.program, "/usr/bin/mysql");
    assert_string_equal(c.args, "");
    assert_string_equal(c.cwd, "");
    assert_string_equal(c.env, "");
    assert_string_equal(c.tty, "pts/0");
    // The rules ran over everything anyway.
    assert_int_equal(c.secret_rules, PS_SECRET_OPTION | PS_SECRET_VARIABLE);

    // OFF keeps what PROGRAM keeps: the alerts still name the program.
    assert_int_equal(ps_parse_sudo_line(SECRET_LINE, PS_SUDO_DETAIL_OFF, &c),
                     0);
    assert_int_equal(c.detail, PS_SUDO_DETAIL_PROGRAM);
    assert_string_equal(c.args, "");
}

static void test_detail_redacted(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(
        ps_parse_sudo_line(SECRET_LINE, PS_SUDO_DETAIL_REDACTED, &c), 0);
    assert_string_equal(c.args, "-uroot -p[REDACTED] appdb");
    assert_string_equal(c.env, "MYSQL_PWD=[REDACTED]");
    assert_string_equal(c.cwd, "/srv/app");
    assert_null(strstr(c.args, "hunter2"));
    assert_int_equal(c.secret_rules, PS_SECRET_OPTION | PS_SECRET_VARIABLE);
}

static void test_detail_full(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line(SECRET_LINE, PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_string_equal(c.args, "-uroot -phunter2 appdb");
    assert_string_equal(c.env, "MYSQL_PWD=s1");
    assert_int_equal(c.secret_rules, PS_SECRET_OPTION | PS_SECRET_VARIABLE);
}

// Arguments longer than the field are cut at a word boundary, after
// redaction, and the cut is reported.
static void test_detail_truncated(void **state) {
    (void)state;
    char line[2048];
    int n = snprintf(line, sizeof(line),
                     "alice : PWD=/ ; USER=root ; COMMAND=/bin/echo");
    while ((size_t)n < sizeof(line) - 40)
        n += snprintf(line + n, sizeof(line) - (size_t)n, " word");
    snprintf(line + n, sizeof(line) - (size_t)n, " --token=abcdef");

    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line(line, PS_SUDO_DETAIL_REDACTED, &c), 0);
    assert_int_equal(c.truncated, 1);
    assert_true(strlen(c.args) < PS_SUDO_ARGS_MAX);
    assert_int_equal(c.args[strlen(c.args) - 1], 'd'); // ends on "word"
    // The secret beyond the cut was still found.
    assert_int_equal(c.secret_rules, PS_SECRET_OPTION);
}

static void test_sanitized(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line("alice : PWD=/ ; USER=root ; "
                                        "COMMAND=/bin/echo a\tb\x1b[31m",
                                        PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_string_equal(c.args, "a?b?[31m");
}

// --- ps_secret_scan ---

typedef struct {
    const char *program;
    const char *text;
    unsigned rules;
    const char *redacted;
} scan_case_t;

static void test_secret_scan_rules(void **state) {
    (void)state;
    static const scan_case_t cases[] = {
        {"/usr/bin/mysql", "-u root -pS3cret db", PS_SECRET_OPTION,
         "-u root -p[REDACTED] db"},
        // mysql's bare -p and --password prompt
        {"/usr/bin/mysql", "-u root -p db", 0, "-u root -p db"},
        {"/usr/bin/mysql", "--password db", 0, "--password db"},
        {"/usr/bin/mariadb-dump", "--password=x db", PS_SECRET_OPTION,
         "--password=[REDACTED] db"},
        {"/usr/bin/tool", "--password hunter2 --verbose", PS_SECRET_OPTION,
         "--password [REDACTED] --verbose"},
        {"/usr/bin/tool", "--api-key=k1 --token t2", PS_SECRET_OPTION,
         "--api-key=[REDACTED] --token [REDACTED]"},
        {"/usr/bin/tool", "--token-file=/etc/t --password-path=/p", 0,
         "--token-file=/etc/t --password-path=/p"},
        {"/usr/bin/sshpass", "-p pw ssh host", PS_SECRET_OPTION,
         "-p [REDACTED] ssh host"},
        // -p means something else to most programs
        {"/bin/mkdir", "-p /srv/x", 0, "-p /srv/x"},
        {"/usr/bin/env", "PGPASSWORD=pw AWS_SECRET_ACCESS_KEY=k psql",
         PS_SECRET_VARIABLE,
         "PGPASSWORD=[REDACTED] AWS_SECRET_ACCESS_KEY=[REDACTED] psql"},
        {"/usr/bin/env", "PWD=/x OLDPWD=/y BYPASS=1 REDIS_PASS=p",
         PS_SECRET_VARIABLE, "PWD=/x OLDPWD=/y BYPASS=1 REDIS_PASS=[REDACTED]"},
        {"/usr/bin/curl", "-H Authorization: Bearer abc.def https://x/",
         PS_SECRET_AUTH_HEADER,
         "-H Authorization: Bearer [REDACTED] https://x/"},
        {"/usr/bin/curl", "-H X-API-Key: k123 https://x/",
         PS_SECRET_AUTH_HEADER, "-H X-API-Key: [REDACTED] https://x/"},
        {"/usr/bin/git", "clone https://bob:pw@git.example/r.git",
         PS_SECRET_URL_CREDENTIAL,
         "clone https://bob:[REDACTED]@git.example/r.git"},
        {"/usr/bin/git", "clone https://git.example/r.git", 0,
         "clone https://git.example/r.git"},
        {"/usr/bin/git", "clone https://bob:p@ss@git.example/r@x.git",
         PS_SECRET_URL_CREDENTIAL,
         "clone https://bob:[REDACTED]@git.example/r@x.git"},
        {"/usr/bin/curl", "https://bob@x:8080/a?b=c:d@e", 0,
         "https://bob@x:8080/a?b=c:d@e"},
        {"/usr/bin/curl", "-u bob:pw https://x/", PS_SECRET_USER_PASSWORD,
         "-u bob:[REDACTED] https://x/"},
        {"/usr/bin/curl", "-ubob:pw --user=a:b https://x/",
         PS_SECRET_USER_PASSWORD,
         "-ubob:[REDACTED] --user=a:[REDACTED] https://x/"},
        // -u without a password, and -u for another program
        {"/usr/bin/curl", "-u bob https://x/", 0, "-u bob https://x/"},
        {"/usr/sbin/useradd", "-u 1000 -m bob", 0, "-u 1000 -m bob"},
        {"/usr/bin/aws", "configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE",
         PS_SECRET_KNOWN_TOKEN, "configure set aws_access_key_id [REDACTED]"},
        {"/usr/bin/gh",
         "auth login --with-token=x ghp_0123456789abcdefghijklmnopqrstuvwxyz",
         PS_SECRET_KNOWN_TOKEN | PS_SECRET_OPTION,
         "auth login --with-token=[REDACTED] [REDACTED]"},
        // too short, or inside a word
        {"/bin/echo", "ghp_short xAKIAIOSFODNN7EXAMPLE", 0,
         "ghp_short xAKIAIOSFODNN7EXAMPLE"},
        {NULL, "/home/alice", 0, "/home/alice"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char out[512];
        int cut = -1;
        unsigned rules = ps_secret_scan(cases[i].program, cases[i].text, out,
                                        sizeof(out), &cut);
        if (rules != cases[i].rules || strcmp(out, cases[i].redacted) != 0)
            fail_msg("case %zu: rules %#x want %#x, got \"%s\"", i, rules,
                     cases[i].rules, out);
        assert_int_equal(cut, 0);
    }
}

// Without an output buffer only the rules are returned; a buffer too small
// is cut between words.
static void test_secret_scan_buffers(void **state) {
    (void)state;
    assert_int_equal(ps_secret_scan("/usr/bin/mysql", "-px", NULL, 0, NULL),
                     PS_SECRET_OPTION);
    char out[12];
    int cut = 0;
    assert_int_equal(ps_secret_scan("/usr/bin/tool", "aaaa bbbb --token=t", out,
                                    sizeof(out), &cut),
                     PS_SECRET_OPTION);
    assert_int_equal(cut, 1);
    assert_string_equal(out, "aaaa bbbb ");
    assert_int_equal(ps_secret_scan(NULL, NULL, out, sizeof(out), NULL), 0);
}

static void test_secret_rules_names(void **state) {
    (void)state;
    char buf[PS_SECRET_RULES_MAX];
    ps_secret_rules_str(PS_SECRET_ALL, buf, sizeof(buf));
    assert_string_equal(buf, "secret_option,secret_variable,auth_header,"
                             "url_credential,user_password,known_token");
    assert_int_equal(ps_secret_rules_parse(buf), PS_SECRET_ALL);
    ps_secret_rules_str(0, buf, sizeof(buf));
    assert_string_equal(buf, "");
    assert_int_equal(ps_secret_rules_parse("known_token,bogus,secret_option"),
                     PS_SECRET_KNOWN_TOKEN | PS_SECRET_OPTION);
    assert_int_equal(ps_secret_rules_parse(""), 0);
    assert_int_equal(ps_secret_rules_parse(NULL), 0);

    char small[8];
    ps_secret_rules_str(PS_SECRET_ALL, small, sizeof(small));
    assert_string_equal(small, "");
}

static void test_names(void **state) {
    (void)state;
    ps_sudo_detail_t d;
    assert_int_equal(ps_sudo_detail_parse("Redacted", &d), 0);
    assert_int_equal(d, PS_SUDO_DETAIL_REDACTED);
    assert_int_equal(ps_sudo_detail_parse("off", &d), 0);
    assert_int_equal(d, PS_SUDO_DETAIL_OFF);
    assert_int_equal(ps_sudo_detail_parse("all", &d), -1);
    assert_string_equal(ps_sudo_detail_str(PS_SUDO_DETAIL_FULL), "full");
    assert_string_equal(ps_sudo_reason_str(PS_SUDO_REASON_NOT_IN_SUDOERS),
                        "not_in_sudoers");
    assert_int_equal(ps_sudo_reason_parse("command_not_allowed"),
                     PS_SUDO_REASON_NOT_ALLOWED);
    assert_int_equal(ps_sudo_reason_parse("x"), PS_SUDO_REASON_NONE);
    assert_string_equal(ps_sudo_reason_str(PS_SUDO_REASON_NONE), "");
}

// --- Lines cut short and lines split over several entries ---

static void test_parse_cut(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    // The command is before the cut and no ENV=: parsed, marked truncated.
    assert_int_equal(ps_parse_sudo_line_cut("alice : PWD=/ ; USER=root ; "
                                            "COMMAND=/bin/ls -la /very",
                                            1, PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_int_equal(c.truncated, 1);
    assert_string_equal(c.program, "/bin/ls");

    // No COMMAND= before the cut: it cannot be checked.
    assert_int_equal(ps_parse_sudo_line_cut("alice : PWD=/tmp/aaaa", 1,
                                            PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_FORGED);
    assert_string_equal(c.actor, "alice");

    // An ENV= value could hide a fake COMMAND= with the real one past the
    // cut.
    assert_int_equal(
        ps_parse_sudo_line_cut("alice : PWD=/ ; USER=root ; ENV=A=1 ; "
                               "COMMAND=/bin/true",
                               1, PS_SUDO_DETAIL_FULL, &c),
        0);
    assert_int_equal(c.status, PS_SUDO_FORGED);

    // The same line, not cut, is fine.
    assert_int_equal(ps_parse_sudo_line_cut("alice : PWD=/ ; USER=root ; "
                                            "ENV=A=1 ; COMMAND=/bin/true",
                                            0, PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_string_equal(c.env, "A=1");

    // So could a CHROOT= or CWD= value: both are the caller's own text.
    assert_int_equal(ps_parse_sudo_line_cut("alice : CHROOT=/a ; PWD=/ ; "
                                            "USER=root ; COMMAND=/bin/true",
                                            1, PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_FORGED);
    assert_int_equal(ps_parse_sudo_line_cut("alice : PWD=/ ; CWD=/a ; "
                                            "USER=root ; COMMAND=/bin/true",
                                            1, PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_int_equal(c.status, PS_SUDO_FORGED);

    // A continuation is never a line of its own.
    assert_int_equal(ps_parse_sudo_line("alice : (command continued) x ; "
                                        "USER=root ; COMMAND=/bin/true",
                                        PS_SUDO_DETAIL_FULL, &c),
                     -1);
}

static void test_cmd_reduce(void **state) {
    (void)state;
    ps_sudo_cmd_t c;
    assert_int_equal(ps_parse_sudo_line(SECRET_LINE, PS_SUDO_DETAIL_FULL, &c),
                     0);
    assert_non_null(strstr(c.args, "hunter2"));
    ps_sudo_cmd_t r = c;
    ps_sudo_cmd_reduce(&r, PS_SUDO_DETAIL_FULL);
    assert_memory_equal(&r, &c, sizeof(c));

    ps_sudo_cmd_reduce(&r, PS_SUDO_DETAIL_REDACTED);
    assert_int_equal(r.detail, PS_SUDO_DETAIL_REDACTED);
    assert_string_equal(r.args, "-uroot -p[REDACTED] appdb");
    assert_string_equal(r.env, "MYSQL_PWD=[REDACTED]");
    assert_string_equal(r.cwd, "/srv/app");
    assert_string_equal(r.program, "/usr/bin/mysql");

    // Lower again; raising is never possible.
    ps_sudo_cmd_reduce(&r, PS_SUDO_DETAIL_OFF);
    assert_int_equal(r.detail, PS_SUDO_DETAIL_PROGRAM);
    assert_string_equal(r.args, "");
    assert_string_equal(r.env, "");
    assert_string_equal(r.cwd, "");
    assert_string_equal(r.program, "/usr/bin/mysql");
    ps_sudo_cmd_reduce(&r, PS_SUDO_DETAIL_FULL);
    assert_int_equal(r.detail, PS_SUDO_DETAIL_PROGRAM);
}

static void test_continuation_and_start(void **state) {
    (void)state;
    char actor[64];
    const char *rest = NULL;
    assert_int_equal(ps_sudo_continuation("   alice : (command continued) "
                                          "bbb ; USER=root",
                                          actor, sizeof(actor), &rest),
                     1);
    assert_string_equal(actor, "alice");
    assert_string_equal(rest, "bbb ; USER=root");
    assert_int_equal(ps_sudo_continuation("alice : PWD=/ ; USER=root", actor,
                                          sizeof(actor), &rest),
                     0);
    assert_int_equal(
        ps_sudo_line_start("alice : PWD=/ ; USER=root", actor, sizeof(actor)),
        1);
    assert_int_equal(ps_sudo_line_start("alice : (command continued) x", actor,
                                        sizeof(actor)),
                     0);
    assert_int_equal(ps_sudo_line_start("pam_unix(sudo:session): session "
                                        "opened for user root",
                                        actor, sizeof(actor)),
                     0);
    char small[4];
    assert_int_equal(ps_sudo_line_start("alice : PWD=/", small, sizeof(small)),
                     0);
}

static void test_rest_has_fields(void **state) {
    (void)state;
    assert_true(ps_sudo_rest_has_fields("bbb ; USER=root ; COMMAND=/x"));
    assert_true(ps_sudo_rest_has_fields("; USER=root"));
    assert_true(ps_sudo_rest_has_fields("COMMAND=/bin/echo evil"));
    assert_true(ps_sudo_rest_has_fields("x ; ENV=A=1"));
    assert_false(ps_sudo_rest_has_fields("aaaaaaaaaa bbbb"));
    assert_false(ps_sudo_rest_has_fields("USERS=x"));
}

static ps_sudo_cmd_t meta_for(pid_t pid) {
    ps_sudo_cmd_t m;
    memset(&m, 0, sizeof(m));
    m.pid = pid;
    m.uid = 1001;
    m.timestamp_usec = 1774794181000000ULL;
    snprintf(m.hostname, sizeof(m.hostname), "web1");
    snprintf(m.event_id, sizeof(m.event_id), "abc-1");
    return m;
}

// The attack measured on sudo 1.9.15: a directory named like more fields,
// long enough that sudo splits the line right after the fake command.
static void test_pending_split_forgery(void **state) {
    (void)state;
    static ps_sudo_pending_set_t set;
    memset(&set, 0, sizeof(set));
    ps_sudo_cmd_t m = meta_for(182);
    ps_sudo_pending_t *s = ps_sudo_pending_free(&set);
    assert_non_null(s);
    ps_sudo_pending_begin(s, "alice",
                          "   alice : PWD=/tmp/x ; USER=root ; "
                          "COMMAND=/bin/true",
                          0, &m, 10);
    assert_ptr_equal(ps_sudo_pending_find(&set, 182), s);
    assert_null(ps_sudo_pending_find(&set, 183));
    ps_sudo_pending_append(s, "/bbbbbbbb", 0, 11);
    ps_sudo_pending_append(s, "bbbb ; USER=root ; COMMAND=/bin/echo evil", 0,
                           12);
    ps_sudo_cmd_t c;
    assert_int_equal(ps_sudo_pending_take(s, PS_SUDO_DETAIL_PROGRAM, &c), 0);
    assert_int_equal(c.status, PS_SUDO_FORGED);
    assert_string_equal(c.actor, "alice");
    assert_int_equal(c.pid, 182);
    assert_int_equal(c.uid, 1001);
    assert_string_equal(c.hostname, "web1");
    assert_string_equal(c.event_id, "abc-1");
    assert_null(ps_sudo_pending_find(&set, 182));
}

// A legitimate long command, split inside its arguments: the joined line
// keeps them all, and the secret rules see the whole of it.
static void test_pending_split_legit(void **state) {
    (void)state;
    static ps_sudo_pending_set_t set;
    memset(&set, 0, sizeof(set));
    ps_sudo_cmd_t m = meta_for(178);
    ps_sudo_pending_t *s = ps_sudo_pending_free(&set);
    ps_sudo_pending_begin(s, "alice",
                          "   alice : PWD=/ ; USER=root ; COMMAND=/bin/echo "
                          "short arg",
                          0, &m, 10);
    ps_sudo_pending_append(s, "aaaa --password=hunter2", 0, 11);
    ps_sudo_cmd_t c;
    assert_int_equal(ps_sudo_pending_take(s, PS_SUDO_DETAIL_FULL, &c), 0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_string_equal(c.args, "short arg aaaa --password=hunter2");
    assert_int_equal(c.secret_rules, PS_SECRET_OPTION);
    assert_int_equal(c.truncated, 0);
}

static void test_pending_slots(void **state) {
    (void)state;
    static ps_sudo_pending_set_t set;
    memset(&set, 0, sizeof(set));
    for (int i = 0; i < PS_SUDO_PENDING_SLOTS; i++) {
        ps_sudo_cmd_t m = meta_for(100 + i);
        ps_sudo_pending_t *s = ps_sudo_pending_free(&set);
        assert_non_null(s);
        ps_sudo_pending_begin(s, "alice",
                              "alice : PWD=/ ; USER=root ; "
                              "COMMAND=/bin/true",
                              0, &m, (uint64_t)(50 - i));
    }
    assert_null(ps_sudo_pending_free(&set));
    // The oldest is the one whose latest piece came first.
    ps_sudo_pending_t *old = ps_sudo_pending_oldest(&set);
    assert_non_null(old);
    assert_int_equal(old->pid, 100 + PS_SUDO_PENDING_SLOTS - 1);
    ps_sudo_cmd_t c;
    assert_int_equal(ps_sudo_pending_take(old, PS_SUDO_DETAIL_PROGRAM, &c), 0);
    assert_non_null(ps_sudo_pending_free(&set));
    assert_null(ps_sudo_pending_find(&set, 0));
}

// A joined line longer than the buffer is cut; with an ENV= before the cut
// it cannot be checked.
static void test_pending_overflow(void **state) {
    (void)state;
    static ps_sudo_pending_set_t set;
    static char big[PS_SUDO_LINE_MAX];
    memset(&set, 0, sizeof(set));
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    ps_sudo_cmd_t m = meta_for(7);
    ps_sudo_pending_t *s = ps_sudo_pending_free(&set);
    ps_sudo_pending_begin(s, "alice",
                          "alice : PWD=/ ; USER=root ; ENV=A=1 ; COMMAND=/bin/"
                          "true",
                          0, &m, 1);
    ps_sudo_pending_append(s, big, 0, 2);
    assert_int_equal(s->cut, 1);
    assert_int_equal(s->len, PS_SUDO_LINE_MAX - 1);
    ps_sudo_cmd_t c;
    assert_int_equal(ps_sudo_pending_take(s, PS_SUDO_DETAIL_FULL, &c), 0);
    assert_int_equal(c.status, PS_SUDO_FORGED);

    // Without ENV= the command before the cut stands, marked truncated.
    s = ps_sudo_pending_free(&set);
    ps_sudo_pending_begin(
        s, "alice", "alice : PWD=/ ; USER=root ; COMMAND=/bin/echo", 0, &m, 1);
    ps_sudo_pending_append(s, big, 0, 2);
    assert_int_equal(ps_sudo_pending_take(s, PS_SUDO_DETAIL_PROGRAM, &c), 0);
    assert_int_equal(c.status, PS_SUDO_RAN);
    assert_int_equal(c.truncated, 1);
    assert_string_equal(c.program, "/bin/echo");

    // A first piece the caller could not read whole counts as cut too.
    s = ps_sudo_pending_free(&set);
    ps_sudo_pending_begin(s, "alice", "alice : PWD=/tmp/aaa", 1, &m, 1);
    assert_int_equal(ps_sudo_pending_take(s, PS_SUDO_DETAIL_PROGRAM, &c), 0);
    assert_int_equal(c.status, PS_SUDO_FORGED);
}

static void test_event_info(void **state) {
    (void)state;
    for (int i = 0; i < PS_SUDO_EV_COUNT; i++) {
        const ps_sudo_event_info_t *info = ps_sudo_event_info(i);
        assert_non_null(info);
        ps_sudo_event_t back;
        assert_int_equal(ps_sudo_event_from_action(info->action, &back), 0);
        assert_int_equal(back, i);
    }
    assert_null(ps_sudo_event_info(PS_SUDO_EV_COUNT));
    ps_sudo_event_t ev;
    assert_int_equal(ps_sudo_event_from_action("login_success", &ev), -1);
    assert_int_equal(ps_sudo_event_from_action(NULL, &ev), -1);
    assert_string_equal(ps_sudo_event_info(PS_SUDO_EV_SECRET)->suffix, "-sec");
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_parse_plain),
        cmocka_unit_test(test_parse_no_tty_no_args),
        cmocka_unit_test(test_parse_env_and_group),
        cmocka_unit_test(test_parse_denied),
        cmocka_unit_test(test_parse_ignored),
        cmocka_unit_test(test_parse_forged),
        cmocka_unit_test(test_parse_semicolon_in_args),
        cmocka_unit_test(test_parse_chroot_and_cwd),
        cmocka_unit_test(test_parse_bad_shape),
        cmocka_unit_test(test_detail_program),
        cmocka_unit_test(test_detail_redacted),
        cmocka_unit_test(test_detail_full),
        cmocka_unit_test(test_detail_truncated),
        cmocka_unit_test(test_sanitized),
        cmocka_unit_test(test_secret_scan_rules),
        cmocka_unit_test(test_secret_scan_buffers),
        cmocka_unit_test(test_secret_rules_names),
        cmocka_unit_test(test_names),
        cmocka_unit_test(test_parse_cut),
        cmocka_unit_test(test_cmd_reduce),
        cmocka_unit_test(test_continuation_and_start),
        cmocka_unit_test(test_rest_has_fields),
        cmocka_unit_test(test_pending_split_forgery),
        cmocka_unit_test(test_pending_split_legit),
        cmocka_unit_test(test_pending_slots),
        cmocka_unit_test(test_pending_overflow),
        cmocka_unit_test(test_event_info),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
