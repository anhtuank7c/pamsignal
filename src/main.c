#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <syslog.h>
#include <systemd/sd-daemon.h>
#include <systemd/sd-id128.h>
#include <systemd/sd-journal.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "forward.h"
#include "init.h"
#include "journal_watch.h"
#include "notify.h"

static void print_version(void) {
    printf("pamsignal %s\n", PAMSIGNAL_VERSION);
}

static void print_help(void) {
    printf(
        "Usage: pamsignal [OPTION]...\n"
        "Real-time PAM authentication monitor with multi-channel alerts.\n"
        "\n"
        "Watches the systemd journal for sshd, sudo, su, and login events,\n"
        "detects brute-force patterns, and dispatches alerts to Telegram,\n"
        "Slack, Microsoft Teams, WhatsApp, Discord, or a custom HTTPS "
        "webhook.\n"
        "\n"
        "Options:\n"
        "  -f, --foreground       Stay in the foreground (do not daemonize).\n"
        "                         The shipped pamsignal.service (Type=notify,\n"
        "                         with a watchdog) runs in this mode.\n"
        "  -c, --config PATH      Read configuration from PATH instead of\n"
        "                         the compiled-in default (%s).\n"
        "  -t, --check-config     Validate the configuration file, report any\n"
        "                         errors on stderr, and exit (0 = valid).\n"
        "  -T, --test-alert       Send a test message to every configured\n"
        "                         alert channel, print a result per channel,\n"
        "                         and exit (0 = all delivered).\n"
        "      --diagnose-journal Rehearse startup against the journal "
        "without\n"
        "                         sending anything: print which journal\n"
        "                         files would be read and which old entries\n"
        "                         the first read returns (metadata only), and\n"
        "                         exit (0 = nothing old, 3 = old entries\n"
        "                         would be read). --follow SECONDS keeps\n"
        "                         reading and counts new entries. With it:\n"
        "                         --journal-dir PATH (plus\n"
        "                         --runtime-journal-dir PATH), --boot-id ID,\n"
        "                         --start-monotonic USEC and --start-realtime\n"
        "                         USEC replay a captured journal layout.\n"
        "      --forward          Run the journal forwarder: post the\n"
        "                         daemon's journal entries to webhook_url\n"
        "                         and retry until each one is delivered\n"
        "                         (webhook_delivery = journal). Run by\n"
        "                         pamsignal-forward.service.\n"
        "      --diagnose-forward Rehearse a forwarder start without sending\n"
        "                         anything: print where it would resume from\n"
        "                         the saved cursor, whether it would report a\n"
        "                         delivery gap, and how many entries it would\n"
        "                         send, then exit (0 = no gap, 3 = gap).\n"
        "                         --journal-dir PATH, --state-dir PATH and\n"
        "                         --boot-id ID replay a captured journal and\n"
        "                         cursor.\n"
        "  -V, --version          Print version and exit.\n"
        "  -h, --help             Print this help message and exit.\n"
        "\n"
        "Files:\n"
        "  %s\n"
        "      Configuration file (alert credentials, brute-force thresholds,\n"
        "      mTLS paths). See pamsignal.conf(5).\n"
        "  /run/pamsignal/pamsignal.pid\n"
        "      PID file (foreground mode skips this).\n"
        "\n"
        "See pamsignal(8) and pamsignal.conf(5) for the complete reference.\n"
        "Report bugs at https://github.com/anhtuank7c/pamsignal/issues\n",
        PS_DEFAULT_CONFIG_PATH, PS_DEFAULT_CONFIG_PATH);
}

// One-shot modes run a single check from a terminal and exit instead of
// starting the monitor.
typedef enum {
    PS_MODE_DAEMON,
    PS_MODE_CHECK_CONFIG,
    PS_MODE_TEST_ALERT,
    PS_MODE_DIAGNOSE_JOURNAL,
    PS_MODE_FORWARD,
    PS_MODE_DIAGNOSE_FORWARD
} ps_run_mode_t;

// Returns the argument of option argv[*i], advancing *i past it. Exits
// with status 2 when the argument is missing.
static const char *option_arg(int argc, char *argv[], int *i,
                              const char *what) {
    if (*i + 1 >= argc) {
        fprintf(stderr,
                "pamsignal: option '%s' requires %s argument\n"
                "Try 'pamsignal --help' for more information.\n",
                argv[*i], what);
        exit(2);
    }
    return argv[++(*i)];
}

// Parses a non-negative decimal integer or exits with status 2.
static uint64_t usec_arg(const char *val) {
    char *end = NULL;
    errno = 0;
    unsigned long long usec = strtoull(val, &end, 10);
    if (val[0] < '0' || val[0] > '9' || errno == ERANGE || *end != '\0') {
        fprintf(stderr, "pamsignal: '%s' is not a non-negative integer\n", val);
        exit(2);
    }
    return (uint64_t)usec;
}

static void parse_args(int argc, char *argv[], int *foreground,
                       const char **config_path, ps_run_mode_t *mode,
                       ps_diagnose_opts_t *diag,
                       ps_forward_diag_opts_t *fdiag) {
    *foreground = 0;
    *config_path = PS_DEFAULT_CONFIG_PATH;
    *mode = PS_MODE_DAEMON;
    memset(diag, 0, sizeof(*diag));
    memset(fdiag, 0, sizeof(*fdiag));
    // Options of the two rehearsals: journal_only for --diagnose-journal,
    // forward_only for --diagnose-forward, shared for either.
    const char *journal_only = NULL;
    const char *forward_only = NULL;
    const char *shared = NULL;

    for (int i = 1; i < argc; i++) {
        // --version / --help exit immediately, before any privilege or
        // journal-access checks. This lets package post-install scripts
        // and smoke tests run from any context (root, dpkg, rpm, plain
        // user) without tripping the non-root invariant enforced later
        // in main(). Both go to stdout, exit 0, per GNU conventions.
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            print_version();
            exit(0);
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_help();
            exit(0);
        }
        if (strcmp(argv[i], "--foreground") == 0 ||
            strcmp(argv[i], "-f") == 0) {
            *foreground = 1;
        } else if (strcmp(argv[i], "--check-config") == 0 ||
                   strcmp(argv[i], "-t") == 0) {
            *mode = PS_MODE_CHECK_CONFIG;
        } else if (strcmp(argv[i], "--test-alert") == 0 ||
                   strcmp(argv[i], "-T") == 0) {
            *mode = PS_MODE_TEST_ALERT;
        } else if (strcmp(argv[i], "--diagnose-journal") == 0) {
            *mode = PS_MODE_DIAGNOSE_JOURNAL;
        } else if (strcmp(argv[i], "--forward") == 0) {
            *mode = PS_MODE_FORWARD;
        } else if (strcmp(argv[i], "--diagnose-forward") == 0) {
            *mode = PS_MODE_DIAGNOSE_FORWARD;
        } else if (strcmp(argv[i], "--journal-dir") == 0) {
            shared = argv[i];
            diag->journal_dir = option_arg(argc, argv, &i, "a PATH");
            fdiag->journal_dir = diag->journal_dir;
        } else if (strcmp(argv[i], "--runtime-journal-dir") == 0) {
            journal_only = argv[i];
            diag->runtime_journal_dir = option_arg(argc, argv, &i, "a PATH");
        } else if (strcmp(argv[i], "--boot-id") == 0) {
            shared = argv[i];
            diag->boot_id = option_arg(argc, argv, &i, "an ID");
            fdiag->boot_id = diag->boot_id;
        } else if (strcmp(argv[i], "--state-dir") == 0) {
            forward_only = argv[i];
            fdiag->state_dir = option_arg(argc, argv, &i, "a PATH");
        } else if (strcmp(argv[i], "--start-monotonic") == 0) {
            journal_only = argv[i];
            diag->start_mono_usec =
                usec_arg(option_arg(argc, argv, &i, "a USEC"));
            diag->have_start_mono = 1;
        } else if (strcmp(argv[i], "--follow") == 0) {
            journal_only = argv[i];
            uint64_t sec = usec_arg(option_arg(argc, argv, &i, "a SECONDS"));
            if (sec == 0 || sec > 3600) {
                fprintf(stderr,
                        "pamsignal: --follow takes 1 to 3600 seconds\n");
                exit(2);
            }
            diag->follow_sec = (unsigned)sec;
        } else if (strcmp(argv[i], "--start-realtime") == 0) {
            journal_only = argv[i];
            diag->start_rt_usec =
                usec_arg(option_arg(argc, argv, &i, "a USEC"));
            diag->have_start_rt = 1;
        } else if (strcmp(argv[i], "--config") == 0 ||
                   strcmp(argv[i], "-c") == 0) {
            *config_path = option_arg(argc, argv, &i, "a PATH");
        } else {
            // Refuse rather than ignore: a mistyped or not-yet-supported
            // flag (say, a one-shot mode on an older build) must not fall
            // through and silently start the daemon.
            fprintf(stderr,
                    "pamsignal: unrecognized option '%s'\n"
                    "Try 'pamsignal --help' for more information.\n",
                    argv[i]);
            exit(2);
        }
    }

    const char *wrong = NULL;
    const char *applies = NULL;
    if (journal_only && *mode != PS_MODE_DIAGNOSE_JOURNAL) {
        wrong = journal_only;
        applies = "--diagnose-journal";
    } else if (forward_only && *mode != PS_MODE_DIAGNOSE_FORWARD) {
        wrong = forward_only;
        applies = "--diagnose-forward";
    } else if (shared && *mode != PS_MODE_DIAGNOSE_JOURNAL &&
               *mode != PS_MODE_DIAGNOSE_FORWARD) {
        wrong = shared;
        applies = "--diagnose-journal and --diagnose-forward";
    }
    if (wrong) {
        fprintf(stderr,
                "pamsignal: option '%s' only applies to %s\n"
                "Try 'pamsignal --help' for more information.\n",
                wrong, applies);
        exit(2);
    }
}

// Check if the current user belongs to the systemd-journal group.
//
// Uses a fixed-size stack buffer rather than malloc(getgroups(0, NULL))
// for two reasons:
//   1. Eliminates a tainted-syscall-into-malloc path that
//      clang-analyzer-optin.taint.TaintedAlloc otherwise flags.
//   2. NGROUPS_MAX on Linux is 65536, but real users have fewer than 32
//      supplementary groups; 256 is a generous upper bound. If a user
//      somehow exceeds the buffer, getgroups returns -1/EINVAL and the
//      daemon fails closed with the same "add user to systemd-journal"
//      error path as if they truly weren't a member.
static int has_journal_access(void) {
    struct group *grp = getgrnam("systemd-journal");
    if (!grp)
        return 0;

    gid_t target_gid = grp->gr_gid;

    // Primary group
    if (getegid() == target_gid)
        return 1;

    // Supplementary groups
    enum { PS_GROUPS_BUF_LEN = 256 };
    gid_t groups[PS_GROUPS_BUF_LEN];
    int ngroups = getgroups(PS_GROUPS_BUF_LEN, groups);
    if (ngroups < 0)
        return 0;

    for (int i = 0; i < ngroups; i++) {
        if (groups[i] == target_gid)
            return 1;
    }

    return 0;
}

// Whether journald keeps this machine's journal on disk. Without
// /var/log/journal/<machine-id> it writes to /run only, and the forwarder's
// queue does not survive a reboot.
static int persistent_journal(void) {
    sd_id128_t mid;
    char id[SD_ID128_STRING_MAX];
    char path[64];
    struct stat st;
    if (sd_id128_get_machine(&mid) < 0)
        return 1; // cannot tell: do not warn
    sd_id128_to_string(mid, id);
    snprintf(path, sizeof(path), "/var/log/journal/%s", id);
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

// --check-config: the file has already loaded cleanly; summarise what the
// daemon would do with it.
static int run_check_config(void) {
    static const struct {
        const char *name;
        size_t offset;
    } channels[] = {
        {"telegram", offsetof(ps_config_t, telegram_bot_token)},
        {"slack", offsetof(ps_config_t, slack_webhook_url)},
        {"teams", offsetof(ps_config_t, teams_webhook_url)},
        {"whatsapp", offsetof(ps_config_t, whatsapp_access_token)},
        {"discord", offsetof(ps_config_t, discord_webhook_url)},
        {"webhook", offsetof(ps_config_t, webhook_url)},
    };

    printf("pamsignal: %s: configuration OK\n", g_config_path);
    printf("  alert channels:");
    int enabled = 0;
    for (size_t i = 0; i < sizeof(channels) / sizeof(channels[0]); i++) {
        if (((const char *)&g_config)[channels[i].offset]) {
            printf(" %s", channels[i].name);
            enabled++;
        }
    }
    if (!enabled)
        printf(" none (events are only written to the journal)");
    printf("\n  trusted sources: %d\n", g_config.trusted_sources_count);
    if (g_config.webhook_heartbeat_sec > 0)
        printf("  heartbeat: every %d s (journal%s)\n",
               g_config.webhook_heartbeat_sec,
               g_config.webhook_heartbeat_post && g_config.webhook_url[0]
                   ? " and webhook"
                   : "");
    else
        printf("  heartbeat: off\n");
    if (g_config.webhook_url[0]) {
        if (g_config.webhook_delivery == PS_WEBHOOK_JOURNAL) {
            printf("  webhook delivery: journal (sent by "
                   "pamsignal-forward.service)\n");
            if (!persistent_journal())
                fprintf(stderr,
                        "pamsignal: warning: the journal looks volatile (no "
                        "/var/log/journal/<machine-id>); webhook events not "
                        "yet delivered are lost on reboot\n");
        } else {
            printf("  webhook delivery: direct\n");
        }
    } else if (g_config.webhook_delivery == PS_WEBHOOK_JOURNAL) {
        fprintf(stderr, "pamsignal: warning: webhook_delivery = journal has "
                        "no effect without webhook_url\n");
    }
    printf("  message style: %s\n",
           g_config.message_style == PS_MESSAGE_STYLE_PRETTY ? "pretty"
                                                             : "compact");
    printf("  sudo commands: %s\n",
           ps_sudo_detail_str(g_config.sudo_command_detail));
    if (g_config.banned_ip_window_sec > 0)
        printf("  logins from Fail2Ban-banned IPs: flagged up to %d s after "
               "the ban ends\n",
               g_config.banned_ip_window_sec);
    else
        printf("  logins from Fail2Ban-banned IPs: off\n");
    return 0;
}

// --test-alert: push one message through every configured channel and wait
// for the verdicts.
static int run_test_alert(void) {
    char hostname[256] = "unknown";
    if (gethostname(hostname, sizeof(hostname)) == 0)
        hostname[sizeof(hostname) - 1] = '\0';

    struct timespec now = {0};
    clock_gettime(CLOCK_REALTIME, &now);
    uint64_t now_usec =
        (uint64_t)now.tv_sec * 1000000ULL + (uint64_t)now.tv_nsec / 1000ULL;

    int failed = ps_notify_test(&g_config, hostname, now_usec);
    if (failed < 0) {
        fprintf(stderr,
                "pamsignal: no alert channel is configured in %s; nothing "
                "to test\n",
                g_config_path);
        return 1;
    }
    if (failed > 0) {
        fprintf(stderr, "pamsignal: %d alert channel(s) failed\n", failed);
        return 1;
    }
    printf("pamsignal: test alert delivered to every configured channel\n");
    return 0;
}

// The flag that selects mode, for messages.
static const char *mode_flag(ps_run_mode_t mode) {
    switch (mode) {
    case PS_MODE_CHECK_CONFIG:
        return "--check-config";
    case PS_MODE_TEST_ALERT:
        return "--test-alert";
    case PS_MODE_DIAGNOSE_JOURNAL:
        return "--diagnose-journal";
    case PS_MODE_DIAGNOSE_FORWARD:
        return "--diagnose-forward";
    case PS_MODE_FORWARD:
        return "--forward";
    case PS_MODE_DAEMON:
    default:
        return "";
    }
}

// --forward: the journal forwarder, run in the foreground by
// pamsignal-forward.service.
static int run_forward(void) {
    // Same guards as the daemon: no setuid escalation in curl children, and
    // a cap on processes for the uid.
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        sd_journal_print(LOG_WARNING,
                         "pamsignal-forward: PR_SET_NO_NEW_PRIVS failed: %m");
    struct rlimit rl_nproc = {.rlim_cur = 64, .rlim_max = 64};
    if (setrlimit(RLIMIT_NPROC, &rl_nproc) < 0)
        sd_journal_print(LOG_WARNING,
                         "pamsignal-forward: setrlimit(RLIMIT_NPROC) failed: "
                         "%m");

    int ret = ps_signal_init();
    if (ret != PS_OK) {
        sd_journal_print(LOG_ERR, "pamsignal-forward: signal init failed");
        return 1;
    }
    return ps_forward_run();
}

int main(int argc, char *argv[]) {
    int foreground;
    const char *config_path;
    ps_run_mode_t mode;
    ps_diagnose_opts_t diag;
    ps_forward_diag_opts_t fdiag;
    parse_args(argc, argv, &foreground, &config_path, &mode, &diag, &fdiag);

    if (geteuid() == 0 && mode != PS_MODE_DAEMON && mode != PS_MODE_FORWARD) {
        // Same non-root invariant as the daemon: the ownership checks on the
        // config and TLS key files are relative to the effective uid, and
        // which journal files are readable depends on it too, so the result
        // is only meaningful when run as the service user.
        fprintf(stderr,
                "pamsignal: do not run this check as root. Run it as "
                "the service user so the\n"
                "result matches what the daemon will see:\n"
                "  sudo -u pamsignal pamsignal %s\n",
                mode_flag(mode));
        return 1;
    }

    if (geteuid() == 0) {
        fprintf(stderr, "pamsignal should not run as root.\n"
                        "Create a dedicated user and add it to the "
                        "systemd-journal group:\n"
                        "  sudo useradd -r -s /usr/sbin/nologin pamsignal\n"
                        "  sudo usermod -aG systemd-journal pamsignal\n"
                        "Then run as:\n"
                        "  sudo -u pamsignal ./build/pamsignal\n");
        return 1;
    }

    // The config and alert checks never read the journal, so they do not
    // need the systemd-journal group; neither does a diagnosis of a journal
    // directory given on the command line.
    int needs_journal =
        mode == PS_MODE_DAEMON || mode == PS_MODE_FORWARD ||
        (mode == PS_MODE_DIAGNOSE_JOURNAL && !diag.journal_dir) ||
        (mode == PS_MODE_DIAGNOSE_FORWARD && !fdiag.journal_dir);
    if (needs_journal && !has_journal_access()) {
        const char *user = getenv("USER");
        fprintf(stderr,
                "pamsignal: current user is not in the systemd-journal "
                "group.\n"
                "Fix with:\n"
                "  sudo usermod -aG systemd-journal %s\n"
                "Then log out and back in, or run:\n"
                "  newgrp systemd-journal\n",
                user ? user : "(unknown)");
        return 1;
    }

    // The diagnoses read only the journal (and the forwarder's cursor): no
    // config, no alert channels.
    if (mode == PS_MODE_DIAGNOSE_JOURNAL)
        return ps_journal_diagnose(&diag, stdout);
    if (mode == PS_MODE_DIAGNOSE_FORWARD)
        return ps_forward_diagnose(&fdiag, stdout);

    // Resolve config path to absolute before daemonize calls chdir("/").
    // Failure modes:
    //   ENOENT: file doesn't exist; ps_config_load will fall back to
    //            defaults. Keep the original (likely default) path.
    //   anything else (EACCES, ELOOP, ENAMETOOLONG, ...): refuse to start.
    //   Continuing with an unresolvable user-supplied path could surface a
    //   symlink swap or permission misconfiguration.
    static char resolved_path[PATH_MAX];
    if (realpath(config_path, resolved_path)) {
        g_config_path = resolved_path;
    } else if (errno == ENOENT) {
        g_config_path = config_path;
        if (mode != PS_MODE_DAEMON && mode != PS_MODE_FORWARD) {
            // The daemon tolerates a missing file (compiled defaults), but
            // an operator asking to check or test one almost certainly
            // mistyped the path.
            fprintf(stderr, "pamsignal: config file not found: %s\n",
                    config_path);
            return 1;
        }
    } else {
        fprintf(stderr, "pamsignal: cannot resolve config path %s: %s\n",
                config_path, strerror(errno));
        return 1;
    }

    if (mode != PS_MODE_DAEMON && mode != PS_MODE_FORWARD)
        ps_config_log_to_stderr(1);

    int ret = ps_config_load(g_config_path, &g_config);
    if (ret != PS_OK) {
        fprintf(stderr, "pamsignal: failed to load config: %s\n",
                g_config_path);
        return 1;
    }

    if (mode == PS_MODE_CHECK_CONFIG)
        return run_check_config();

    if (mode == PS_MODE_TEST_ALERT) {
        // Same setuid-escalation guard the daemon applies to its curl
        // children.
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
            fprintf(stderr, "pamsignal: PR_SET_NO_NEW_PRIVS failed: %s\n",
                    strerror(errno));
        return run_test_alert();
    }

    if (mode == PS_MODE_FORWARD)
        return run_forward();

    ret = ps_fail_table_init(g_config.max_tracked_ips);
    if (ret != PS_OK) {
        fprintf(stderr, "pamsignal: failed to allocate fail table\n");
        return 1;
    }

    if (!foreground) {
        ret = ps_daemonize();
        if (ret != PS_OK) {
            fprintf(stderr, "Daemonization failed with code %d\n", ret);
            return ret;
        }

        // After daemonization, stderr goes to /dev/null.

        ret = ps_pidfile_acquire();
        if (ret != PS_OK) {
            sd_journal_print(LOG_ERR,
                             "pamsignal: another instance is already running "
                             "or cannot create PID file");
            return ret;
        }
    }

    // Refuse setuid escalation in any descendant (curl alert children).
    // A no-op under the systemd unit (NoNewPrivileges=yes already sets it),
    // but covers manual / non-systemd launches.
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: PR_SET_NO_NEW_PRIVS failed: %m");
    }

    // Cap concurrent processes for this UID. A flood of journal events that
    // trigger alerts cannot fork-bomb the system: extra fork() calls return
    // EAGAIN and the alert is dropped. 64 leaves headroom for the daemon
    // plus a burst of fire-and-forget curl children.
    struct rlimit rl_nproc = {.rlim_cur = 64, .rlim_max = 64};
    if (setrlimit(RLIMIT_NPROC, &rl_nproc) < 0) {
        sd_journal_print(LOG_WARNING,
                         "pamsignal: setrlimit(RLIMIT_NPROC) failed: %m");
    }

    ret = ps_signal_init();
    if (ret != PS_OK) {
        sd_journal_print(LOG_ERR, "pamsignal: signal init failed with code %d",
                         ret);
        return ret;
    }

    ret = ps_init();
    if (ret != PS_OK) {
        sd_journal_print(LOG_ERR, "pamsignal: init failed with code %d", ret);
        return ret;
    }

    ps_journal_watch_t *watch = NULL;
    ret = ps_journal_watch_init(&watch);
    if (ret != PS_OK) {
        sd_journal_print(LOG_ERR, "pamsignal: journal init failed with code %d",
                         ret);
        return ret;
    }

    sd_journal_print(LOG_INFO,
                     "pamsignal: daemon started, monitoring PAM events");

    // Tell systemd we're ready to process events. With Type=notify in the
    // unit, systemd holds the unit in "activating" until this fires. On
    // platforms without a notification socket (manual launch outside
    // systemd, test runs) sd_notify is a no-op and returns 0.
    sd_notify(0, "READY=1");

    ret = ps_journal_watch_run(watch);

    sd_journal_print(LOG_INFO, "pamsignal: shutting down");
    ps_journal_watch_cleanup(watch);

    if (!foreground)
        ps_pidfile_release();

    return ret;
}
