#ifndef JOURNAL_WATCH_H
#define JOURNAL_WATCH_H

#include <stdint.h>
#include <stdio.h>
#include <systemd/sd-journal.h>

// The daemon's journal reader: one handle per active journal file.
typedef struct ps_journal_watch ps_journal_watch_t;

// Arm the startup gate and open every active journal file at its end
int ps_journal_watch_init(ps_journal_watch_t **w);

// Allocate the failed-login tracking table
int ps_fail_table_init(int capacity);

// Reset the failed-login tracking table (used on config reload)
void ps_fail_table_reset(void);

// Run the event loop until 'running' becomes false
int ps_journal_watch_run(ps_journal_watch_t *w);

// Close the journal files and free the fail table
void ps_journal_watch_cleanup(ps_journal_watch_t *w);

// Options for ps_journal_diagnose(). All optional: with none set it
// rehearses startup against the local journal exactly as the daemon would.
typedef struct {
    // Read this journal directory instead of the local journal (a captured
    // or generated layout). Every entry already in it counts as recorded
    // before startup.
    const char *journal_dir;
    // With journal_dir: read this directory too, as the runtime journal
    // (/run) next to journal_dir as the persistent one (/var), to replay a
    // flush from one to the other.
    const char *runtime_journal_dir;
    // Use this boot ID for the startup gate instead of the detected one.
    const char *boot_id;
    // Use this monotonic start point instead of the current clock.
    uint64_t start_mono_usec;
    int have_start_mono;
    // Wall-clock start point. With it the run start the gate expects is
    // fixed (start realtime minus start monotonic) instead of read from the
    // clocks, for a layout captured or generated with other clocks.
    uint64_t start_rt_usec;
    int have_start_rt;
    // After the first read, keep reading like the event loop for this many
    // seconds and count what arrives (0 = do not follow).
    unsigned follow_sec;
} ps_diagnose_opts_t;

// Read-only rehearsal of daemon startup against the journal: prints which
// files would be read and what the first read returns, metadata only.
// Returns 0 when the first read returns nothing old, 3 when older entries
// would be read (see the verdict line), 1 on error.
int ps_journal_diagnose(const ps_diagnose_opts_t *opts, FILE *out);

#endif /* JOURNAL_WATCH_H */
