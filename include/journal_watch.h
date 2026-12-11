#ifndef JOURNAL_WATCH_H
#define JOURNAL_WATCH_H

#include <stdint.h>
#include <stdio.h>
#include <systemd/sd-journal.h>

// Initialize journal: open, add filters, then seek to tail
int ps_journal_watch_init(sd_journal **j);

// Allocate the failed-login tracking table
int ps_fail_table_init(int capacity);

// Reset the failed-login tracking table (used on config reload)
void ps_fail_table_reset(void);

// Run the event loop until 'running' becomes false
int ps_journal_watch_run(sd_journal *j);

// Close the journal and free the fail table
void ps_journal_watch_cleanup(sd_journal *j);

// Options for ps_journal_diagnose(). All optional: with none set it
// rehearses startup against the local journal exactly as the daemon would.
typedef struct {
    // Read this journal directory instead of the local journal (a captured
    // or generated layout). Every entry in it counts as recorded before
    // startup.
    const char *journal_dir;
    // Use this boot ID for the startup gate instead of the detected one.
    const char *boot_id;
    // Use this monotonic start point instead of the current clock.
    uint64_t start_mono_usec;
    int have_start_mono;
} ps_diagnose_opts_t;

// Read-only rehearsal of daemon startup against the journal: prints where
// the read position lands and what the first drain would walk, metadata
// only. Returns 0 when the position is at the end of the journal, 3 when
// older entries would be walked (see the verdict line), 1 on error.
int ps_journal_diagnose(const ps_diagnose_opts_t *opts, FILE *out);

#endif /* JOURNAL_WATCH_H */
