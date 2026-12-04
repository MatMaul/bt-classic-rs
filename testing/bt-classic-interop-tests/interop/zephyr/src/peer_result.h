/*
 * Result bookkeeping for the Zephyr interoperability peer.
 *
 * Every profile reports progress through these helpers so the `EVENT`
 * accumulation, `ERROR` lines, and the final `RESULT` block stay in one place
 * and keep the output contract parsed by `zephyr_peer.py`.
 */

#ifndef ZEPHYR_PEER_RESULT_H
#define ZEPHYR_PEER_RESULT_H

#include <stdbool.h>

#define EVENT_TEXT_LEN 512

/* Appends a name to the comma-separated `events=` result field. */
void record_event(const char *name);

/* Prints `ERROR <message>` and marks the scenario as failed. */
void print_error(const char *message);

/* Writes the final `RESULT` block once and ignores later calls. */
void report_results(void);

/* Prints the common `encrypted`, `events`, and `done` tail. */
void peer_print_result_tail(void);

/* Whether report_results() has already run. */
bool peer_results_reported(void);

/* Set by print_error() and by any reporter that fails the scenario. */
extern bool saw_error;

#endif /* ZEPHYR_PEER_RESULT_H */
