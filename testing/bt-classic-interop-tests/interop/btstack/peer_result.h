/*
 * Result bookkeeping for the BTstack interoperability peer.
 *
 * The peer reports observations as `key=value` lines in the file named by
 * `--result`. Every translation unit records events and failures through this
 * small API so the field order and error handling stay identical no matter
 * which profile produced them.
 */

#ifndef BTSTACK_PEER_RESULT_H
#define BTSTACK_PEER_RESULT_H

#include <stdbool.h>
#include <stdint.h>

#define MAX_EVENTS 16
#define EVENT_NAME_MAX 32

/* Appends an event name to the comma-separated `events=` list. */
void add_event(const char * name);

/* Records a failure message and marks the result invalid. */
void set_error(const char * message);

/* Writes the result file and renames it into place. */
void write_result(void);

/* Writes the result file and exits with `status`. */
void finish(int status);

/* Schedules `finish(0)` on the BTstack run loop after `delay_ms`. */
void schedule_finish(uint32_t delay_ms);

/* Shared result fields defined in peer_result.c. */
extern bool valid;
extern char error_message[256];
extern const char * result_path;

#endif /* BTSTACK_PEER_RESULT_H */
