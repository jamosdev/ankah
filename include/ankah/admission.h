#ifndef ANKAH_ADMISSION_H
#define ANKAH_ADMISSION_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define ANKAH_ADMISSION_EVENTS 256
/* Event-loop owned, ephemeral diagnostics. No request targets or headers. */
typedef enum {
    ANKAH_ADMISSION_NONE,
    ANKAH_ADMISSION_ANONYMOUS_CLIENT_RATE,
    ANKAH_ADMISSION_ANONYMOUS_GLOBAL_RATE,
    ANKAH_ADMISSION_PROTECTED_CLIENT_RATE,
    ANKAH_ADMISSION_PROTECTED_GLOBAL_RATE,
    ANKAH_ADMISSION_CRAWLER_CLIENT_RATE,
    ANKAH_ADMISSION_CRAWLER_GLOBAL_RATE,
    ANKAH_ADMISSION_CRAWLER_CONCURRENCY,
    ANKAH_ADMISSION_CONNECTION_CAPACITY,
    ANKAH_ADMISSION_PENDING_HEADER_CAPACITY,
    ANKAH_ADMISSION_ANONYMOUS_CONNECTION_CAPACITY,
    ANKAH_ADMISSION_UPSTREAM_POLICY_CONCURRENCY,
    ANKAH_ADMISSION_SHARED_QUEUE_CAPACITY,
    ANKAH_ADMISSION_TEMPORARY_ABUSE_BLOCK,
    ANKAH_ADMISSION_SESSION_PER_IP,
    ANKAH_ADMISSION_SESSION_ANONYMOUS_TOTAL,
    ANKAH_ADMISSION_SESSION_TOTAL,
    ANKAH_ADMISSION_SESSION_SAVED_BODY_MEMORY,
    ANKAH_ADMISSION_SESSION_ALLOCATION,
    ANKAH_ADMISSION_REASONS
} ankah_admission_reason;
typedef struct {
    ankah_admission_reason reason;
    int rate_class;
    char ip[64], host[256], route[64], policy[64];
    int recorded;
} ankah_admission_result;
typedef struct {
    uint64_t sequence, timestamp;
    int status;
    char protocol[16];
    ankah_admission_result result;
} ankah_admission_event;
typedef struct {
    int enabled;
    uint64_t started, sequence, overwritten;
    size_t count;
    uint64_t counters[ANKAH_ADMISSION_REASONS];
    ankah_admission_event events[ANKAH_ADMISSION_EVENTS];
} ankah_admission_collection;
extern ankah_admission_collection ankah_admissions;
const char *ankah_admission_name(ankah_admission_reason reason);
const char *ankah_admission_body(ankah_admission_reason reason);
ankah_admission_reason ankah_admission_rate(int kind, int result);
void ankah_admission_reset(int enabled, uint64_t now);
void ankah_admission_record(ankah_admission_result *result, int status, const char *protocol);
#ifdef __cplusplus
}
#endif
#endif
