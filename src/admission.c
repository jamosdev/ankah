#include "ankah/admission.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
ankah_admission_collection ankah_admissions;
static const char *const names[] = {
    "none",
    "anonymous_client_rate",
    "anonymous_global_rate",
    "protected_client_rate",
    "protected_global_rate",
    "crawler_client_rate",
    "crawler_global_rate",
    "crawler_concurrency",
    "connection_capacity",
    "pending_header_capacity",
    "anonymous_connection_capacity",
    "upstream_policy_concurrency",
    "shared_queue_capacity",
    "temporary_abuse_block",
    "session_per_ip",
    "session_anonymous_total",
    "session_total",
    "session_saved_body_memory",
    "session_allocation",
};
const char *ankah_admission_name(ankah_admission_reason reason) {
    return reason >= 0 && reason < ANKAH_ADMISSION_REASONS ? names[reason] : "none";
}
const char *ankah_admission_body(ankah_admission_reason reason) {
    if (reason >= ANKAH_ADMISSION_ANONYMOUS_CLIENT_RATE && reason <= ANKAH_ADMISSION_CRAWLER_GLOBAL_RATE)
        return "Rate limit exceeded\n";
    switch (reason) {
    case ANKAH_ADMISSION_CRAWLER_CONCURRENCY: return "Crawler concurrency exceeded\n";
    case ANKAH_ADMISSION_UPSTREAM_POLICY_CONCURRENCY: return "Route capacity reached\n";
    case ANKAH_ADMISSION_ANONYMOUS_CONNECTION_CAPACITY: return "Anonymous connection capacity reached\n";
    case ANKAH_ADMISSION_SHARED_QUEUE_CAPACITY: return "Request body queue unavailable\n";
    case ANKAH_ADMISSION_TEMPORARY_ABUSE_BLOCK: return "Temporarily blocked\n";
    default: return "Admission capacity reached\n";
    }
}
ankah_admission_reason ankah_admission_rate(int kind, int result) {
    return result ? (ankah_admission_reason)(ANKAH_ADMISSION_ANONYMOUS_CLIENT_RATE + kind * 2 + result - 1) : ANKAH_ADMISSION_NONE;
}
void ankah_admission_reset(int enabled, uint64_t now) {
    memset(&ankah_admissions, 0, sizeof(ankah_admissions));
    ankah_admissions.enabled = enabled;
    ankah_admissions.started = enabled ? now : 0;
}
void ankah_admission_record(ankah_admission_result *result, int status, const char *protocol) {
    ankah_admission_event *event;
    if (!result || result->reason <= ANKAH_ADMISSION_NONE ||
        result->reason >= ANKAH_ADMISSION_REASONS || result->recorded) return;
    result->recorded = 1;
    if (!ankah_admissions.enabled) return;
    event = &ankah_admissions.events[ankah_admissions.sequence % ANKAH_ADMISSION_EVENTS];
    memset(event, 0, sizeof(*event));
    event->sequence = ++ankah_admissions.sequence;
    event->timestamp = (uint64_t)time(NULL);
    event->status = status;
    event->result = *result;
    snprintf(event->protocol, sizeof(event->protocol), "%s", protocol);
    ++ankah_admissions.counters[result->reason];
    if (ankah_admissions.count < ANKAH_ADMISSION_EVENTS) ++ankah_admissions.count;
    else ++ankah_admissions.overwritten;
}
