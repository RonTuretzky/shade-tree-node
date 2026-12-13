#include "timer.h"
#include <string.h>

uint32_t read_u32(const uint8_t *bytes) {
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 |
           (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

bool timer_active(const timer_job *job) {
    return job->phase == CHECKING || job->phase == ARMED || job->phase == RELEASING;
}

bool timer_check(timer_job *job, uint32_t id, bool polarity, int64_t now) {
    if (timer_active(job)) return false;
    *job = (timer_job){ .phase = CHECKING, .id = id, .f0_open = polarity,
                       .deadline_ms = now + 20000 };
    return true;
}

bool timer_arm(timer_job *job, uint32_t id, uint8_t selected, uint32_t seconds,
               const uint8_t target[6], int64_t now) {
    if (job->phase != READY || now >= job->deadline_ms || job->id != id ||
        memcmp(target, job->target, 6) || !selected || (selected & ~job->closed) ||
        !seconds || seconds > 359999) return false;
    job->selected = selected;
    job->phase = ARMED;
    job->deadline_ms = now + (int64_t)seconds * 1000;
    return true;
}

enum action timer_fail(timer_job *job, enum failure reason) {
    job->phase = FAILED;
    job->waiting = NO_REPLY;
    job->error = job->attempted != job->opened ? UNCERTAIN : reason;
    return FINISH;
}

enum action timer_cancel(timer_job *job, uint32_t id) {
    if (job->id != id || !timer_active(job)) return NONE;
    if (job->attempted != job->opened) return timer_fail(job, UNCERTAIN);
    job->phase = CANCELLED;
    job->waiting = NO_REPLY;
    return FINISH;
}

enum action timer_tick(timer_job *job, int64_t now) {
    if (now < job->deadline_ms) return NONE;
    switch (job->phase) {
    case ARMED:
        // Consume the deadline before requesting a connection. Never retry an opening.
        if (now - job->deadline_ms > 5000) return timer_fail(job, TIMEOUT);
        job->phase = RELEASING;
        job->deadline_ms = now + 15000;
        return CONNECT;
    case READY: return timer_fail(job, CHECK_EXPIRED);
    case CHECKING:
    case RELEASING: return timer_fail(job, TIMEOUT);
    default: return NONE;
    }
}

void timer_wait(timer_job *job, enum response response, int64_t now) {
    job->waiting = response;
    job->deadline_ms = now + 5000;
    job->used = 0;
}

static enum action handle_frame(timer_job *job, int64_t now) {
    const uint8_t *frame = job->buffer;
    if (job->waiting == ACK) {
        if (frame[0] != 0xe8) return NONE;
        if (frame[1] != 0xf0) return timer_fail(job, REJECTED);
        return QUERY;
    }
    if (frame[0] == 0xe8) return NONE;
    uint8_t closed = 0;
    for (int i = 0; i < 12; ++i) {
        uint8_t value = frame[1 + i];
        if (value != 0x0f && value != 0xf0) return NONE;
        if (i < 4 && ((value == 0xf0) != job->f0_open)) closed |= 1u << i;
    }
    if (job->waiting == STATES && frame[0] == 0x1e) {
        job->closed = closed;
        if (job->phase == CHECKING) {
            job->phase = READY;
            job->deadline_ms = now + 120000;
            job->waiting = NO_REPLY;
            return FINISH;
        }
        uint8_t pending = job->selected & ~job->attempted;
        if (!pending || (pending & ~closed)) return timer_fail(job, NOT_CLOSED);
        job->attempted |= pending & -pending;
        return OPEN;
    }
    if (job->waiting == OPEN_REPORT && frame[0] == 0x1c) {
        uint8_t current = job->attempted & ~job->opened;
        if (!current || (closed & current)) return NONE;
        job->closed = closed;
        job->opened |= current;
        if (job->opened != job->selected) return QUERY;
        job->phase = COMPLETE;
        job->waiting = NO_REPLY;
        return FINISH;
    }
    return NONE;
}

enum action timer_receive(timer_job *job, uint8_t byte, int64_t now) {
    if (job->waiting == NO_REPLY) return NONE;
    if (now >= job->deadline_ms) return timer_fail(job, TIMEOUT);
    job->buffer[job->used++] = byte;
    while (job->used) {
        uint8_t head = job->buffer[0];
        int length = head == 0xe8 ? 6 : head == 0x77 ? 8 :
                     (head == 0x1c || head == 0x1d || head == 0x1e) ? 14 : 0;
        if (job->used < length) break;
        if (length && job->buffer[length - 1] == (length == 6 ? 0x8e : length == 8 ? 0x66 : 0x1b)) {
            job->used = 0;
            return length == 8 ? NONE : handle_frame(job, now);
        }
        --job->used;
        memmove(job->buffer, job->buffer + 1, job->used);
    }
    return NONE;
}

void timer_status(const timer_job *job, uint8_t out[20], int64_t now) {
    uint32_t left = job->phase == ARMED && job->deadline_ms > now
                  ? (job->deadline_ms - now + 999) / 1000 : 0;
    out[0] = 1;
    out[1] = job->phase;
    out[2] = job->error;
    out[3] = job->closed;
    out[4] = job->selected;
    out[5] = job->attempted;
    out[6] = job->opened;
    for (int i = 0; i < 3; ++i) out[7 + i] = left >> (8 * i);
    for (int i = 0; i < 4; ++i) out[10 + i] = job->id >> (8 * i);
    memcpy(out + 14, job->target, 6);
}
