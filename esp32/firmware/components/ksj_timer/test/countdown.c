#include "timer.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t device[6] = {1, 2, 3, 4, 5, 6};
static const uint8_t ack[] = {0xe8, 0xf0, 0, 0, 0, 0x8e};

static enum action frame(timer_job *t, const uint8_t *bytes, size_t size, int64_t now) {
    for (size_t i = 0; i < size; ++i) {
        enum action action = timer_receive(t, bytes[i], now);
        if (action != NONE) return action;
    }
    return NONE;
}

static enum action report(timer_job *t, uint8_t source, unsigned open, int64_t now) {
    uint8_t data[14] = {source};
    for (int i = 0; i < 12; ++i)
        data[i + 1] = (((open >> i) & 1) == t->f0_open) ? 0xf0 : 0x0f;
    data[13] = 0x1b;
    return frame(t, data, sizeof data, now);
}

static timer_job check(bool polarity) {
    timer_job t = {0};
    assert(timer_check(&t, 42, polarity, 0));
    memcpy(t.target, device, sizeof device);
    timer_wait(&t, ACK, 0);
    assert(frame(&t, ack, 2, 1) == NONE);
    assert(frame(&t, ack + 2, 4, 2) == QUERY);
    timer_wait(&t, STATES, 2);
    assert(report(&t, 0x1e, 0, 3) == FINISH);
    assert(t.phase == READY && t.closed == 15);
    return t;
}

int main(void) {
    for (int polarity = 0; polarity <= 1; ++polarity) {
        for (unsigned mask = 1; mask <= 15; ++mask) {
            timer_job t = check(polarity);
            assert(!timer_arm(&t, 41, mask, 1, device, 4));
            assert(!timer_arm(&t, 42, mask, 1, (uint8_t[6]){0}, 4));
            assert(!timer_arm(&t, 42, 0, 1, device, 4));
            assert(!timer_arm(&t, 42, 16, 1, device, 4));
            assert(!timer_arm(&t, 42, mask, 0, device, 4));
            assert(!timer_arm(&t, 42, mask, 360000, device, 4));
            assert(timer_arm(&t, 42, mask, 359999, device, 4));
            assert(!timer_arm(&t, 42, mask, 1, device, 4));
            assert(!timer_check(&t, 1, false, 5));
            const int64_t end = 359999004;
            uint8_t status[20];
            timer_status(&t, status, 4);
            assert(status[1] == ARMED && status[4] == mask && read_u32(status + 10) == 42);
            assert((read_u32(status + 7) & 0xffffff) == 359999);
            assert(timer_tick(&t, end - 1) == NONE);
            assert(timer_tick(&t, end) == CONNECT);
            assert(timer_tick(&t, end) == NONE);
            timer_wait(&t, ACK, end);
            assert(frame(&t, ack, 6, end) == QUERY);
            unsigned done = 0;
            for (int i = 0; i < 4; ++i) {
                if (!(mask & (1 << i))) continue;
                timer_wait(&t, STATES, end);
                assert(report(&t, 0x1e, done, end) == OPEN);
                done |= 1 << i;
                assert(t.attempted == done);
                timer_wait(&t, OPEN_REPORT, end);
                assert(report(&t, 0x1c, t.opened, end) == NONE);
                assert(report(&t, 0x1c, done, end) == (done == mask ? FINISH : QUERY));
            }
            assert(t.phase == COMPLETE && t.opened == mask);
            assert(timer_tick(&t, end + 10000) == NONE);
        }
    }
    timer_job t = check(true);
    assert(timer_tick(&t, 120003) == FINISH && t.error == CHECK_EXPIRED);
    assert(!timer_arm(&t, 42, 3, 1, device, 120004));
    t = check(true);
    assert(timer_arm(&t, 42, 3, 1, device, 4));
    assert(timer_cancel(&t, 9) == NONE);
    assert(timer_cancel(&t, 42) == FINISH);
    assert(timer_tick(&t, 2000) == NONE && t.phase == CANCELLED);
    t = check(true);
    assert(timer_arm(&t, 42, 3, 1, device, 4));
    assert(timer_tick(&t, 1004) == CONNECT);
    timer_wait(&t, STATES, 1004);
    assert(report(&t, 0x1e, 1, 1005) == FINISH && t.error == NOT_CLOSED && !t.attempted);
    t = check(true);
    assert(timer_arm(&t, 42, 3, 1, device, 4));
    assert(timer_tick(&t, 1004) == CONNECT);
    timer_wait(&t, STATES, 1004);
    assert(report(&t, 0x1e, 0, 1005) == OPEN);
    timer_wait(&t, OPEN_REPORT, 1005);
    assert(timer_tick(&t, 6005) == FINISH && t.error == UNCERTAIN && t.attempted == 1);
    assert(report(&t, 0x1c, 1, 6006) == NONE);
    assert(timer_tick(&t, 12000) == NONE && !t.opened);
    puts("Passed all 15 door combinations at both polarities, deadline, cancellation, stale target, busy, closed-state and uncertain-result checks.");
}
