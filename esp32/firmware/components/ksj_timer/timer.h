#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

enum phase { IDLE, CHECKING, READY, ARMED, RELEASING, COMPLETE, CANCELLED, FAILED };
enum failure {
    OK, NO_TARGET, MULTIPLE_TARGETS, WRONG_TARGET, LINK_LOST, PROFILE_ERROR,
    REJECTED, TIMEOUT, NOT_CLOSED, UNCERTAIN, RESTARTED, CHECK_EXPIRED, STORAGE_ERROR
};
enum action { NONE, CONNECT, QUERY, OPEN, FINISH };
enum response { NO_REPLY, ACK, STATES, OPEN_REPORT };

typedef struct {
    enum phase phase;
    enum failure error;
    enum response waiting;
    uint32_t id;
    uint8_t target[6];
    uint8_t closed, selected, attempted, opened;
    bool f0_open;
    int64_t deadline_ms;
    uint8_t buffer[14], used;
} timer_job;

bool timer_active(const timer_job *job);
bool timer_check(timer_job *job, uint32_t id, bool polarity, int64_t now);
bool timer_arm(timer_job *job, uint32_t id, uint8_t selected, uint32_t seconds,
               const uint8_t target[6], int64_t now);
enum action timer_tick(timer_job *job, int64_t now);
enum action timer_fail(timer_job *job, enum failure reason);
enum action timer_cancel(timer_job *job, uint32_t id);
void timer_wait(timer_job *job, enum response response, int64_t now);
enum action timer_receive(timer_job *job, uint8_t byte, int64_t now);
void timer_status(const timer_job *job, uint8_t out[20], int64_t now);
uint32_t read_u32(const uint8_t *bytes);
