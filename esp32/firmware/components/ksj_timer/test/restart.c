#include "../run_guard.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>

struct request { ksj_guard *guard; enum ksj_owner owner; bool success; };

static void *try_claim(void *arg) {
    struct request *req = arg;
    req->success = ksj_claim(req->guard, req->owner);
    return NULL;
}

int main(void) {
    ksj_guard guard = KSJ_IDLE;
    assert(ksj_claim(&guard, KSJ_RUN));
    assert(!ksj_claim(&guard, KSJ_RUN));
    assert(!ksj_claim(&guard, KSJ_RESTART));
    ksj_release_run(&guard);
    assert(ksj_claim(&guard, KSJ_RESTART));
    // A late Bluetooth tick may release a completed run, never a pending reboot.
    ksj_release_run(&guard);
    assert(!ksj_claim(&guard, KSJ_RUN));
    for (int i = 0; i < 1000; ++i) {
        atomic_store(&guard, KSJ_IDLE);
        struct request task = {&guard, i % 2 ? KSJ_RUN : KSJ_RESTART, false};
        enum ksj_owner other = i % 2 ? KSJ_RESTART : KSJ_RUN;
        pthread_t thread;
        assert(!pthread_create(&thread, NULL, try_claim, &task));
        bool granted = ksj_claim(&guard, other);
        assert(!pthread_join(thread, NULL));
        assert(granted != task.success);
        assert(atomic_load(&guard) == (int)(granted ? other : task.owner));
    }
    puts("Timer and automatic restart were mutually exclusive in 1000 races.");
}
