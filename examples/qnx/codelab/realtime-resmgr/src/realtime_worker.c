#include "realtime_worker.h"

#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/netmgr.h>
#include <sys/neutrino.h>
#include <time.h>

#define RT_WORKER_PRIORITY 42
#define PULSE_SHUTDOWN_WORKER ((int8_t)(_PULSE_CODE_MINAVAIL + 2))

static uint64_t timespec_to_ns(const struct timespec *ts) {
    return ((uint64_t)ts->tv_sec * 1000000000ULL) + (uint64_t)ts->tv_nsec;
}

static uint32_t read_deterministic_sample_mv(uint64_t seq) {
    /* Deterministic sawtooth simulation around 3050..3440 mV without hardware ADC registers. */
    return 3050U + (uint32_t)((seq * 37ULL) % 400ULL);
}

/* secureflow:realtime */
static void *sensor_worker_loop(void *arg) {
    realtime_worker_state_t *state = (realtime_worker_state_t *)arg;
    struct _pulse pulse;

    while (atomic_load_explicit(&state->stop_requested, memory_order_acquire) == 0) {
        int rc = MsgReceivePulse(state->chid, &pulse, sizeof(pulse), NULL);
        if (rc == -1) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pulse.code == PULSE_SHUTDOWN_WORKER) {
            break;
        }
        if (pulse.code != PULSE_SAMPLE_TICK) {
            continue;
        }

        struct timespec now_ts;
        if (clock_gettime(CLOCK_MONOTONIC, &now_ts) != 0) {
            continue;
        }
        uint64_t now_ns = timespec_to_ns(&now_ts);
        int64_t jitter_ns = (state->expected_next_ns == 0ULL)
                                ? 0
                                : (int64_t)(now_ns - state->expected_next_ns);
        uint64_t period_ns = (uint64_t)state->period_ms * 1000000ULL;
        state->expected_next_ns = (state->expected_next_ns == 0ULL)
                                      ? (now_ns + period_ns)
                                      : (state->expected_next_ns + period_ns);

        int64_t abs_jitter = jitter_ns < 0 ? -jitter_ns : jitter_ns;
        uint32_t threshold = atomic_load_explicit(&state->threshold_mv, memory_order_relaxed);

        pthread_mutex_lock(&state->lock);
        uint64_t seq = state->total_samples + 1ULL;
        uint32_t sample_mv = read_deterministic_sample_mv(seq);
        uint8_t alert = sample_mv >= threshold ? 1U : 0U;

        sensor_sample_t *slot = &state->ring[state->ring_head];
        slot->seq = seq;
        slot->monotonic_ns = now_ns;
        slot->jitter_ns = jitter_ns;
        slot->value_mv = sample_mv;
        slot->alert_active = alert;

        state->ring_head = (state->ring_head + 1U) % SENSOR_RING_CAPACITY;
        state->total_samples = seq;
        if (alert != 0U) {
            state->over_threshold_count += 1ULL;
        }
        if (abs_jitter > state->max_abs_jitter_ns) {
            state->max_abs_jitter_ns = abs_jitter;
        }
        pthread_mutex_unlock(&state->lock);
    }

    return NULL;
}

int realtime_worker_start(realtime_worker_state_t *state, uint32_t period_ms, uint32_t threshold_mv) {
    if (state == NULL || period_ms == 0U) {
        return EINVAL;
    }

    memset(state, 0, sizeof(*state));
    state->chid = -1;
    state->coid = -1;
    state->period_ms = period_ms;
    atomic_init(&state->stop_requested, 0);
    atomic_init(&state->threshold_mv, threshold_mv);

    pthread_mutexattr_t mattr;
    if (pthread_mutexattr_init(&mattr) != 0) {
        return errno;
    }
    pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT);
    int rc = pthread_mutex_init(&state->lock, &mattr);
    pthread_mutexattr_destroy(&mattr);
    if (rc != 0) {
        return rc;
    }

    state->chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    if (state->chid == -1) {
        rc = errno;
        pthread_mutex_destroy(&state->lock);
        return rc;
    }

    state->coid = ConnectAttach(ND_LOCAL_NODE, 0, state->chid, _NTO_SIDE_CHANNEL, 0);
    if (state->coid == -1) {
        rc = errno;
        ChannelDestroy(state->chid);
        state->chid = -1;
        pthread_mutex_destroy(&state->lock);
        return rc;
    }

    struct sigevent event;
    SIGEV_PULSE_INIT(&event, state->coid, RT_WORKER_PRIORITY, PULSE_SAMPLE_TICK, 0);
    if (timer_create(CLOCK_MONOTONIC, &event, &state->timer_id) != 0) {
        rc = errno;
        ConnectDetach(state->coid);
        ChannelDestroy(state->chid);
        state->coid = -1;
        state->chid = -1;
        pthread_mutex_destroy(&state->lock);
        return rc;
    }

    rc = pthread_create(&state->thread_id, NULL, sensor_worker_loop, state);
    if (rc != 0) {
        timer_delete(state->timer_id);
        ConnectDetach(state->coid);
        ChannelDestroy(state->chid);
        state->coid = -1;
        state->chid = -1;
        pthread_mutex_destroy(&state->lock);
        return rc;
    }

    struct itimerspec its;
    its.it_value.tv_sec = (time_t)(period_ms / 1000U);
    its.it_value.tv_nsec = (long)((period_ms % 1000U) * 1000000UL);
    its.it_interval = its.it_value;

    if (timer_settime(state->timer_id, 0, &its, NULL) != 0) {
        rc = errno;
        realtime_worker_stop(state);
        return rc;
    }

    return 0;
}

void realtime_worker_stop(realtime_worker_state_t *state) {
    if (state == NULL) {
        return;
    }

    atomic_store_explicit(&state->stop_requested, 1, memory_order_release);

    if (state->coid != -1) {
        (void)timer_delete(state->timer_id);
        (void)MsgSendPulse(state->coid, RT_WORKER_PRIORITY, PULSE_SHUTDOWN_WORKER, 0);
    }

    if (state->thread_id != 0) {
        pthread_join(state->thread_id, NULL);
        state->thread_id = 0;
    }

    if (state->coid != -1) {
        ConnectDetach(state->coid);
        state->coid = -1;
    }
    if (state->chid != -1) {
        ChannelDestroy(state->chid);
        state->chid = -1;
    }

    pthread_mutex_destroy(&state->lock);
}

void realtime_worker_get_snapshot(realtime_worker_state_t *state, sensor_snapshot_t *out) {
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&state->lock);
    out->total_samples = state->total_samples;
    out->over_threshold_count = state->over_threshold_count;
    out->max_abs_jitter_ns = state->max_abs_jitter_ns;
    out->threshold_mv = atomic_load_explicit(&state->threshold_mv, memory_order_relaxed);
    out->period_ms = state->period_ms;

    if (state->total_samples > 0ULL) {
        size_t latest_idx = (state->ring_head + SENSOR_RING_CAPACITY - 1U) % SENSOR_RING_CAPACITY;
        out->last_monotonic_ns = state->ring[latest_idx].monotonic_ns;
        out->last_jitter_ns = state->ring[latest_idx].jitter_ns;
        out->last_value_mv = state->ring[latest_idx].value_mv;
    }
    pthread_mutex_unlock(&state->lock);
}

void realtime_worker_set_threshold(realtime_worker_state_t *state, uint32_t threshold_mv) {
    atomic_store_explicit(&state->threshold_mv, threshold_mv, memory_order_release);
}
