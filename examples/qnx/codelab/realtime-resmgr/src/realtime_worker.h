#ifndef QNX8_REALTIME_WORKER_H
#define QNX8_REALTIME_WORKER_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include "sensor_protocol.h"

typedef struct realtime_worker_state {
    int chid;
    int coid;
    timer_t timer_id;
    pthread_t thread_id;
    pthread_mutex_t lock;
    atomic_int stop_requested;
    atomic_uint threshold_mv;
    uint32_t period_ms;
    uint64_t expected_next_ns;
    uint64_t total_samples;
    uint64_t over_threshold_count;
    int64_t max_abs_jitter_ns;
    size_t ring_head;
    sensor_sample_t ring[SENSOR_RING_CAPACITY];
} realtime_worker_state_t;

int realtime_worker_start(realtime_worker_state_t *state, uint32_t period_ms, uint32_t threshold_mv);
void realtime_worker_stop(realtime_worker_state_t *state);
void realtime_worker_get_snapshot(realtime_worker_state_t *state, sensor_snapshot_t *out);
void realtime_worker_set_threshold(realtime_worker_state_t *state, uint32_t threshold_mv);

#endif /* QNX8_REALTIME_WORKER_H */
