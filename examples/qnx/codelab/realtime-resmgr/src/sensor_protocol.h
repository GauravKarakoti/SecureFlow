#ifndef QNX8_SENSOR_PROTOCOL_H
#define QNX8_SENSOR_PROTOCOL_H

#include <devctl.h>
#include <stdint.h>
#include <sys/neutrino.h>

#define SENSOR_DEVICE_PATH "/dev/realtime/sensor"
#define SENSOR_RING_CAPACITY 64U
#define SENSOR_MAX_READ_BYTES 512U
#define SENSOR_DEFAULT_THRESHOLD_MV 3300U

/* Custom pulse code delivered by the CLOCK_MONOTONIC periodic timer. */
#define PULSE_SAMPLE_TICK ((int8_t)(_PULSE_CODE_MINAVAIL + 1))

typedef struct sensor_sample {
    uint64_t seq;
    uint64_t monotonic_ns;
    int64_t jitter_ns;
    uint32_t value_mv;
    uint8_t alert_active;
    uint8_t reserved[3];
} sensor_sample_t;

typedef struct sensor_snapshot {
    uint64_t total_samples;
    uint64_t over_threshold_count;
    uint64_t last_monotonic_ns;
    int64_t last_jitter_ns;
    int64_t max_abs_jitter_ns;
    uint32_t last_value_mv;
    uint32_t threshold_mv;
    uint32_t period_ms;
} sensor_snapshot_t;

typedef struct sensor_threshold {
    uint32_t threshold_mv;
} sensor_threshold_t;

#define DCMD_SENSOR_GET_SNAPSHOT __DIOF(_DCMD_MISC, 1, sensor_snapshot_t)
#define DCMD_SENSOR_SET_THRESHOLD __DIOT(_DCMD_MISC, 2, sensor_threshold_t)

#endif /* QNX8_SENSOR_PROTOCOL_H */
