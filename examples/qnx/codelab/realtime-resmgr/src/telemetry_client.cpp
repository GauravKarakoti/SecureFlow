#include <devctl.h>
#include <fcntl.h>
#include <sys/neutrino.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>

#include "sensor_protocol.h"

namespace {

int query_snapshot(int fd, sensor_snapshot_t &snap) {
    int devctl_err = EOK;
    int rc = devctl(fd, DCMD_SENSOR_GET_SNAPSHOT, &snap, sizeof(snap), &devctl_err);
    if (rc != EOK) {
        return rc;
    }
    return devctl_err;
}

int update_threshold(int fd, uint32_t threshold_mv) {
    sensor_threshold_t req{};
    req.threshold_mv = threshold_mv;
    int devctl_err = EOK;
    int rc = devctl(fd, DCMD_SENSOR_SET_THRESHOLD, &req, sizeof(req), &devctl_err);
    if (rc != EOK) {
        return rc;
    }
    return devctl_err;
}

}  // namespace

int main(int argc, char **argv) {
    int fd = open(SENSOR_DEVICE_PATH, O_RDWR);
    if (fd < 0) {
        std::cerr << "Failed to open " << SENSOR_DEVICE_PATH << ": " << std::strerror(errno)
                  << '\n';
        return EXIT_FAILURE;
    }

    if (argc >= 2) {
        unsigned long parsed = std::strtoul(argv[1], nullptr, 10);
        if (parsed < 1000UL || parsed > 5000UL) {
            std::cerr << "Threshold must be between 1000 and 5000 mV\n";
            close(fd);
            return EXIT_FAILURE;
        }
        int err = update_threshold(fd, static_cast<uint32_t>(parsed));
        if (err != EOK) {
            std::cerr << "DCMD_SENSOR_SET_THRESHOLD failed: " << std::strerror(err) << '\n';
            close(fd);
            return EXIT_FAILURE;
        }
    }

    sensor_snapshot_t snap{};
    int err = query_snapshot(fd, snap);
    if (err != EOK) {
        std::cerr << "DCMD_SENSOR_GET_SNAPSHOT failed: " << std::strerror(err) << '\n';
        close(fd);
        return EXIT_FAILURE;
    }

    std::cout << "Device: " << SENSOR_DEVICE_PATH << '\n'
              << "Samples: " << snap.total_samples << '\n'
              << "Alerts: " << snap.over_threshold_count << '\n'
              << "Last Value (mV): " << snap.last_value_mv << '\n'
              << "Threshold (mV): " << snap.threshold_mv << '\n'
              << "Last Jitter (ns): " << snap.last_jitter_ns << '\n'
              << "Max |Jitter| (ns): " << snap.max_abs_jitter_ns << '\n';

    char text_buf[SENSOR_MAX_READ_BYTES];
    ssize_t n = read(fd, text_buf, sizeof(text_buf) - 1U);
    if (n > 0) {
        text_buf[n] = '\0';
        std::cout << "POSIX read(): " << text_buf;
    }

    close(fd);
    return EXIT_SUCCESS;
}
