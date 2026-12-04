#include <devctl.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/resmgr.h>
#include <unistd.h>

#include "realtime_worker.h"
#include "sensor_protocol.h"

#define SAMPLE_PERIOD_MS 10U

static volatile sig_atomic_t g_running = 1;
static realtime_worker_state_t g_worker;

static void handle_shutdown_signal(int signo) {
    (void)signo;
    g_running = 0;
}

static int sensor_io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int nonblock = 0;
    int status = iofunc_read_verify(ctp, msg, ocb, &nonblock);
    if (status != EOK) {
        return status;
    }

    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    sensor_snapshot_t snap;
    realtime_worker_get_snapshot(&g_worker, &snap);

    char payload[SENSOR_MAX_READ_BYTES];
    int formatted_len = snprintf(
        payload,
        sizeof(payload),
        "{\"device\":\"%s\",\"period_ms\":%" PRIu32 ",\"samples\":%" PRIu64
        ",\"alerts\":%" PRIu64 ",\"value_mv\":%" PRIu32 ",\"threshold_mv\":%" PRIu32
        ",\"last_jitter_ns\":%" PRId64 ",\"max_abs_jitter_ns\":%" PRId64 "}\n",
        SENSOR_DEVICE_PATH,
        snap.period_ms,
        snap.total_samples,
        snap.over_threshold_count,
        snap.last_value_mv,
        snap.threshold_mv,
        snap.last_jitter_ns,
        snap.max_abs_jitter_ns
    );
    if (formatted_len < 0) {
        return EIO;
    }

    size_t total_len = (size_t)formatted_len;
    if (total_len >= sizeof(payload)) {
        total_len = sizeof(payload) - 1U;
    }

    if (ocb->offset >= (off_t)total_len) {
        MsgReply(ctp->rcvid, 0, NULL, 0);
        return _RESMGR_NOREPLY;
    }

    size_t available = total_len - (size_t)ocb->offset;
    size_t nbytes = msg->i.nbytes;
    if (nbytes > available) {
        nbytes = available;
    }
    if (nbytes > ctp->size) {
        return EBADMSG;
    }

    if (nbytes > 0U) {
        MsgReply(ctp->rcvid, (int)nbytes, payload + ocb->offset, nbytes);
        ocb->offset += (off_t)nbytes;
    } else {
        MsgReply(ctp->rcvid, 0, NULL, 0);
    }

    if (ocb->attr != NULL) {
        ocb->attr->flags |= IOFUNC_ATTR_ATIME;
    }
    return _RESMGR_NOREPLY;
}

static int sensor_io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_devctl_default(ctp, msg, ocb);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }

    switch (msg->i.dcmd) {
    case DCMD_SENSOR_GET_SNAPSHOT: {
        if (ctp->size < sizeof(msg->i)) {
            return EBADMSG;
        }
        sensor_snapshot_t snap;
        realtime_worker_get_snapshot(&g_worker, &snap);

        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = EOK;
        msg->o.nbytes = (int32_t)sizeof(snap);

        SETIOV(ctp->iov, &msg->o, sizeof(msg->o));
        SETIOV(ctp->iov + 1, &snap, sizeof(snap));
        return _RESMGR_NPARTS(2);
    }

    case DCMD_SENSOR_SET_THRESHOLD: {
        if (ctp->size < sizeof(msg->i) + sizeof(sensor_threshold_t)) {
            return EBADMSG;
        }
        const sensor_threshold_t *req = (const sensor_threshold_t *)_IO_INPUT_PAYLOAD(msg);
        if (req->threshold_mv < 1000U || req->threshold_mv > 5000U) {
            return EINVAL;
        }
        realtime_worker_set_threshold(&g_worker, req->threshold_mv);
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = EOK;
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
    }

    default:
        return ENOTTY;
    }
}

int main(void) {
    signal(SIGINT, handle_shutdown_signal);
    signal(SIGTERM, handle_shutdown_signal);

    int rc = realtime_worker_start(&g_worker, SAMPLE_PERIOD_MS, SENSOR_DEFAULT_THRESHOLD_MV);
    if (rc != 0) {
        fprintf(stderr, "Failed to start QNX realtime worker: %s\n", strerror(rc));
        return EXIT_FAILURE;
    }

    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("dispatch_create");
        realtime_worker_stop(&g_worker);
        return EXIT_FAILURE;
    }

    resmgr_attr_t resmgr_attr;
    memset(&resmgr_attr, 0, sizeof(resmgr_attr));
    resmgr_attr.nparts_max = 2;
    resmgr_attr.msg_max_size = 2048;

    resmgr_connect_funcs_t connect_funcs;
    resmgr_io_funcs_t io_funcs;
    iofunc_attr_t attr;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = sensor_io_read;
    io_funcs.devctl = sensor_io_devctl;
    iofunc_attr_init(&attr, S_IFCHR | 0660, NULL, NULL);

    int link_id = resmgr_attach(
        dpp,
        &resmgr_attr,
        SENSOR_DEVICE_PATH,
        _FTYPE_ANY,
        0,
        &connect_funcs,
        &io_funcs,
        &attr
    );
    if (link_id == -1) {
        perror("resmgr_attach");
        dispatch_destroy(dpp);
        realtime_worker_stop(&g_worker);
        return EXIT_FAILURE;
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("dispatch_context_alloc");
        resmgr_detach(dpp, link_id, _RESMGR_DETACH_ALL);
        dispatch_destroy(dpp);
        realtime_worker_stop(&g_worker);
        return EXIT_FAILURE;
    }

    printf("QNX 8.0 realtime sensor resource manager listening on %s\n", SENSOR_DEVICE_PATH);

    while (g_running != 0) {
        if (dispatch_block(ctp) == NULL) {
            if (errno == EINTR) {
                continue;
            }
            perror("dispatch_block");
            break;
        }
        dispatch_handler(ctp);
    }

    resmgr_detach(dpp, link_id, _RESMGR_DETACH_ALL);
    dispatch_context_free(ctp);
    dispatch_destroy(dpp);
    realtime_worker_stop(&g_worker);

    return EXIT_SUCCESS;
}
