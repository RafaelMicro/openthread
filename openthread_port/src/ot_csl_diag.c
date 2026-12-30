/*
 * CSL and sleep diagnostics, CLI command "csltime": receive window and
 * transmit timing, RF command status and sleep statistics.
 *
 * Built only with OT_PORT_CSL_DIAG (components/network/thread/CMakeLists.txt).
 * Not for a product: the calls it watches are intercepted with the linker's
 * --wrap, SDK functions outside this port included. All times are
 * microseconds of the radio clock (otPlatTimeGet).
 */
#include "ot_sed_cfg.h" /* first: the SSED / SED values, see that file */
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include <openthread/platform/radio.h>
#include <openthread/platform/time.h>

#include "FreeRTOS.h"
#include "cli.h"
#include "task.h"
#ifdef CONFIG_HOSAL_SOC_IDLE_SLEEP
#include "hosal_lpm.h"
#endif
#include "mcu.h"
#include "hosal_rf.h"
#include "lmac15p4.h"
#include "hosal_crypto_aes.h"

#if defined(CONFIG_SOC_SERIES_RT58X)
/* RT58X: the RCO calibration is in the PMU, with the same field names in the
 * target and result registers. It has no register for the trim the calibration
 * found; the trim set by hand (pmu_rco32k: rn_32k, c_32k) is shown in its place. */
typedef pmu_cal32k_r0_t rco32k_result0_t;
typedef union {
    struct {
        uint32_t tune_fine_cal32k   : 11; /* rn_32k */
        uint32_t reserved11         : 13;
        uint32_t tune_coarse_cal32k : 3;  /* c_32k */
        uint32_t reserved27         : 5;
    } bit;
    uint32_t reg;
} rco32k_result1_t;
#define RCO32K_CAL     PMU
#define cal32k_cfg0    pmu_cal32k_cfg0
#define cal32k_result0 pmu_cal32k_result0
#define cal32k_result1 pmu_rco32k
#endif

/* "csltime tx": what runs while otPlatRadioTransmit prepares and sends a
 * frame: context switches, AES hardware calls, every RF command. Times are us
 * from the transmit call, from the CPU cycle counter. */
#define TXT_RECORDS 32
#define TXT_SW      6
#define TXT_RF      8
#define TXT_SLOW    6
#define TXT_SLOW_US 100
typedef struct {
    uint32_t at;      /* radio clock at the call */
    uint16_t dur;     /* the whole call */
    uint8_t seq, len;
    uint8_t sw_n;     /* context switches during the call */
    struct {
        uint16_t at;
        char name[3]; /* task switched in */
    } sw[TXT_SW];
    uint8_t aes_init_n, aes_op_n;
    uint16_t aes_init_us, aes_init_max; /* total, longest */
    uint16_t aes_op_us, aes_op_max, aes_op_max_at;
    uint8_t rf_n;
    struct {
        uint16_t at, dur;
        uint8_t ctl;
    } rf[TXT_RF];
    /* every RF command of the call that took over TXT_SLOW_US, with the RF
     * power state before it (0 transition, 1 deep sleep, 2 sleep, 3 normal) */
    uint8_t slow_n;
    struct {
        uint16_t at, dur;
        uint8_t ctl, pwr;
    } slow[TXT_SLOW];
    uint16_t last_at; /* start of the last RF command of the call */
} tx_trace_t;
static tx_trace_t s_txt[TXT_RECORDS];
static uint32_t s_txt_n;
static tx_trace_t* volatile s_txt_now; /* transmit call in progress */
static uint32_t s_txt_c0;              /* cycle counter at its start */

static inline uint32_t txt_cyc(void) {
    return DWT->CYCCNT;
}
static uint16_t txt_us(uint32_t cyc) {
    uint32_t mhz = SystemCoreClock / 1000000UL;
    uint32_t us = cyc / (mhz ? mhz : 1);

    return us > 0xFFFF ? 0xFFFF : (uint16_t)us;
}
static void txt_start_counter(void) {
    DCB->DEMCR |= DCB_DEMCR_TRCENA_Msk;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
}

void __real_vTaskSwitchContext(void);
void __wrap_vTaskSwitchContext(void) {
    __real_vTaskSwitchContext();
    tx_trace_t* t = s_txt_now;

    if (t != NULL) {
        if (t->sw_n < TXT_SW) {
            const char* name = pcTaskGetName(NULL);

            t->sw[t->sw_n].at = txt_us(txt_cyc() - s_txt_c0);
            memcpy(t->sw[t->sw_n].name, name, 3);
        }
        if (t->sw_n < 255) {
            t->sw_n++;
        }
    }
}

int __real_hosal_crypto_aes_init(void);
int __wrap_hosal_crypto_aes_init(void) {
    uint32_t c = txt_cyc();
    int ret = __real_hosal_crypto_aes_init();
    tx_trace_t* t = s_txt_now;

    if (t != NULL) {
        uint16_t us = txt_us(txt_cyc() - c);

        t->aes_init_n++;
        t->aes_init_us += us;
        if (us > t->aes_init_max) {
            t->aes_init_max = us;
        }
    }
    return ret;
}

int __real_hosal_crypto_aes_operation(hosal_aes_dev_t* dev);
int __wrap_hosal_crypto_aes_operation(hosal_aes_dev_t* dev) {
    uint32_t c = txt_cyc();
    int ret = __real_hosal_crypto_aes_operation(dev);
    tx_trace_t* t = s_txt_now;

    if (t != NULL) {
        uint16_t us = txt_us(txt_cyc() - c);

        t->aes_op_n++;
        t->aes_op_us += us;
        if (us > t->aes_op_max) {
            t->aes_op_max = us;
            t->aes_op_max_at = txt_us(c - s_txt_c0);
        }
    }
    return ret;
}

#define CSL_TIME_RECORDS 32

#define CSL_TIME_SAMPLES 4
#define CSL_TIME_RX_SLACK_US 2000

typedef struct {
    uint32_t sample;   /* time agreed with the parent */
    uint32_t open;     /* receive command issued */
    uint32_t close;    /* sleep command issued */
    uint32_t open_cmd; /* time spent in the receive command call */
    uint32_t rx_start; /* PHR of the first frame received */
    uint8_t rx_len;    /* PSDU length, 0 = nothing received */
    uint8_t rx_seq;    /* MAC sequence number of that frame (matches the sniffer) */
    bool tx;           /* the node also transmitted in this window */
    /* wake-up phases, see "csltime wake" */
    bool has_wake;     /* the MCU slept since the previous window */
    uint32_t wake;     /* MCU left low power for the last time before open */
    bool has_alarm;
    uint32_t alarm;    /* OpenThread microsecond alarm handled */
    uint32_t alarm_target; /* the time that alarm was asked for */
    uint8_t alarm_arms;    /* SLOWTIMER1 armings for it (re-arms after an early wake) */
    bool alarm_awake;      /* the last arming stayed awake (no idle sleep) */
    uint32_t to_sleep; /* close to the next low power entry, UINT32_MAX = none */
    bool timed;        /* scheduled on the radio with ReceiveAt */
    uint32_t issued;   /* when the MCU sent the receive command */
    /* radio side, see "csltime rf" */
    uint8_t on_ret;    /* hosal_rf status of auto state on, 0xFF = not sent */
    uint8_t off_ret;   /* ... of auto state off at close */
    uint8_t pwr_open;  /* RF subsystem power state before the receive call */
    uint8_t pwr_ready; /* ... after it */
    uint8_t pwr_close; /* ... before the sleep call */
    uint8_t ev;        /* RF rx-done events (any CRC) */
    uint8_t ev_crc;    /* ... with a CRC error */
    uint8_t ev_rssi;   /* RSSI (-dBm) of the last event */
    uint8_t rf_cmds;   /* other RF commands sent while open */
    uint8_t rf_last;   /* the last of them (hosal_rf_ioctl_t) */
    TickType_t close_tick;
    /* RCO32K calibration estimate around this window, see "csltime rco"
     * (2026-12-20: does the RC frequency explain the frame offset?) */
    uint32_t rco_est;   /* reading right after the last wake-up, 0 = none */
    uint32_t rco_sum;   /* sum of the readings of every wake-up since the
                           previous window */
    uint32_t rco_open;  /* reading when the window opened, 0 = not valid */
    uint32_t slept_ms;  /* time asleep since the previous window */
    uint16_t rco_n;     /* wake-ups since the previous window */
    uint8_t rco_fine;   /* fine trim at the last wake-up */
} csl_window_t;

static void rco_window(csl_window_t* w);

static csl_window_t s_ring[CSL_TIME_RECORDS];
static csl_window_t s_now;
static bool s_open;
static uint32_t s_total, s_total_rx;
static uint32_t s_sample[CSL_TIME_SAMPLES];
static uint32_t s_sample_cnt;

/* Wake-up and back-to-sleep times are taken in the idle task, right after it
 * returns from low power (after the wake-up interrupt has run) and right
 * before it tries to sleep, where reading the radio clock is safe. */
static volatile uint32_t s_wake_time;
static volatile bool s_wake_valid;
static volatile int32_t s_close_idx = -1; /* window waiting for its to_sleep */
static uint32_t s_alarm;
static bool s_alarm_valid;
static uint32_t s_alarm_target;
static uint8_t s_alarm_arms;
static bool s_alarm_awake;

/* RF subsystem power state: 0 transition, 1 deep sleep, 2 sleep, 3 normal */
static inline uint8_t rf_pwr(void) {
    return (uint8_t)((COMM_SUBSYSTEM_AHB->COMM_SUBSYSTEM_INFO & 0x6) >> 1);
}

/* Every RF command goes through hosal_rf_ioctl (wrapped, see CMakeLists.txt):
 * the status of auto state on/off is kept, other commands sent while a
 * window is open are counted. */
static volatile uint8_t s_as_ret = 0xFF;
static uint32_t s_ev_total, s_ev_crc_total, s_ev_outside;
static int32_t s_last_idx = -1; /* window closed last, for late rx events */

hosal_rf_status_t __real_hosal_rf_ioctl(hosal_rf_ioctl_t ctl, void* p_arg);

/* Radio clock reads (otPlatTimeGet and friends go to the RF MCU through
 * HOSAL_RF_IOCTL_15P4_RTC_TIME_GET), counted to see what they cost per
 * wake-up. A read that finds the RF MCU asleep has to wake it. */
#define CLK_SLOW_US  100 /* a read this long probably woke the RF MCU */
#define CLK_HIST     8   /* reads per awake period: 0..6, 7 and more */
static struct {
    uint32_t n;          /* reads */
    uint32_t diag;       /* ... made by this file */
    uint32_t pwr[4];     /* ... by RF state before the read */
    uint32_t slow;       /* ... that took CLK_SLOW_US or more */
    uint32_t slow_diag;
    uint32_t us_sum;     /* time spent in all reads */
    uint32_t slow_us_sum;
    uint16_t max_us;
    uint16_t cur, cur_diag; /* reads since the MCU last woke */
    uint32_t awake;       /* awake periods ended by sleeping */
    uint32_t hist[CLK_HIST];
    uint32_t hist_diag[CLK_HIST];
} s_clk;
static volatile uint8_t s_clk_in_diag;

/* the radio clock, read for this file's own records */
static uint32_t diag_now(void) {
    uint32_t t;

    s_clk_in_diag++;
    t = (uint32_t)otPlatTimeGet();
    s_clk_in_diag--;
    return t;
}

static void clk_read_count(uint8_t pwr, uint32_t cyc) {
    uint16_t us = txt_us(cyc);
    bool diag = s_clk_in_diag != 0;

    s_clk.n++;
    s_clk.pwr[pwr & 3]++;
    s_clk.us_sum += us;
    if (us > s_clk.max_us) {
        s_clk.max_us = us;
    }
    if (us >= CLK_SLOW_US) {
        s_clk.slow++;
        s_clk.slow_us_sum += us;
        if (diag) {
            s_clk.slow_diag++;
        }
    }
    if (diag) {
        s_clk.diag++;
        s_clk.cur_diag++;
    }
    s_clk.cur++;
}

/* called right before the MCU sleeps */
static __attribute__((unused)) void clk_awake_end(void) {
    s_clk.hist[s_clk.cur < CLK_HIST ? s_clk.cur : CLK_HIST - 1]++;
    s_clk.hist_diag[s_clk.cur_diag < CLK_HIST ? s_clk.cur_diag
                                              : CLK_HIST - 1]++;
    s_clk.awake++;
    s_clk.cur = 0;
    s_clk.cur_diag = 0;
}

static void clk_print(cb_shell_out_t log_out) {
    log_out("radio clock reads %lu, by csl diag %lu",
            (unsigned long)s_clk.n, (unsigned long)s_clk.diag);
    log_out(", total %lu us, max %u us\r\n", (unsigned long)s_clk.us_sum,
            (unsigned)s_clk.max_us);
    log_out("  RF before read: transition %lu, deep sleep %lu",
            (unsigned long)s_clk.pwr[0], (unsigned long)s_clk.pwr[1]);
    log_out(", sleep %lu, normal %lu\r\n", (unsigned long)s_clk.pwr[2],
            (unsigned long)s_clk.pwr[3]);
    log_out("  slow (>= %u us) %lu, by csl diag %lu", (unsigned)CLK_SLOW_US,
            (unsigned long)s_clk.slow, (unsigned long)s_clk.slow_diag);
    log_out(", %lu us\r\n", (unsigned long)s_clk.slow_us_sum);
    log_out("  reads per awake period (%lu periods):",
            (unsigned long)s_clk.awake);
    for (uint32_t i = 0; i < CLK_HIST; i++) {
        log_out(" %lu", (unsigned long)s_clk.hist[i]);
    }
    log_out("\r\n  ... of them by csl diag:");
    for (uint32_t i = 0; i < CLK_HIST; i++) {
        log_out(" %lu", (unsigned long)s_clk.hist_diag[i]);
    }
    log_out("\r\n");
}

hosal_rf_status_t __wrap_hosal_rf_ioctl(hosal_rf_ioctl_t ctl, void* p_arg) {
    uint8_t txt_pwr = (uint8_t)((COMM_SUBSYSTEM_AHB->COMM_SUBSYSTEM_INFO & 0x6) >> 1);
    /* the cycle counter stops in low power: start it again after a wake-up */
    if (!(DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk)) {
        txt_start_counter();
    }
    uint32_t txt_c = txt_cyc();
    hosal_rf_status_t ret = __real_hosal_rf_ioctl(ctl, p_arg);
    tx_trace_t* txt = s_txt_now;

    if (txt != NULL) {
        uint16_t at = txt_us(txt_c - s_txt_c0);
        uint16_t dur = txt_us(txt_cyc() - txt_c);

        if (txt->rf_n < TXT_RF) {
            txt->rf[txt->rf_n].at = at;
            txt->rf[txt->rf_n].dur = dur;
            txt->rf[txt->rf_n].ctl = (uint8_t)ctl;
        }
        if (txt->rf_n < 255) {
            txt->rf_n++;
        }
        if (dur >= TXT_SLOW_US) {
            if (txt->slow_n < TXT_SLOW) {
                txt->slow[txt->slow_n].at = at;
                txt->slow[txt->slow_n].dur = dur;
                txt->slow[txt->slow_n].ctl = (uint8_t)ctl;
                txt->slow[txt->slow_n].pwr = txt_pwr;
            }
            if (txt->slow_n < 255) {
                txt->slow_n++;
            }
        }
        txt->last_at = at;
    }

    if (ctl == HOSAL_RF_IOCTL_15P4_RTC_TIME_GET) {
        clk_read_count(txt_pwr, txt_cyc() - txt_c);
    }
    if (ctl == HOSAL_RF_IOCTL_15P4_AUTO_STATE_SET) {
        s_as_ret = (uint8_t)ret;
    } else if (s_open && ctl != HOSAL_RF_IOCTL_15P4_RTC_TIME_GET
               && ctl != HOSAL_RF_IOCTL_15P4_RX_RTC_TIME_GET) {
        if (s_now.rf_cmds < 255) {
            s_now.rf_cmds++;
        }
        s_now.rf_last = (uint8_t)ctl;
    }
    return ret;
}

/* rx-done events straight from the MAC, before the port drops frames with a
 * CRC error (those never reach OpenThread or its counters) */
static pf_rx_done_cb* s_port_rx_cb;

/* "csltime closerssi 1": read the signal strength right before every CSL
 * window is closed, to see whether a frame was on air. Measurement only; the
 * read is one more RF command at that moment. Off by default. */
#define CR_LOG_N     96
#define CR_STRONG    80 /* -dBm: this or stronger is logged */
typedef struct {
    uint32_t sample;
    int32_t rx;       /* frame start after the sample, us (when rx_len) */
    uint16_t us;      /* time the read took */
    uint8_t rssi;     /* -dBm, 255 = the read failed */
    uint8_t rx_len;   /* frame of this window, 0 = none */
    uint8_t seq;
    uint8_t late;     /* the frame was reported after the close */
    int16_t close;    /* close after the sample, us / 10 */
} cr_rec_t;
static volatile bool s_cr_on;
static cr_rec_t s_cr_log[CR_LOG_N];
static uint32_t s_cr_logn, s_cr_n, s_cr_us_sum, s_cr_us_max, s_cr_fail;
static uint32_t s_cr_hist[13]; /* 0-9, 10-19, ... 110-119, 120+ (-dBm) */
static int32_t s_cr_last = -1; /* log entry of the window closed last */
static uint32_t s_cr_last_sample;

static void rx_event_hook(uint16_t packet_length, uint8_t* pdata,
                          uint8_t crc_status, uint8_t rssi, uint8_t snr) {
    csl_window_t* w = NULL;

    s_ev_total++;
    if (crc_status) {
        s_ev_crc_total++;
    }
    if (s_open) {
        w = &s_now;
    } else if (s_last_idx >= 0
               && (TickType_t)(xTaskGetTickCountFromISR()
                               - s_ring[s_last_idx].close_tick)
                      <= pdMS_TO_TICKS(20)) {
        w = &s_ring[s_last_idx]; /* reported just after the window closed */
    } else {
        s_ev_outside++;
    }
    if (w) {
        if (w->ev < 255) {
            w->ev++;
        }
        if (crc_status && w->ev_crc < 255) {
            w->ev_crc++;
        }
        w->ev_rssi = rssi;
    }
    if (s_port_rx_cb) {
        s_port_rx_cb(packet_length, pdata, crc_status, rssi, snr);
    }
}

void __real_lmac15p4_cb_set(uint32_t pan_idx, lmac15p4_callback_t* callback_set);

void __wrap_lmac15p4_cb_set(uint32_t pan_idx, lmac15p4_callback_t* callback_set) {
    lmac15p4_callback_t cb = *callback_set;

    if (pan_idx == 0 && cb.rx_cb != NULL && cb.rx_cb != rx_event_hook) {
        s_port_rx_cb = cb.rx_cb;
        cb.rx_cb = rx_event_hook;
    }
    __real_lmac15p4_cb_set(pan_idx, &cb);
}

void __attribute__((weak)) ot_alarmMicroDebug(uint32_t* target, uint8_t* arms, bool* last_awake) {
    *target = 0;
    *arms = 0;
    *last_awake = false;
}

void __real_otPlatAlarmMicroFired(otInstance* instance);

void __wrap_otPlatAlarmMicroFired(otInstance* instance) {
    s_alarm = diag_now();
    ot_alarmMicroDebug(&s_alarm_target, &s_alarm_arms, &s_alarm_awake);
    s_alarm_valid = true;
    __real_otPlatAlarmMicroFired(instance);
}

otError __real_otPlatRadioReceive(otInstance* instance, uint8_t channel);
otError __real_otPlatRadioSleep(otInstance* instance);
otError __real_otPlatRadioReceiveAt(otInstance* instance, uint8_t channel,
                                    uint32_t start, uint32_t duration);
otError __real_otPlatRadioTransmit(otInstance* instance, otRadioFrame* frame);
void __real_otPlatRadioUpdateCslSampleTime(otInstance* instance,
                                           uint32_t sample_time);
void __real_otPlatRadioReceiveDone(otInstance* instance, otRadioFrame* frame,
                                   otError error);

/* the agreed time nearest to a window that opens at "open" */
static bool find_sample(uint32_t open, uint32_t* sample) {
    uint32_t n = s_sample_cnt < CSL_TIME_SAMPLES ? s_sample_cnt
                                                 : CSL_TIME_SAMPLES;
    int32_t best = INT32_MAX;

    for (uint32_t i = 0; i < n; i++) {
        int32_t d = (int32_t)(s_sample[i] - open);
        int32_t a = d < 0 ? -d : d;

        if (d > -10000 && d < 200000 && a < best) {
            best = a;
            *sample = s_sample[i];
        }
    }
    return best != INT32_MAX;
}

void __wrap_otPlatRadioUpdateCslSampleTime(otInstance* instance,
                                           uint32_t sample_time) {
    s_sample[s_sample_cnt % CSL_TIME_SAMPLES] = sample_time;
    s_sample_cnt++;
    __real_otPlatRadioUpdateCslSampleTime(instance, sample_time);
}

otError __wrap_otPlatRadioReceive(otInstance* instance, uint8_t channel) {
    uint8_t pwr_open = rf_pwr();
    s_as_ret = 0xFF;
    uint32_t before = diag_now();
    otError error = __real_otPlatRadioReceive(instance, channel);
    uint8_t pwr_ready = rf_pwr();
    uint8_t on_ret = s_as_ret;
    uint32_t sample;

    if (!s_open && find_sample(before, &sample)) {
        memset(&s_now, 0, sizeof(s_now));
        s_now.on_ret = on_ret;
        s_now.off_ret = 0xFF;
        s_now.pwr_open = pwr_open;
        s_now.pwr_ready = pwr_ready;
        s_now.sample = sample;
        s_now.open = before;
        s_now.issued = before;
        s_now.open_cmd = diag_now() - before;
        s_now.to_sleep = UINT32_MAX;
        taskENTER_CRITICAL();
        if (s_wake_valid) {
            s_now.has_wake = true;
            s_now.wake = s_wake_time;
            s_wake_valid = false;
        }
        taskEXIT_CRITICAL();
        if (s_alarm_valid && (int32_t)(before - s_alarm) < 100000) {
            s_now.has_alarm = true;
            s_now.alarm = s_alarm;
            s_now.alarm_target = s_alarm_target;
            s_now.alarm_arms = s_alarm_arms;
            s_now.alarm_awake = s_alarm_awake;
        }
        s_alarm_valid = false;
        rco_window(&s_now);
        s_open = true;
    }
    return error;
}

/* Receive timing: the radio opens at "start" for "duration" by itself. The
 * planned times are recorded; when it really opens is not visible here. */
otError __wrap_otPlatRadioReceiveAt(otInstance* instance, uint8_t channel,
                                    uint32_t start, uint32_t duration) {
    uint32_t before = diag_now();
    otError error = __real_otPlatRadioReceiveAt(instance, channel, start,
                                                duration);
    uint32_t after = diag_now();
    uint32_t sample;
    csl_window_t w;

    if (find_sample(start, &sample)) {
        memset(&w, 0, sizeof(w));
        w.timed = true;
        w.sample = sample;
        w.issued = before;
        w.open = start;
        w.close = start + duration;
        w.open_cmd = after - before;
        w.to_sleep = UINT32_MAX;
        if (s_wake_valid) {
            w.has_wake = true;
            w.wake = s_wake_time;
            s_wake_valid = false;
        }
        if (s_alarm_valid && (int32_t)(before - s_alarm) < 100000) {
            w.has_alarm = true;
            w.alarm = s_alarm;
            w.alarm_target = s_alarm_target;
            w.alarm_arms = s_alarm_arms;
            w.alarm_awake = s_alarm_awake;
        }
        s_alarm_valid = false;
        rco_window(&w);
        taskENTER_CRITICAL();
        s_ring[s_total % CSL_TIME_RECORDS] = w;
        s_total++;
        taskEXIT_CRITICAL();
    }
    return error;
}

otError __wrap_otPlatRadioSleep(otInstance* instance) {
    uint8_t pwr_close = rf_pwr();
    s_as_ret = 0xFF;
    if (s_cr_on && s_open) {
        uint8_t rssi = 255;
        uint32_t c = txt_cyc();
        hosal_rf_status_t st = __real_hosal_rf_ioctl(HOSAL_RF_IOCTL_RSSI_GET, &rssi);
        uint16_t us = txt_us(txt_cyc() - c);

        s_cr_n++;
        s_cr_us_sum += us;
        if (us > s_cr_us_max) {
            s_cr_us_max = us;
        }
        if (st != HOSAL_RF_STATUS_SUCCESS) {
            s_cr_fail++;
            rssi = 255;
        } else {
            s_cr_hist[rssi >= 120 ? 12 : rssi / 10]++;
        }
        s_cr_last = -1;
        s_cr_last_sample = s_now.sample;
        if (rssi <= CR_STRONG || s_now.rx_len) {
            cr_rec_t* r = &s_cr_log[s_cr_logn % CR_LOG_N];

            memset(r, 0, sizeof(*r));
            r->sample = s_now.sample;
            r->rssi = rssi;
            r->us = us;
            r->rx_len = s_now.rx_len;
            r->seq = s_now.rx_seq;
            r->rx = (int32_t)(s_now.rx_start - s_now.sample);
            int32_t cl = (int32_t)(diag_now() - s_now.sample) / 10;

            r->close = cl > 32767 ? 32767 : cl < -32768 ? -32768 : (int16_t)cl;
            s_cr_last = (int32_t)(s_cr_logn % CR_LOG_N);
            s_cr_logn++;
        }
    }
    uint32_t before = diag_now();
    otError error = __real_otPlatRadioSleep(instance);

    if (s_open) {
        s_now.close = before;
        s_now.pwr_close = pwr_close;
        s_now.off_ret = s_as_ret;
        taskENTER_CRITICAL();
        s_now.close_tick = xTaskGetTickCount();
        s_open = false;
        s_last_idx = (int32_t)(s_total % CSL_TIME_RECORDS);
        s_close_idx = (int32_t)(s_total % CSL_TIME_RECORDS);
        s_ring[s_total % CSL_TIME_RECORDS] = s_now;
        s_total++;
        if (s_now.rx_len) {
            s_total_rx++;
        }
        taskEXIT_CRITICAL();
    }
    return error;
}

otError __wrap_otPlatRadioTransmit(otInstance* instance, otRadioFrame* frame) {
    if (s_open) {
        s_now.tx = true;
    }

    tx_trace_t* t = &s_txt[s_txt_n % TXT_RECORDS];

    txt_start_counter();
    memset(t, 0, sizeof(*t));
    t->at = diag_now();
    t->len = (uint8_t)frame->mLength;
    s_txt_c0 = txt_cyc();
    s_txt_now = t;
    otError error = __real_otPlatRadioTransmit(instance, frame);
    s_txt_now = NULL;
    t->dur = txt_us(txt_cyc() - s_txt_c0);
    /* the sequence number is final only after the call */
    t->seq = frame->mLength > 2 ? frame->mPsdu[2] : 0;
    s_txt_n++;
    return error;
}

/* The shell's printf takes only a few arguments per call. */
static void txt_print(cb_shell_out_t log_out) {
    uint32_t n = s_txt_n < TXT_RECORDS ? s_txt_n : TXT_RECORDS;

    log_out("tx: the transmit calls, us from the call. sw: context switches\r\n"
            "(task switched in @ when). aes: hardware AES calls, count and total\r\n"
            "us (init, then operations, longest @ when). rf: RF commands,\r\n"
            "number @ when + how long (the first few). last@: start of the last\r\n"
            "one. slow: all that took 100 us or more, /p = RF power state before\r\n"
            "(0 transition, 1 deep sleep, 2 sleep, 3 normal)\r\n");
    for (uint32_t i = 0; i < n; i++) {
        const tx_trace_t* t = &s_txt[(s_txt_n - n + i) % TXT_RECORDS];

        log_out("tx %lu %u %u", (unsigned long)t->at, (unsigned)t->seq, (unsigned)t->len);
        log_out(" dur %u sw %u", (unsigned)t->dur, (unsigned)t->sw_n);
        for (uint32_t k = 0; k < t->sw_n && k < TXT_SW; k++) {
            log_out(" %c%c%c", t->sw[k].name[0] ? t->sw[k].name[0] : '?',
                    t->sw[k].name[1] ? t->sw[k].name[1] : '_',
                    t->sw[k].name[2] ? t->sw[k].name[2] : '_');
            log_out("@%u", (unsigned)t->sw[k].at);
        }
        log_out(" aes init %u %u %u", (unsigned)t->aes_init_n, (unsigned)t->aes_init_us,
                (unsigned)t->aes_init_max);
        log_out(" op %u %u", (unsigned)t->aes_op_n, (unsigned)t->aes_op_us);
        log_out(" max %u@%u rf %u", (unsigned)t->aes_op_max, (unsigned)t->aes_op_max_at,
                (unsigned)t->rf_n);
        for (uint32_t k = 0; k < t->rf_n && k < TXT_RF; k++) {
            log_out(" %u@%u+%u", (unsigned)t->rf[k].ctl, (unsigned)t->rf[k].at,
                    (unsigned)t->rf[k].dur);
        }
        log_out(" last@%u slow %u", (unsigned)t->last_at, (unsigned)t->slow_n);
        for (uint32_t k = 0; k < t->slow_n && k < TXT_SLOW; k++) {
            log_out(" %u@%u+%u", (unsigned)t->slow[k].ctl, (unsigned)t->slow[k].at,
                    (unsigned)t->slow[k].dur);
            log_out("/p%u", (unsigned)t->slow[k].pwr);
        }
        log_out("\r\n");
    }
    log_out("tx end\r\n");
}

/* After a transmit the radio goes back to receive (OpenThread expects it). */
void __real_otPlatRadioTxDone(otInstance* instance, otRadioFrame* frame,
                              otRadioFrame* ack, otError error);

void __wrap_otPlatRadioTxDone(otInstance* instance, otRadioFrame* frame,
                              otRadioFrame* ack, otError error) {
    __real_otPlatRadioTxDone(instance, frame, ack, error);
}

/* A frame is often reported after its window has closed, so it is matched to
 * the window by its timestamp. */
void __wrap_otPlatRadioReceiveDone(otInstance* instance, otRadioFrame* frame,
                                   otError error) {
    if (frame != NULL && error == OT_ERROR_NONE) {
        uint32_t ts = (uint32_t)frame->mInfo.mRxInfo.mTimestamp;

        uint32_t n = s_total < CSL_TIME_RECORDS ? s_total : CSL_TIME_RECORDS;

        if (s_open
            && (int32_t)(ts - s_now.open) > -CSL_TIME_RX_SLACK_US) {
            if (!s_now.rx_len) {
                s_now.rx_start = ts;
                s_now.rx_len = (uint8_t)frame->mLength;
                s_now.rx_seq = frame->mLength > 2 ? frame->mPsdu[2] : 0;
            }
        } else {
            for (uint32_t i = 1; i <= n; i++) {
                csl_window_t* w = &s_ring[(s_total - i) % CSL_TIME_RECORDS];

                if ((int32_t)(ts - w->open) > -CSL_TIME_RX_SLACK_US
                    && (int32_t)(ts - w->close) < CSL_TIME_RX_SLACK_US) {
                    if (!w->rx_len) {
                        w->rx_start = ts;
                        w->rx_len = (uint8_t)frame->mLength;
                        w->rx_seq = frame->mLength > 2 ? frame->mPsdu[2] : 0;
                        if (s_cr_on && w->sample == s_cr_last_sample) {
                            /* the frame the close came in the middle of */
                            cr_rec_t* r;

                            if (s_cr_last >= 0) {
                                r = &s_cr_log[s_cr_last];
                            } else {
                                r = &s_cr_log[s_cr_logn % CR_LOG_N];
                                memset(r, 0, sizeof(*r));
                                r->sample = w->sample;
                                r->rssi = 254; /* read was weaker than CR_STRONG */
                                int32_t cl = (int32_t)(w->close - w->sample) / 10;

                                r->close = cl > 32767 ? 32767 : cl < -32768 ? -32768 : (int16_t)cl;
                                s_cr_last = (int32_t)(s_cr_logn % CR_LOG_N);
                                s_cr_logn++;
                            }
                            r->rx_len = w->rx_len;
                            r->seq = w->rx_seq;
                            r->rx = (int32_t)(ts - w->sample);
                            r->late = 1;
                        }
                        s_total_rx++;
                    }
                    break;
                }
            }
        }
    }
    __real_otPlatRadioReceiveDone(instance, frame, error);
}

/* radio clock drift compensation (ot_alarm.c, OT_PORT_RTC_PPB) */
int32_t otPortRtcPpbGet(void);
void otPortRtcPpbSet(int32_t ppb);

/* SLOWTIMER1 self-calibration (ot_alarm.c, OT_PORT_SLOWTIMER_SELF_CAL) */
void __attribute__((weak)) ot_alarmSlowTimerCal(uint32_t* hz_x10, uint32_t* fixed_us,
                                               uint32_t* samples) {
    *hz_x10 = 0;
    *fixed_us = 0;
    *samples = 0;
}
void __attribute__((weak)) ot_alarmWakeErr(int idx, int clear, uint32_t* n, uint32_t* late,
                                           int32_t* min_us, int32_t* avg_us, int32_t* max_us,
                                           int32_t* min_ppm, int32_t* max_ppm) {
    (void)idx;
    (void)clear;
    *n = *late = 0;
    *min_us = *avg_us = *max_us = *min_ppm = *max_ppm = 0;
}

#ifdef CONFIG_HOSAL_SOC_IDLE_SLEEP
#define SLEEP_IRQS 64

/* Why does (or does not) the MCU sleep? Counted since the last clear. */
static struct {
    uint32_t idle;      /* idle task asked to sleep */
    uint32_t detached;  /* ... refused: not a child yet */
    uint32_t cli;       /* ... refused: CLI awake window */
    uint32_t adc;       /* ... refused: RF temperature/voltage ADC */
    uint32_t other;     /* ... refused: any other mask bit */
    uint32_t entered;   /* low power mode entered */
    uint32_t shallow;   /* ... with a power level other than sleep */
    uint32_t asleep_ms; /* ticks stepped over by the idle task */
    TickType_t since;
    uint32_t planned_ms;      /* idle time asked for when entering */
    uint32_t woke_irq[SLEEP_IRQS]; /* IRQ pending right after waking */
    uint32_t woke_systick;
    uint32_t woke_none;       /* nothing pending after waking */
    /* RCO32K calibration estimate read after every wake-up (2026-12-20): the
     * RC drives the time while asleep; est is in the units of the calibration
     * target (cfg_cal32k_target, 128000 at 32 MHz) */
    uint32_t rco_n, rco_invalid, rco_unlocked;
    uint32_t rco_last, rco_min, rco_max;
    int32_t  rco_dsum;        /* sum of est - target */
    uint8_t  rco_fine_min, rco_fine_max, rco_coarse;
    /* since the previous receive window, moved into its record */
    uint32_t w_sum, w_last, w_asleep_ms;
    uint16_t w_n;
    uint8_t  w_fine;
} s_slp;

static void rco_sample(void) {
    uint32_t r0 = RCO32K_CAL->cal32k_result0.reg;
    rco32k_result0_t res = {.reg = r0};
    rco32k_result1_t r1 = {.reg = RCO32K_CAL->cal32k_result1.reg};

#if defined(CONFIG_SOC_SERIES_RT58X)
    /* undocumented here: on RT584 the word after result 0 is the trim found;
     * kept for every sleep, to compare with that sleep's error ("rco": fine) */
    s_slp.w_fine = (uint8_t)PMU->pmu_reserved5c;
#endif
    if (!res.bit.est_32k_result_valid || res.bit.est_32k_result == 0) {
        s_slp.rco_invalid++;
        return;
    }
    uint32_t est = res.bit.est_32k_result;
    uint32_t target = RCO32K_CAL->cal32k_cfg0.bit.cfg_cal32k_target;

    if (!res.bit.cal32k_lock) {
        s_slp.rco_unlocked++;
    }
    if (s_slp.rco_n == 0 || est < s_slp.rco_min) {
        s_slp.rco_min = est;
    }
    if (s_slp.rco_n == 0 || est > s_slp.rco_max) {
        s_slp.rco_max = est;
    }
    if (s_slp.rco_n == 0 || r1.bit.tune_fine_cal32k < s_slp.rco_fine_min) {
        s_slp.rco_fine_min = r1.bit.tune_fine_cal32k;
    }
    if (s_slp.rco_n == 0 || r1.bit.tune_fine_cal32k > s_slp.rco_fine_max) {
        s_slp.rco_fine_max = r1.bit.tune_fine_cal32k;
    }
    s_slp.rco_coarse = r1.bit.tune_coarse_cal32k;
    s_slp.rco_last = est;
    s_slp.w_last = est;
    s_slp.w_sum += est;
    s_slp.w_fine = (uint8_t)r1.bit.tune_fine_cal32k;
    if (s_slp.w_n < UINT16_MAX) {
        s_slp.w_n++;
    }
    s_slp.rco_dsum += (int32_t)est - (int32_t)target;
    s_slp.rco_n++;
}

/* est against the target in ppm, + = the RC runs fast (fewer reference clocks
 * per RC period than the target) */
static int32_t rco_ppm(uint32_t est, uint32_t target) {
    return est ? (int32_t)(((int64_t)target * 1000000) / est - 1000000) : 0;
}
/* moves the readings taken since the previous window into this one */
static void rco_window(csl_window_t* w) {
    rco32k_result0_t res = {.reg = RCO32K_CAL->cal32k_result0.reg};

    w->rco_open = res.bit.est_32k_result_valid ? res.bit.est_32k_result : 0;
    taskENTER_CRITICAL();
    w->rco_est = s_slp.w_last;
    w->rco_sum = s_slp.w_sum;
    w->rco_n = s_slp.w_n;
    w->rco_fine = s_slp.w_fine;
    w->slept_ms = s_slp.asleep_ms - s_slp.w_asleep_ms;
    s_slp.w_asleep_ms = s_slp.asleep_ms;
    s_slp.w_last = 0;
    s_slp.w_sum = 0;
    s_slp.w_n = 0;
    taskEXIT_CRITICAL();
}
static TickType_t s_expected;
/* "csltime nosleep 1": the idle task never enters low power, so the MCU and the
 * radio clock stay on the crystal (2026-12-20: test whether the CSL offset that
 * grows with the period comes from the time spent asleep) */
static volatile bool s_nosleep;

void __real_vPortSuppressTicksAndSleep(TickType_t expected_idle);
void __real_lpm_enter_low_power_mode(void);

/* Sleep mask bits: how often each is set, how long it is held, and how many
 * idle calls it refused (2026-12-21: find what keeps the MCU awake) */
#define MASK_BITS 8
static struct {
    uint32_t sets[MASK_BITS];    /* 0 -> 1 */
    uint32_t held_us[MASK_BITS]; /* finished holds */
    uint32_t max_us[MASK_BITS];
    uint32_t since[MASK_BITS];   /* start of the hold in progress */
    uint32_t refused[MASK_BITS];
} s_mask;

void __real_lpm_low_power_mask(uint32_t mask);
void __real_lpm_low_power_unmask(uint32_t unmask);

static uint32_t mask_get(void) {
    uint32_t mask = 0;

    hosal_get_lpm_ioctrl(HOSAL_LPM_GET_MASK, &mask);
    return mask;
}

static void mask_track(uint32_t before, uint32_t after) {
    uint32_t now = diag_now();

    for (uint32_t b = 0; b < MASK_BITS; b++) {
        uint32_t m = 1UL << b;

        if (!(before & m) && (after & m)) {
            s_mask.sets[b]++;
            s_mask.since[b] = now;
        } else if ((before & m) && !(after & m)) {
            uint32_t d = now - s_mask.since[b];

            s_mask.held_us[b] += d;
            if (d > s_mask.max_us[b]) {
                s_mask.max_us[b] = d;
            }
        }
    }
}

/* also called from interrupts (UART) */
void __wrap_lpm_low_power_mask(uint32_t mask) {
    uint32_t primask = __get_PRIMASK();
    uint32_t before;

    __disable_irq();
    before = mask_get();
    __real_lpm_low_power_mask(mask);
    mask_track(before, mask_get());
    __set_PRIMASK(primask);
}

void __wrap_lpm_low_power_unmask(uint32_t unmask) {
    uint32_t primask = __get_PRIMASK();
    uint32_t before;

    __disable_irq();
    before = mask_get();
    __real_lpm_low_power_unmask(unmask);
    mask_track(before, mask_get());
    __set_PRIMASK(primask);
}

void __wrap_vPortSuppressTicksAndSleep(TickType_t expected_idle) {
    uint32_t mask = 0;
    TickType_t before;

    hosal_get_lpm_ioctrl(HOSAL_LPM_GET_MASK, &mask);
    s_slp.idle++;
    if (mask & HOSAL_LOW_POWER_MASK_BIT_RVD4) {
        s_slp.detached++;
    }
    if (mask & HOSAL_LOW_POWER_MASK_BIT_RVD5) {
        s_slp.cli++;
    }
    if (mask & HOSAL_LOW_POWER_MASK_BIT_TASK_ADC) {
        s_slp.adc++;
    }
    if (mask
        & ~(HOSAL_LOW_POWER_MASK_BIT_RVD4 | HOSAL_LOW_POWER_MASK_BIT_RVD5
            | HOSAL_LOW_POWER_MASK_BIT_TASK_ADC)) {
        s_slp.other++;
    }
    for (uint32_t b = 0; b < MASK_BITS; b++) {
        if (mask & (1UL << b)) {
            s_mask.refused[b]++;
        }
    }
    if (mask == 0 && s_close_idx >= 0) {
        csl_window_t* w = &s_ring[s_close_idx];

        w->to_sleep = diag_now() - w->close;
        s_close_idx = -1;
    }
    if (s_nosleep) {
        return; /* stays awake: the tick keeps running */
    }
    s_expected = expected_idle;
    uint32_t entered = s_slp.entered;
    before = xTaskGetTickCount();
    __real_vPortSuppressTicksAndSleep(expected_idle);
    s_slp.asleep_ms += (xTaskGetTickCount() - before) * portTICK_PERIOD_MS;
    if (s_slp.entered != entered) {
        s_wake_time = diag_now();
        s_wake_valid = true;
    }
}

void __wrap_lpm_enter_low_power_mode(void) {
    uint32_t level = 0;

    hosal_get_lpm_ioctrl(HOSAL_LPM_GET_POWER_LEVEL, &level);
    s_slp.entered++;
    if (level != HOSAL_LPM_SLEEP) {
        s_slp.shallow++;
    }
    s_slp.planned_ms += s_expected * portTICK_PERIOD_MS;
    clk_awake_end();
#if defined(CONFIG_SOC_SERIES_RT58X)
    /* RT58X: with the tracking off the calibration gives no estimate by
     * itself. Measure the RCO against the crystal while awake: started at the
     * wake-up, read here, just before the sleep it is to be compared with (not
     * valid after a wake-up shorter than the measurement). It only counts, the
     * trim is not touched. */
    rco_sample();
    RCO32K_CAL->pmu_cal32k_cfg1.bit.cfg_32k_est_en = 0;
#endif
    __real_lpm_enter_low_power_mode();
#if defined(CONFIG_SOC_SERIES_RT58X)
    RCO32K_CAL->pmu_cal32k_cfg1.bit.cfg_32k_est_en = 1;
#else
    rco_sample();
#endif

    /* interrupts are still disabled: what woke the MCU is still pending */
    bool any = false;
    for (uint32_t irq = 0; irq < SLEEP_IRQS; irq++) {
        if (NVIC->ISPR[irq / 32] & NVIC->ISER[irq / 32] & (1UL << (irq % 32))) {
            s_slp.woke_irq[irq]++;
            any = true;
        }
    }
    if (SCB->ICSR & SCB_ICSR_PENDSTSET_Msk) {
        s_slp.woke_systick++;
        any = true;
    }
    if (!any) {
        s_slp.woke_none++;
    }
}

/* the shell's printf takes only a few arguments per call */
static void sleep_stats_print(cb_shell_out_t log_out) {
    uint32_t mask = 0;
    uint32_t ms = (xTaskGetTickCount() - s_slp.since) * portTICK_PERIOD_MS;

    hosal_get_lpm_ioctrl(HOSAL_LPM_GET_MASK, &mask);
    log_out("sleep over %lu ms, idle asked %lu\r\n", (unsigned long)ms,
            (unsigned long)s_slp.idle);
    log_out("  refused: detached %lu, cli %lu\r\n",
            (unsigned long)s_slp.detached, (unsigned long)s_slp.cli);
    log_out("  refused: adc %lu, other %lu\r\n", (unsigned long)s_slp.adc,
            (unsigned long)s_slp.other);
    log_out("  entered %lu, shallow %lu\r\n", (unsigned long)s_slp.entered,
            (unsigned long)s_slp.shallow);
    log_out("  planned %lu ms, asleep %lu ms\r\n",
            (unsigned long)s_slp.planned_ms, (unsigned long)s_slp.asleep_ms);
    log_out("  woke by: systick %lu, nothing pending %lu\r\n",
            (unsigned long)s_slp.woke_systick, (unsigned long)s_slp.woke_none);
    for (uint32_t irq = 0; irq < SLEEP_IRQS; irq++) {
        if (s_slp.woke_irq[irq]) {
            log_out("  woke by: IRQ %lu x %lu\r\n", (unsigned long)irq,
                    (unsigned long)s_slp.woke_irq[irq]);
        }
    }
    log_out("  mask now 0x%lx\r\n", (unsigned long)mask);
    {
        static const char* const names[MASK_BITS] = {
            "hci", "host", "ble", "adc", "detached", "cli", "alarm", "bit7"};
        uint32_t now = diag_now();

        for (uint32_t b = 0; b < MASK_BITS; b++) {
            uint32_t held = s_mask.held_us[b];

            if (mask & (1UL << b)) {
                held += now - s_mask.since[b]; /* still held */
            }
            if (s_mask.sets[b] == 0 && !(mask & (1UL << b))) {
                continue;
            }
            log_out("  mask %s: set %lu, refused idle %lu", names[b],
                    (unsigned long)s_mask.sets[b], (unsigned long)s_mask.refused[b]);
            log_out(", held %lu us, max %lu us\r\n", (unsigned long)held,
                    (unsigned long)s_mask.max_us[b]);
        }
    }
    {
        uint32_t target = RCO32K_CAL->cal32k_cfg0.bit.cfg_cal32k_target;
        rco32k_result0_t res = {.reg = RCO32K_CAL->cal32k_result0.reg};

        /* the shell passes at most 3 arguments through */
        log_out("  rco32k target %lu, now %lu (valid %u)", (unsigned long)target,
                (unsigned long)res.bit.est_32k_result, (unsigned)res.bit.est_32k_result_valid);
        log_out(" lock %u busy %u timeout %u\r\n", (unsigned)res.bit.cal32k_lock,
                (unsigned)res.bit.cal32k_busy, (unsigned)res.bit.cal32k_timeout);
        log_out("  rco32k after wake: n %lu, invalid %lu, unlocked %lu\r\n", (unsigned long)s_slp.rco_n,
                (unsigned long)s_slp.rco_invalid, (unsigned long)s_slp.rco_unlocked);
        if (s_slp.rco_n) {
            log_out("  rco32k est last %lu min %lu", (unsigned long)s_slp.rco_last,
                    (unsigned long)s_slp.rco_min);
            log_out(" max %lu avg-target %ld\r\n", (unsigned long)s_slp.rco_max,
                    (long)(s_slp.rco_dsum / (int32_t)s_slp.rco_n));
            log_out("  rco32k ppm (+ = RC fast): last %ld, min %ld", (long)rco_ppm(s_slp.rco_last, target),
                    (long)rco_ppm(s_slp.rco_max, target));
            log_out(", max %ld\r\n", (long)rco_ppm(s_slp.rco_min, target));
            log_out("  rco32k trim fine %u..%u coarse %u\r\n", (unsigned)s_slp.rco_fine_min,
                    (unsigned)s_slp.rco_fine_max, (unsigned)s_slp.rco_coarse);
        }
    }
}

static void sleep_stats_clear(void) {
    uint32_t mask = mask_get();
    uint32_t now = diag_now();

    memset(&s_slp, 0, sizeof(s_slp));
    s_slp.since = xTaskGetTickCount();
    memset(&s_mask, 0, sizeof(s_mask));
    for (uint32_t b = 0; b < MASK_BITS; b++) {
        if (mask & (1UL << b)) {
            s_mask.since[b] = now;
        }
    }
}
#else
static void rco_window(csl_window_t* w) {
    (void)w;
}
#endif /* CONFIG_HOSAL_SOC_IDLE_SLEEP */

/* one row per window: the RC readings and the frame offset next to each other.
 * The shell's printf takes only a few arguments per call. */
static void rco_print(const csl_window_t* w, uint32_t n, cb_shell_out_t log_out) {
    log_out("rco: at seq rx est avg n open fine slept_ms. est: RCO32K estimate\r\n"
            "right after the last wake-up; avg/n: over the wake-ups since the\r\n"
            "previous window; open: when the window opened; rx: frame start after\r\n"
            "the agreed time (us); '-' = none\r\n");
    for (uint32_t i = 0; i < n; i++, w++) {
        log_out("rco %lu", (unsigned long)w->sample);
        if (w->rx_len) {
            log_out(" %u %ld", (unsigned)w->rx_seq, (long)(int32_t)(w->rx_start - w->sample));
        } else {
            log_out(" - -");
        }
        log_out(" %lu %lu %u", (unsigned long)w->rco_est,
                (unsigned long)(w->rco_n ? w->rco_sum / w->rco_n : 0), (unsigned)w->rco_n);
        log_out(" %lu %u %lu\r\n", (unsigned long)w->rco_open, (unsigned)w->rco_fine,
                (unsigned long)w->slept_ms);
    }
    log_out("rco end\r\n");
}

/* one row per window, us from the agreed time (negative = before it) */
static void wake_print(const csl_window_t* w, uint32_t n,
                       cb_shell_out_t log_out) {
    int32_t sum[5] = {0};
    uint32_t cnt[5] = {0};

    log_out("us from the agreed time. wake: idle task back from low power. alarm: OT\r\n"
            "alarm handled. open/ready: receive command start/return (the\r\n"
            "receiver is on 1000-2400 us after ready). close: sleep command.\r\n"
            "sleep: idle task tries to sleep again. '-' = did not sleep\r\n"
            "asked: the time the alarm was set for. late: alarm handled minus\r\n"
            "asked. arms: SLOWTIMER1 armings for it. aw: last arming stayed awake\r\n");
    log_out("   wake  asked  alarm   late arms aw   open  ready");
    log_out("  close  sleep\r\n");
    for (uint32_t i = 0; i < n; i++, w++) {
        int32_t open = (int32_t)(w->open - w->sample);
        int32_t ready = open + (int32_t)w->open_cmd;
        int32_t close = (int32_t)(w->close - w->sample);

        if (w->has_wake) {
            log_out("%7ld", (long)(int32_t)(w->wake - w->sample));
        } else {
            log_out("      -");
        }
        if (w->has_alarm) {
            log_out("%7ld", (long)(int32_t)(w->alarm_target - w->sample));
            log_out("%7ld", (long)(int32_t)(w->alarm - w->sample));
            log_out("%7ld %4u %2u", (long)(int32_t)(w->alarm - w->alarm_target),
                    (unsigned)w->alarm_arms, (unsigned)w->alarm_awake);
        } else {
            log_out("      -      -      -    -  -");
        }
        log_out("%7ld%7ld%7ld", (long)open, (long)ready, (long)close);
        if (w->to_sleep != UINT32_MAX) {
            log_out("%7ld\r\n", (long)(close + (int32_t)w->to_sleep));
        } else {
            log_out("      -\r\n");
        }
        if (w->has_wake && w->has_alarm) {
            sum[0] += (int32_t)(w->alarm - w->wake);
            cnt[0]++;
        }
        if (w->has_alarm) {
            sum[1] += (int32_t)(w->open - w->alarm);
            cnt[1]++;
        }
        sum[2] += (int32_t)w->open_cmd;
        cnt[2]++;
        sum[3] += close - ready;
        cnt[3]++;
        if (w->to_sleep != UINT32_MAX) {
            sum[4] += (int32_t)w->to_sleep;
            cnt[4]++;
        }
    }
    static const char* const name[5] = {"wake -> alarm", "alarm -> open",
                                        "open -> ready", "ready -> close",
                                        "close -> sleep"};
    log_out("averages (us):\r\n");
    for (int k = 0; k < 5; k++) {
        if (cnt[k]) {
            log_out("  %s %ld (%lu windows)\r\n", name[k],
                    (long)(sum[k] / (int32_t)cnt[k]), (unsigned long)cnt[k]);
        }
    }
}

/* one row per window: what the radio did */
static void rf_print(const csl_window_t* w, uint32_t n, cb_shell_out_t log_out) {
    static const char pwr_ch[4] = {'t', 'D', 'S', 'N'};

    log_out("on/off: hosal_rf status of auto state on (receive) / off (sleep),\r\n"
            "0 = ok, '-' = not sent. pwr: RF power state at open, after the\r\n"
            "receive call, at close (N normal, S sleep, D deep sleep, t moving).\r\n"
            "ev: rx events from the radio in the window (crc: with a CRC error,\r\n"
            "dropped before OpenThread). rssi: -dBm of the last. cmds: other RF\r\n"
            "commands while open (last: its hosal_rf_ioctl_t number)\r\n");
    log_out("          at  seq  on off pwr  ev crc rssi cmds last\r\n");
    for (uint32_t i = 0; i < n; i++, w++) {
        if (w->timed) {
            continue;
        }
        log_out("%12lu ", (unsigned long)w->sample);
        if (w->rx_len) {
            log_out("%4u", (unsigned)w->rx_seq);
        } else {
            log_out("   -");
        }
        if (w->on_ret != 0xFF) {
            log_out("%4u", (unsigned)w->on_ret);
        } else {
            log_out("   -");
        }
        if (w->off_ret != 0xFF) {
            log_out("%4u", (unsigned)w->off_ret);
        } else {
            log_out("   -");
        }
        log_out("  %c%c%c", pwr_ch[w->pwr_open & 3], pwr_ch[w->pwr_ready & 3],
                pwr_ch[w->pwr_close & 3]);
        log_out("%4u%4u", (unsigned)w->ev, (unsigned)w->ev_crc);
        if (w->ev) {
            log_out("%5u", (unsigned)w->ev_rssi);
        } else {
            log_out("    -");
        }
        log_out("%5u", (unsigned)w->rf_cmds);
        if (w->rf_cmds) {
            log_out("%5u\r\n", (unsigned)w->rf_last);
        } else {
            log_out("    -\r\n");
        }
    }
    log_out("rx events %lu, CRC error %lu", (unsigned long)s_ev_total,
            (unsigned long)s_ev_crc_total);
    log_out(", outside windows %lu\r\n", (unsigned long)s_ev_outside);
}

#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
extern uint32_t otPortRxAtSent, otPortRxAtLate, otPortRxAtRebook;
static uint32_t s_rxat_base[3];
#endif

static int cli_cmd_csltime(int argc, char** argv, cb_shell_out_t log_out,
                           void* extra) {
    static csl_window_t snap[CSL_TIME_RECORDS];
    uint32_t total, total_rx, n;
    int32_t listen_sum = 0;

    if (argc > 1 && strcmp(argv[1], "clear") == 0) {
        taskENTER_CRITICAL();
        s_total = 0;
        s_total_rx = 0;
        s_last_idx = -1;
        s_ev_total = 0;
        s_ev_crc_total = 0;
        s_ev_outside = 0;
        memset(&s_clk, 0, sizeof(s_clk));
#ifdef CONFIG_HOSAL_SOC_IDLE_SLEEP
        sleep_stats_clear();
#endif
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
        s_rxat_base[0] = otPortRxAtSent;
        s_rxat_base[1] = otPortRxAtLate;
        s_rxat_base[2] = otPortRxAtRebook;
#endif
        {
            uint32_t a, b;
            int32_t  c, d, e, f, g;
            ot_alarmWakeErr(0, 1, &a, &b, &c, &d, &e, &f, &g);
            ot_alarmWakeErr(1, 1, &a, &b, &c, &d, &e, &f, &g);
        }
        taskEXIT_CRITICAL();
        log_out("csltime cleared\r\n");
        return 0;
    }

    taskENTER_CRITICAL();
    total = s_total;
    total_rx = s_total_rx;
    n = total < CSL_TIME_RECORDS ? total : CSL_TIME_RECORDS;
    for (uint32_t i = 0; i < n; i++) {
        snap[i] = s_ring[(total - n + i) % CSL_TIME_RECORDS];
    }
    taskEXIT_CRITICAL();

    if (argc > 1 && strcmp(argv[1], "rtcppm") == 0) {
        /* radio clock drift compensation, in ppm, + = the radio clock is fast */
        if (argc > 2) {
            otPortRtcPpbSet((int32_t)(strtol(argv[2], NULL, 10) * 1000L));
        }
        log_out("rtcppm %ld", (long)(otPortRtcPpbGet() / 1000));
        log_out(" (radio clock correction, ppb %ld)\r\n", (long)otPortRtcPpbGet());
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "wake") == 0) {
        wake_print(snap, n, log_out);
        return 0;
    }
#ifdef CONFIG_HOSAL_SOC_IDLE_SLEEP
    if (argc > 1 && strcmp(argv[1], "nosleep") == 0) {
        if (argc > 2) {
            s_nosleep = strtol(argv[2], NULL, 10) != 0;
        }
        log_out("nosleep %u (1: the MCU never enters low power)\r\n", (unsigned)s_nosleep);
        return 0;
    }
#endif
    if (argc > 1 && strcmp(argv[1], "rf") == 0) {
        rf_print(snap, n, log_out);
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "rco") == 0) {
        rco_print(snap, n, log_out);
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "tx") == 0) {
        txt_print(log_out);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "closerssi") == 0) {
        if (argc > 2 && strcmp(argv[2], "clear") == 0) {
            taskENTER_CRITICAL();
            s_cr_logn = s_cr_n = s_cr_us_sum = s_cr_us_max = s_cr_fail = 0;
            memset(s_cr_hist, 0, sizeof(s_cr_hist));
            s_cr_last = -1;
            taskEXIT_CRITICAL();
        } else if (argc > 2 && (argv[2][0] == '0' || argv[2][0] == '1')) {
            /* not for "log": it used to switch the reads off (2026-12-20) */
            txt_start_counter();
            s_cr_on = argv[2][0] == '1';
        }
        /* the shell's printf takes only a few arguments per call */
        log_out("closerssi %u: reads %lu, failed %lu", (unsigned)s_cr_on, (unsigned long)s_cr_n,
                (unsigned long)s_cr_fail);
        log_out(", took avg %lu max %lu us\r\n", (unsigned long)(s_cr_n ? s_cr_us_sum / s_cr_n : 0),
                (unsigned long)s_cr_us_max);
        log_out("hist (-dBm, steps of 10 from 0, last = 120+):");
        for (uint32_t i = 0; i < 13; i++) {
            log_out(" %lu", (unsigned long)s_cr_hist[i]);
        }
        log_out("\r\n");
        if (argc > 2 && strcmp(argv[2], "log") == 0) {
            uint32_t n = s_cr_logn < CR_LOG_N ? s_cr_logn : CR_LOG_N;

            log_out("cr: at rssi us close | frame: len seq rx late. rssi: -dBm read before the\r\n"
                    "close (254 = weaker than %u, 255 = failed); us: time of the read; close,\r\n"
                    "rx: us after the agreed time; late 1 = the frame was reported after the\r\n", (unsigned)CR_STRONG);
            log_out("close; len 0 = no frame in that window\r\n");
            for (uint32_t i = 0; i < n; i++) {
                const cr_rec_t* r = &s_cr_log[(s_cr_logn - n + i) % CR_LOG_N];

                log_out("cr %lu %u %u", (unsigned long)r->sample, (unsigned)r->rssi, (unsigned)r->us);
                log_out(" %ld %u %u", (long)r->close * 10, (unsigned)r->rx_len, (unsigned)r->seq);
                log_out(" %ld %u\r\n", (long)(r->rx_len ? r->rx : 0), (unsigned)r->late);
            }
            log_out("cr end\r\n");
        }
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "rfpoll") == 0) {
        /* "csltime rfpoll <ms> [gap_us]": read the radio clock in a loop for
         * <ms> with [gap_us] of CPU time between reads, and report the slow
         * reads. The CLI is blocked meanwhile. */
        uint32_t ms = argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 10) : 1000;
        uint32_t gap = argc > 3 ? (uint32_t)strtoul(argv[3], NULL, 10) : 0;
        uint32_t mhz = SystemCoreClock / 1000000UL;
        static struct {
            uint32_t at;
            uint16_t dur;
            int16_t skew;
            uint8_t pwr;
        } slow[24];
        uint32_t n = 0, nslow = 0, dmin = UINT32_MAX, dmax = 0, fast_max = 0;
        uint32_t prev_clk = 0, prev_cyc = 0;

        if (ms > 10000) {
            ms = 10000;
        }
        if (mhz == 0) {
            mhz = 1;
        }
        txt_start_counter();
        uint32_t c0 = txt_cyc();

        while ((txt_cyc() - c0) / mhz < ms * 1000UL) {
            uint8_t pwr = (uint8_t)((COMM_SUBSYSTEM_AHB->COMM_SUBSYSTEM_INFO & 0x6) >> 1);
            uint32_t clk = 0;
            uint32_t a = txt_cyc();

            __real_hosal_rf_ioctl(HOSAL_RF_IOCTL_15P4_RTC_TIME_GET, &clk);
            uint32_t e = txt_cyc();
            uint32_t d = (e - a) / mhz;

            n++;
            if (d >= 200) {
                if (nslow < 24) {
                    slow[nslow].at = (a - c0) / mhz;
                    slow[nslow].dur = d > 0xFFFF ? 0xFFFF : (uint16_t)d;
                    /* radio clock step since the previous read, minus the
                     * CPU time from that read's end to this read's end */
                    int32_t sk = (int32_t)(clk - prev_clk) - (int32_t)((e - prev_cyc) / mhz);

                    slow[nslow].skew = sk > 32767 ? 32767 : sk < -32768 ? -32768 : (int16_t)sk;
                    slow[nslow].pwr = pwr;
                }
                nslow++;
                if (d < dmin) {
                    dmin = d;
                }
                if (d > dmax) {
                    dmax = d;
                }
            } else if (d > fast_max) {
                fast_max = d;
            }
            prev_clk = clk;
            prev_cyc = e;
            if (gap) {
                uint32_t g = txt_cyc();

                while ((txt_cyc() - g) / mhz < gap) {
                }
            }
        }
        log_out("rfpoll %lu ms gap %lu us:", (unsigned long)ms, (unsigned long)gap);
        log_out(" reads %lu, slow %lu", (unsigned long)n, (unsigned long)nslow);
        log_out(" (%lu..%lu us)", (unsigned long)(nslow ? dmin : 0), (unsigned long)dmax);
        log_out(", longest fast %lu us\r\n", (unsigned long)fast_max);
        for (uint32_t i = 0; i < nslow && i < 24; i++) {
            log_out("slow at %lu dur %u", (unsigned long)slow[i].at, (unsigned)slow[i].dur);
            log_out(" clk-cpu %d pwr %u\r\n", (int)slow[i].skew, (unsigned)slow[i].pwr);
        }
        log_out("rfpoll end\r\n");
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "abs") == 0) {
        /* absolute radio-clock times (us), to line up with the PPK2 trace */
        log_out("abs: call open close sample flags\r\n");
        for (uint32_t i = 0; i < n; i++) {
            log_out("abs %lu %lu", (unsigned long)snap[i].issued,
                    (unsigned long)snap[i].open);
            log_out(" %lu %lu %s%s\r\n", (unsigned long)snap[i].close,
                    (unsigned long)snap[i].sample, snap[i].timed ? "T" : "-",
                    snap[i].tx ? "x" : "");
        }
        log_out("abs end\r\n");
        return 0;
    }

    log_out("us. lead: open command before the agreed time. cmd: time in that "
            "call\r\n(the receiver is on 1000-2400 us later). listen: open to "
            "close. rx: frame\r\nstart after the agreed time. left: listening "
            "time after the frame ended\r\n");
    log_out("call: when the receive command was sent. 'T' = timed by the "
            "radio\r\n(ReceiveAt: open/close are planned, not observed)\r\n");
    log_out("at: the agreed time on the child's radio clock (us, wraps at 2^32)."
            " seq: MAC\r\nsequence number of the frame received, to match "
            "the sniffer\r\n");
    log_out("  call   lead    cmd  listen      rx  len    left          at  seq\r\n");
    for (uint32_t i = 0; i < n; i++) {
        const csl_window_t* w = &snap[i];
        int32_t listen = (int32_t)(w->close - w->open);

        listen_sum += listen;
        log_out("%6ld ", (long)(int32_t)(w->sample - w->issued));
        log_out("%6ld %6lu %7ld", (long)(int32_t)(w->sample - w->open),
                (unsigned long)w->open_cmd, (long)listen);
        if (w->rx_len) {
            /* PHR and PSDU take 32 us per byte */
            uint32_t end = w->rx_start + ((uint32_t)w->rx_len + 1) * 32;

            log_out(" %7ld %4u %7ld", (long)(int32_t)(w->rx_start - w->sample),
                    w->rx_len, (long)(int32_t)(w->close - end));
            log_out(" %11lu %4u", (unsigned long)w->sample, w->rx_seq);
        } else {
            log_out("       -    -       -");
            log_out(" %11lu    -", (unsigned long)w->sample);
        }
        log_out("%s%s\r\n", w->tx ? "  tx" : "", w->timed ? "  T" : "");
    }
    log_out("windows %lu, with a frame %lu", (unsigned long)total,
            (unsigned long)total_rx);
    if (n) {
        log_out(", average listen %ld us (last %lu)", (long)(listen_sum / (int32_t)n),
                (unsigned long)n);
    }
    log_out("\r\n");
    {
        uint32_t hz_x10, fixed_us, samples;
        ot_alarmSlowTimerCal(&hz_x10, &fixed_us, &samples);
        if (samples) {
            /* the shell's printf takes only a few arguments per call */
            log_out("slowtimer: %lu.%lu Hz", (unsigned long)(hz_x10 / 10),
                    (unsigned long)(hz_x10 % 10));
            log_out(", fixed %lu us", (unsigned long)fixed_us);
            log_out(", samples %lu\r\n", (unsigned long)samples);
        } else {
            log_out("slowtimer: not calibrated yet (32000 Hz assumed)\r\n");
        }
    }
    for (int k = 0; k < 2; k++) {
        /* handled minus asked, waits asleep with the calibration in use */
        uint32_t wn, wlate;
        int32_t  wmin, wavg, wmax, pmin, pmax;
        ot_alarmWakeErr(k, 0, &wn, &wlate, &wmin, &wavg, &wmax, &pmin, &pmax);
        if (wn) {
            log_out("wake error %s: n %lu", k ? "waits >= 200 ms" : "waits < 200 ms",
                    (unsigned long)wn);
            log_out(", min %ld avg %ld max %ld us", (long)wmin, (long)wavg, (long)wmax);
            log_out(", later than asked %lu", (unsigned long)wlate);
            if (k) {
                log_out(", ppm %ld..%ld", (long)pmin, (long)pmax);
            }
            log_out("\r\n");
        }
    }
#if defined(OT_PORT_RECEIVE_TIMING) && (OT_PORT_RECEIVE_TIMING == 1)
    log_out("receive-at sent to radio %lu, late (< 2 ms before start) %lu",
            (unsigned long)(otPortRxAtSent - s_rxat_base[0]),
            (unsigned long)(otPortRxAtLate - s_rxat_base[1]));
    log_out(", rebooked after tx %lu\r\n",
            (unsigned long)(otPortRxAtRebook - s_rxat_base[2]));
#endif
#ifdef CONFIG_HOSAL_SOC_IDLE_SLEEP
    sleep_stats_print(log_out);
#endif
    clk_print(log_out);
    return 0;
}

const sh_cmd_t g_cli_cmd_csltime STATIC_CLI_CMD_ATTRIBUTE = {
    .pCmd_name = "csltime",
    .pDescription = "CSL receive window timing (csltime [clear|wake|rf|rco|tx|closerssi [0|1|clear|log]|rfpoll ms [gap]|abs|rtcppm [ppm]])",
    .cmd_exec = cli_cmd_csltime,
};
