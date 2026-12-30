/**
 * @file ot_alarm.c
 * @author Rex Huang (rex.huang@rafaelmicro.com)
 * @brief 
 * @version 0.1
 * @date 2023-07-25
 * 
 * @copyright Copyright (c) 2023
 * 
 */

// #include "openthread-system.h"
#include "ot_sed_cfg.h" /* first: the SSED / SED values, see that file */
#include <assert.h>
#include "openthread-core-config.h"
#include <openthread/config.h>
#include <openthread/link.h>
#include <openthread/platform/alarm-micro.h>
#include <openthread/platform/alarm-milli.h>
#include <openthread/platform/diag.h>
#include <openthread/platform/radio.h>
#include <openthread/thread.h>
#include <openthread_port.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
// #include "common/logging.hpp"

#include "code_utils.h"

#include "FreeRTOS.h"
#include "semphr.h"
#include "task.h"
#include "timers.h"

#include "lmac15p4.h"
#include "log.h"
#include "mcu.h"
#include "timer.h"
#include "sysctrl.h"
#if (CONFIG_HOSAL_SOC_IDLE_SLEEP == 1)
#include "hosal_lpm.h"
#endif

static TimerHandle_t otAlarm_timerHandle = NULL;
static uint32_t otAlarm_offset = 0xFFFFFFF;

#define OT_US_PER_MS            1000
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
#if defined(CONFIG_SOC_SERIES_RT58X)
    #define ALARM_MICRO_SEC_TO_TIMER_TICK(n)                                        \
        ((uint32_t)((((uint64_t)(n)) + 12ULL) / 25ULL))
#elif defined(CONFIG_SOC_SERIES_RT584)
    #define ALARM_MICRO_SEC_TO_TIMER_TICK(n)                                        \
        ((uint32_t)((((uint64_t)(n) * 4ULL) + 62ULL) / 125ULL))
#else
#error "ot_alarm.c: no microsecond timer for this chip series"
#endif
#define ALRAM_SLEEP_WAKE_UP_COST_MS   (3ul)
#endif

/* The microsecond alarm runs from the slow RC timer and fires late. Arm long
 * waits this much early; OpenThread re-arms for the rest. 0 = off. */
#ifndef OT_PORT_US_ALARM_EARLY_PERMILLE
#define OT_PORT_US_ALARM_EARLY_PERMILLE 0
#endif
#ifndef OT_PORT_US_ALARM_EARLY_FIXED_US
#define OT_PORT_US_ALARM_EARLY_FIXED_US 0
#endif
#define OT_PORT_US_ALARM_EARLY_MIN_US 2000

/* One wake-up instead of two (for receive-at, where the radio opens the CSL
 * window by itself and the MCU only has to be up a little before the time):
 * once the RC timer is calibrated, wake early by the measured wake error only
 * (ppm of the wait + a fixed part, see "wake error" in csltime) and wait the
 * rest awake, instead of an early wake-up, a re-arm and a second sleep.
 * Before the calibration is in use, the early margins above still apply. */
#ifndef OT_PORT_US_ALARM_ONE_WAKE
#define OT_PORT_US_ALARM_ONE_WAKE 0
#endif
#ifndef OT_PORT_US_ALARM_ONE_WAKE_PPM
#define OT_PORT_US_ALARM_ONE_WAKE_PPM 600
#endif
#ifndef OT_PORT_US_ALARM_ONE_WAKE_FIXED_US
#define OT_PORT_US_ALARM_ONE_WAKE_FIXED_US 2000
#endif

/* A microsecond alarm due within this many us keeps the MCU awake: sleeping
 * through a short wait costs more than staying awake. 0 = off. */
/* An alarm the MCU stays awake for is handled this much after its time
 * (interrupt, OT task; "csltime wake" late: 320-360 us, 2026-12-18): arm it
 * that much earlier. 0 = off. */
#ifndef OT_PORT_US_ALARM_AWAKE_LATE_US
#define OT_PORT_US_ALARM_AWAKE_LATE_US 0
#endif

#ifndef OT_PORT_US_ALARM_STAY_AWAKE_US
#define OT_PORT_US_ALARM_STAY_AWAKE_US 0
#endif
#if (CONFIG_HOSAL_SOC_IDLE_SLEEP == 1) && (OT_PORT_US_ALARM_STAY_AWAKE_US > 0)
#define OT_ALARM_SLEEP_MASK HOSAL_LOW_POWER_MASK_BIT_RVD6
static void ot_alarmStayAwake(bool awake) {
    hosal_lpm_ioctrl(awake ? HOSAL_LPM_MASK : HOSAL_LPM_UNMASK, OT_ALARM_SLEEP_MASK);
}
#else
#define ot_alarmStayAwake(awake) ((void)0)
#endif

/* SLOWTIMER1 self-calibration (RT584): the timer is not exactly 32 kHz, so
 * each alarm that fired is a sample, ticks loaded (x) against radio time
 * passed (y = L + x * slope). 0 = off (the fixed conversion). */
#ifndef OT_PORT_SLOWTIMER_SELF_CAL
#define OT_PORT_SLOWTIMER_SELF_CAL 0
#endif
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1) && (OT_PORT_SLOWTIMER_SELF_CAL == 1) && \
    defined(CONFIG_SOC_SERIES_RT584)
#define SLOWCAL 1
#define SLOWCAL_NOMINAL   31.25    /* us per tick at 32 kHz (the old 4/125) */
#define SLOWCAL_LIMIT     0.01     /* accepted range: nominal +-1 % */
#define SLOWCAL_OUTLIER   0.005    /* a sample further than 0.5 % is dropped */
#define SLOWCAL_MIN_US    200000UL /* shorter alarms are not samples */
#define SLOWCAL_APPLY_N   8        /* samples before the estimate is used */
#define SLOWCAL_ALPHA     (1.0 / 16)

static double   s_cal_slope = SLOWCAL_NOMINAL; /* us per tick */
static double   s_cal_fixed = 500;             /* L, us */
static double   s_cal_mx, s_cal_my, s_cal_mxx, s_cal_mxy;
static uint32_t s_cal_n;
static uint32_t s_arm_rtc, s_arm_ticks;
static bool     s_arm_valid;
static volatile bool s_cal_fired;

/* Wake-up error for "csltime": radio time when the alarm was handled minus
 * the time asked for (after the early margins), for waits spent asleep once
 * the calibration is in use. + = later than asked. [0] under SLOWCAL_MIN_US,
 * [1] from it up (those also in ppm of the wait). */
typedef struct {
    uint32_t n, late;
    int32_t  min_us, max_us, min_ppm, max_ppm;
    int64_t  sum_us;
} wake_err_t;
static wake_err_t s_werr[2];
static uint32_t   s_arm_req_us;
static bool       s_arm_sleeps;

/* sleeps: the alarm goes through idle sleep; only then is the fixed delay L
 * (it holds the wake-up) taken off. */
static uint32_t slowcal_ticks(uint32_t us, bool sleeps) {
    if (s_cal_n < SLOWCAL_APPLY_N) {
        return (uint32_t)((((uint64_t)us) * 4ULL + 62ULL) / 125ULL);
    }
    double t = ((double)us - (sleeps ? s_cal_fixed : 0.0)) / s_cal_slope + 0.5;
    return t < 1.0 ? 1U : (uint32_t)t;
}

/* called in the OT task when the microsecond alarm event is handled */
static void slowcal_sample(void) {
    if (!s_arm_valid || !s_cal_fired) {
        return;
    }
    s_arm_valid = false;
    s_cal_fired = false;

    double x = (double)s_arm_ticks;
    double y = (double)(uint32_t)(otPlatTimeGet() - s_arm_rtc);
    if (s_arm_sleeps && s_cal_n >= SLOWCAL_APPLY_N) {
        int32_t     err  = (int32_t)(y - (double)s_arm_req_us);
        bool        lng  = y >= SLOWCAL_MIN_US;
        wake_err_t *w    = &s_werr[lng ? 1 : 0];
        int32_t     ppm  = lng ? (int32_t)((double)err * 1e6 / y) : 0;
        if (w->n == 0 || err < w->min_us) w->min_us = err;
        if (w->n == 0 || err > w->max_us) w->max_us = err;
        if (w->n == 0 || ppm < w->min_ppm) w->min_ppm = ppm;
        if (w->n == 0 || ppm > w->max_ppm) w->max_ppm = ppm;
        w->sum_us += err;
        w->late += err > 0;
        w->n++;
    }
    if (x * SLOWCAL_NOMINAL < SLOWCAL_MIN_US) {
        return;
    }
    double r = (y - s_cal_fixed) / x;
    double tol = s_cal_n < SLOWCAL_APPLY_N ? SLOWCAL_LIMIT : SLOWCAL_OUTLIER;
    if (r < SLOWCAL_NOMINAL * (1 - SLOWCAL_LIMIT) || r > SLOWCAL_NOMINAL * (1 + SLOWCAL_LIMIT) ||
        (s_cal_n > 0 && (r - s_cal_slope > s_cal_slope * tol || s_cal_slope - r > s_cal_slope * tol))) {
        return;
    }
    double a = s_cal_n == 0 ? 1.0 : (s_cal_n < 16 ? 1.0 / (s_cal_n + 1) : SLOWCAL_ALPHA);
    s_cal_slope += a * (r - s_cal_slope);
    s_cal_mx  += a * (x - s_cal_mx);
    s_cal_my  += a * (y - s_cal_my);
    s_cal_mxx += a * (x * x - s_cal_mxx);
    s_cal_mxy += a * (x * y - s_cal_mxy);
    s_cal_n++;
    /* the fixed part only when the alarm lengths differ enough to tell it */
    double var = s_cal_mxx - s_cal_mx * s_cal_mx;
    if (s_cal_n >= SLOWCAL_APPLY_N && var > 0.04 * s_cal_mx * s_cal_mx) {
        double slope = (s_cal_mxy - s_cal_mx * s_cal_my) / var;
        double fixed = s_cal_my - slope * s_cal_mx;
        if (fixed > 0 && fixed < 5000) {
            s_cal_fixed = fixed;
        }
    }
}

/* for "csltime": timer clock in 0.1 Hz, fixed delay in us, samples taken */
void ot_alarmSlowTimerCal(uint32_t* hz_x10, uint32_t* fixed_us, uint32_t* samples) {
    *hz_x10 = (uint32_t)(1e7 / s_cal_slope + 0.5);
    *fixed_us = (uint32_t)(s_cal_fixed + 0.5);
    *samples = s_cal_n;
}

/* for "csltime": wake-up error, idx 0 = short waits, 1 = long; clear = 1 resets */
void ot_alarmWakeErr(int idx, int clear, uint32_t* n, uint32_t* late, int32_t* min_us,
                     int32_t* avg_us, int32_t* max_us, int32_t* min_ppm, int32_t* max_ppm) {
    wake_err_t* w = &s_werr[idx ? 1 : 0];
    *n = w->n;
    *late = w->late;
    *min_us = w->min_us;
    *max_us = w->max_us;
    *avg_us = w->n ? (int32_t)(w->sum_us / (int64_t)w->n) : 0;
    *min_ppm = w->min_ppm;
    *max_ppm = w->max_ppm;
    if (clear) {
        memset(w, 0, sizeof(*w));
    }
}
#endif

/*
 * Millisecond alarm of a sleeping device.
 *
 * OpenThread's millisecond alarm is a FreeRTOS timer, and ticks fall behind
 * while the MCU sleeps (the sleep is timed by the RC clock taken as 32 kHz,
 * and the wake-up is not counted), so a sleeping SED polled late. A long alarm
 * is armed for fewer ticks:  real time = ticks * (1 + rate) + fixed.  Both
 * are learnt: each alarm that was slept through is timed with the radio clock
 * when it is handled, aiming MSCOMP_AIM_US late. An alarm that comes early is
 * armed again by OpenThread.
 */
#ifndef OT_PORT_MS_ALARM_SLEEP_COMP
#define OT_PORT_MS_ALARM_SLEEP_COMP 0
#endif
#ifndef OT_PORT_CSL_CLOCK_TRACK
#define OT_PORT_CSL_CLOCK_TRACK 0
#endif
/* The length of every sleep is noted (vTaskStepTick hook, below) when csltrack
 * (SSED) or msalarm (SED) is built in, and only with idle sleep. */
#if ((OT_PORT_CSL_CLOCK_TRACK == 1) || (OT_PORT_MS_ALARM_SLEEP_COMP == 1)) && \
    (CONFIG_HOSAL_SOC_IDLE_SLEEP == 1)
#define OT_PORT_SLEEP_NOTE 1
#else
#define OT_PORT_SLEEP_NOTE 0
#endif
#if (OT_PORT_MS_ALARM_SLEEP_COMP == 1) && (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1) && \
    (OT_PORT_SLEEP_NOTE == 1)
#define MSCOMP 1
#define MSCOMP_MIN_MS      50U     /* shorter alarms are armed as before */
#define MSCOMP_AIM_US      500     /* where the alarm should land, after its time */
#define MSCOMP_FIXED_MAX   10000   /* us, limit of the learnt fixed part */
#define MSCOMP_RATE_MIN    (-10000) /* ppm, limits of the learnt rate */
#define MSCOMP_RATE_MAX    15000
#define MSCOMP_OUTLIER_US  20000   /* an error further off than this and than 2 % */
                                   /* of the wait is not a sample */
#define MSCOMP_SLEPT_PCT   80U     /* share of the wait asleep for a sample */

uint32_t otPortRtcSleepCount(void); /* below: sleeps so far */

static int32_t  s_ms_fixed_us;     /* learnt: time the wake-up adds */
static int32_t  s_ms_rate_ppm;     /* learnt: how much slower the ticks run asleep */
static uint32_t s_ms_samples, s_ms_early;
static int32_t  s_ms_last_err;
static uint64_t s_ms_arm_us, s_ms_due_us;
static uint32_t s_ms_arm_slept;
static volatile uint32_t s_ms_arm_seq, s_ms_fired_seq;
static uint32_t s_ms_arm_sleeps;
static bool     s_ms_arm_valid;
static bool     s_ms_on = true;    /* "msalarm on|off" */

/* ticks to arm for an alarm due_us from now (us on the radio clock) */
static uint32_t mscomp_ticks(uint32_t due_us) {
    int64_t t = (int64_t)due_us - s_ms_fixed_us;
    if (t < 1000) {
        return 1;
    }
    /* ticks (ms) = t / (1 + rate) / 1000 */
    uint32_t ticks = (uint32_t)(((uint64_t)t * 1000000ULL) / (uint64_t)(1000000L + s_ms_rate_ppm) /
                                OT_US_PER_MS);
    return ticks ? ticks : 1;
}

/* in the OT task, when the alarm's event is handled: how late was it */
static void mscomp_sample(void) {
    if (!s_ms_arm_valid || s_ms_fired_seq != s_ms_arm_seq) {
        return;
    }
    s_ms_arm_valid = false;
    uint64_t now = otPlatTimeGet();
    int64_t  err = (int64_t)(now - s_ms_due_us);
    uint32_t waited = (uint32_t)(now - s_ms_arm_us);
    uint32_t slept = otPortRtcSleepUs() - s_ms_arm_slept;

    if (err < 0) {
        s_ms_early++;
    }
    /* a sample is a wait spent asleep, in however many sleeps */
    int64_t limit = (int64_t)(waited / 50U);

    if (limit < MSCOMP_OUTLIER_US) {
        limit = MSCOMP_OUTLIER_US;
    }
    if (err > limit || err < -limit ||
        otPortRtcSleepCount() == s_ms_arm_sleeps ||
        (uint64_t)slept * 100U < (uint64_t)waited * MSCOMP_SLEPT_PCT) {
        return; /* stayed awake for (part of) it, or something else held it up */
    }
    s_ms_last_err = (int32_t)err;

    /* least-mean-squares step on (fixed, rate) with the wait in seconds as the
     * rate's weight: of the error e, the fixed part takes e / (1 + T^2) and the
     * rate e * T / (1 + T^2) ppm (us per second), times the gain */
    int64_t e = err - MSCOMP_AIM_US;
    int64_t x = waited / 1000U;                 /* wait, ms */
    int64_t norm = 1000000LL + x * x;           /* (1 + T^2) * 1e6 */
    int32_t gain = s_ms_samples < 8 ? 2 : 4;    /* 1/2 at first, then 1/4 */

    s_ms_fixed_us += (int32_t)(e * 1000000LL / norm / gain);
    s_ms_rate_ppm += (int32_t)(e * x * 1000LL / norm / gain);
    if (s_ms_fixed_us < 0) {
        s_ms_fixed_us = 0;
    } else if (s_ms_fixed_us > MSCOMP_FIXED_MAX) {
        s_ms_fixed_us = MSCOMP_FIXED_MAX;
    }
    if (s_ms_rate_ppm < MSCOMP_RATE_MIN) {
        s_ms_rate_ppm = MSCOMP_RATE_MIN;
    } else if (s_ms_rate_ppm > MSCOMP_RATE_MAX) {
        s_ms_rate_ppm = MSCOMP_RATE_MAX;
    }
    s_ms_samples++;
}
#endif

/*
 * Precise millisecond alarm (SED poll interval), 2026-12-25.
 *
 * The millisecond alarm is a FreeRTOS timer: it ends on a 1 ms tick, so a
 * data poll went out on time or one whole tick late (about 30 % of them).
 * With this on, the timer is armed MSP_EARLY_US before the alarm is due, and
 * when its event is handled the OT task waits the rest on the CPU cycle
 * counter, timed by the radio clock, so the alarm fires within a few tens of
 * microseconds. Costs up to MSP_EARLY_US (+ a tick) awake per alarm.
 * SED only: not used while CSL is on (SSED), where the wait could delay the
 * booking of a CSL window.
 */
#ifndef OT_PORT_MS_ALARM_PRECISE
#define OT_PORT_MS_ALARM_PRECISE 0
#endif
#if (OT_PORT_MS_ALARM_PRECISE == 1) && (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
#define MSP 1
#ifndef OT_PORT_MS_ALARM_PRECISE_EARLY_US
#define OT_PORT_MS_ALARM_PRECISE_EARLY_US 2000
#endif
#define MSP_EARLY_US    OT_PORT_MS_ALARM_PRECISE_EARLY_US
#define MSP_MAX_WAIT_US (MSP_EARLY_US + 3000) /* longer: OpenThread arms it again */

static uint64_t s_msp_due_us;               /* when the armed alarm is due */
static volatile uint32_t s_msp_seq, s_msp_fired_seq;
static bool     s_msp_valid;
static bool     s_msp_on = true;            /* "msalarm precise on|off" */
static uint32_t s_msp_waits, s_msp_late, s_msp_far;
static uint32_t s_msp_wait_max_us;
static int32_t  s_msp_late_max_us;

static void msp_wait_us(uint32_t us) {
#if defined(DCB)
    DCB->DEMCR |= DCB_DEMCR_TRCENA_Msk;
#else
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
#endif
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk; /* stops in low power: start again */
    uint32_t mhz = SystemCoreClock / 1000000UL;
    uint32_t c0 = DWT->CYCCNT;
    uint32_t cycles = us * (mhz ? mhz : 1);

    while ((uint32_t)(DWT->CYCCNT - c0) < cycles) {
    }
}

/* in the OT task, before the alarm is handed to OpenThread: wait until due */
static void msp_wait_due(void) {
    if (!s_msp_valid || s_msp_fired_seq != s_msp_seq) {
        return;
    }
    s_msp_valid = false;
    int64_t left = (int64_t)(s_msp_due_us - otPlatTimeGet());

    if (left <= 0) {
        s_msp_late++;
        if ((int32_t)-left > s_msp_late_max_us) {
            s_msp_late_max_us = (int32_t)-left;
        }
        return;
    }
    if (left > MSP_MAX_WAIT_US) {
        s_msp_far++; /* much too early: OpenThread arms it again */
        return;
    }
    msp_wait_us((uint32_t)left);
    s_msp_waits++;
    if ((uint32_t)left > s_msp_wait_max_us) {
        s_msp_wait_max_us = (uint32_t)left;
    }
}
#endif

static void otPlatALarm_msTimerCallback(TimerHandle_t xTimer) {
#ifdef MSCOMP
    s_ms_fired_seq = s_ms_arm_seq;
#endif
#ifdef MSP
    s_msp_fired_seq = s_msp_seq;
#endif
    OT_NOTIFY(OT_SYSTEM_EVENT_ALARM_MS_EXPIRED);
}


#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
static void otPlatALarm_usTimerCallback() {
    ot_alarmStayAwake(false);
#ifdef SLOWCAL
    s_cal_fired = true;
#endif
    OT_NOTIFY_ISR(OT_SYSTEM_EVENT_ALARM_US_EXPIRED);
}
#endif

#if defined(OT_PORT_RCO_TRACK_OFF) && (OT_PORT_RCO_TRACK_OFF == 1) && defined(CONFIG_SOC_SERIES_RT58X)
static void ot_rcoTrackOff(void);
#endif

void ot_alarmInit(void) {
#if defined(OT_PORT_RCO_TRACK_OFF) && (OT_PORT_RCO_TRACK_OFF == 1) && defined(CONFIG_SOC_SERIES_RT58X)
    ot_rcoTrackOff();
#endif
    otAlarm_timerHandle = xTimerCreate("ot_timer", 1, pdFALSE,
                                       (void*)otAlarm_timerHandle,
                                       otPlatALarm_msTimerCallback);
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
    timer_config_mode_t cfg;

    #if defined(CONFIG_SOC_SERIES_RT58X)
    timern_t* TIMER = TIMER3;
    NVIC_DisableIRQ((IRQn_Type)(Timer3_IRQn));
    NVIC_SetPriority((IRQn_Type)(Timer3_IRQn), 2);
    #elif defined(CONFIG_SOC_SERIES_RT584)
    slowtimern_t* TIMER = SLOWTIMER1;
    NVIC_DisableIRQ((IRQn_Type)(SlowTimer1_IRQn));
    NVIC_SetPriority((IRQn_Type)(SlowTimer1_IRQn), 2);
    enable_perclk(TIMER4_32K_CLK);
    #endif


    TIMER->load = 0;
    TIMER->clear = 1;
    TIMER->control.reg = 0;

    TIMER->control.bit.prescale = TIMER_PRESCALE_1;
    TIMER->control.bit.mode = TIMER_FREERUN_MODE;
    TIMER->control.bit.en = 0;

    #if defined(CONFIG_SOC_SERIES_RT58X)
    timer_callback_register(3, otPlatALarm_usTimerCallback);
    NVIC_EnableIRQ((IRQn_Type)Timer3_IRQn);
    #elif defined(CONFIG_SOC_SERIES_RT584)
    slowtimer_callback_register(1, otPlatALarm_usTimerCallback);
    NVIC_EnableIRQ((IRQn_Type)SlowTimer1_IRQn);
    #endif
#endif
}

#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1) && (OT_PORT_CSL_WINDOW_ADAPT == 1)
static otPortCslWindowMove_t s_win_move; /* the alarm set now was moved */
static uint32_t              s_win_at;   /* to this time */
static uint32_t              s_win_ot;   /* the time OpenThread asked for */
static bool usAlarmWindow(otInstance* aInstance);
#endif

void ot_alarmTask(ot_system_event_t sevent) {
    if (!(OT_SYSTEM_EVENT_ALARM_ALL_MASK & sevent)) {
        return;
    }
    if (OT_SYSTEM_EVENT_ALARM_MS_EXPIRED & sevent) {
#ifdef MSCOMP
        mscomp_sample();
#endif
#ifdef MSP
        msp_wait_due();
#endif
        otPlatAlarmMilliFired(otrGetInstance());
    }
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
    if (OT_SYSTEM_EVENT_ALARM_US_EXPIRED & sevent) {
#ifdef SLOWCAL
        slowcal_sample();
#endif
#if (OT_PORT_CSL_WINDOW_ADAPT == 1)
        if (!usAlarmWindow(otrGetInstance()))
#endif
        otPlatAlarmMicroFired(otrGetInstance());
    }
#endif
}

uint16_t otPlatTimeGetXtalAccuracy(void)
{
#ifdef OT_PORT_CSL_ACCURACY
    return OT_PORT_CSL_ACCURACY; /* the same clock as the CSL accuracy, ppm */
#else
    return 200;
#endif
}

void otPlatAlarmMilliStartAt(otInstance* aInstance, uint32_t aT0,
                             uint32_t aDt) {
    BaseType_t ret;
    uint32_t fireTime = aT0 + aDt;
    uint32_t now = otPlatAlarmMilliGetNow();
    uint32_t diff = now - fireTime;  
    bool isExpired = (diff & (1U << 31)) == 0; 

    if (!isExpired)
    {
        uint32_t remaining = fireTime - now;  
        uint32_t ticks = pdMS_TO_TICKS(remaining);
#ifdef MSP
        /* exact due time on the radio clock; the timer is armed MSP_EARLY_US
         * before it, and msp_wait_due() waits the rest */
        uint32_t msp_early_us = 0;
        bool msp_csl = false;

#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
        /* SED only: with CSL on (SSED) the wait could hold up the booking of
         * a CSL window, and the CSL windows do not use this alarm */
        msp_csl = aInstance != NULL && otLinkGetCslPeriod(aInstance) != 0;
#endif
        s_msp_valid = false;
        s_msp_seq++;
        if (s_msp_on && !msp_csl && remaining < 0x400000UL) {
            uint64_t now_us = otPlatTimeGet();
            uint32_t now_ms = (uint32_t)(now_us / OT_US_PER_MS);
            uint32_t left_ms = fireTime - now_ms;

            if (left_ms <= remaining + 1U) {
                uint32_t left_us = left_ms * OT_US_PER_MS - (uint32_t)(now_us % OT_US_PER_MS);

                if (left_us > MSP_EARLY_US + OT_US_PER_MS) {
                    msp_early_us = MSP_EARLY_US;
                    ticks = pdMS_TO_TICKS((left_us - MSP_EARLY_US) / OT_US_PER_MS);
                    if (ticks == 0) {
                        ticks = 1;
                    }
                }
                s_msp_due_us = now_us + left_us;
                s_msp_valid = true;
            }
        }
#endif
#ifdef MSCOMP
        s_ms_arm_valid = false;
        s_ms_arm_seq++;
        if (s_ms_on && remaining >= MSCOMP_MIN_MS && remaining < 0x400000UL) {
            /* due when the radio clock reaches fireTime, to the microsecond */
            uint64_t now_us = otPlatTimeGet();
            uint32_t now_ms = (uint32_t)(now_us / OT_US_PER_MS);
            uint32_t left_ms = fireTime - now_ms;

            if (left_ms >= MSCOMP_MIN_MS && left_ms <= remaining) {
                uint32_t due_us = left_ms * OT_US_PER_MS - (uint32_t)(now_us % OT_US_PER_MS);

#ifdef MSP
                due_us -= msp_early_us; /* land early; msp_wait_due() does the rest */
#endif
                ticks = pdMS_TO_TICKS(mscomp_ticks(due_us));
                s_ms_arm_us = now_us;
                s_ms_due_us = now_us + due_us;
                s_ms_arm_slept = otPortRtcSleepUs();
                s_ms_arm_sleeps = otPortRtcSleepCount();
                s_ms_arm_valid = true;
            }
        }
#endif
        ret = xTimerChangePeriod(otAlarm_timerHandle, ticks, 0);  
        configASSERT(ret == pdPASS);
    }
    else
    {
        OT_NOTIFY(OT_SYSTEM_EVENT_ALARM_MS_EXPIRED);
    }
}

void otPlatAlarmMilliStop(otInstance* aInstance) {
#ifdef MSCOMP
    s_ms_arm_valid = false; /* cancelled: not a sample */
#endif
#ifdef MSP
    s_msp_valid = false;
#endif
    if (otAlarm_timerHandle && xTimerIsTimerActive(otAlarm_timerHandle) == pdTRUE) {
        xTimerStop(otAlarm_timerHandle, 0);
    }
}

uint32_t otPlatAlarmMilliGetNow(void) {
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
    return (uint32_t)(otPlatTimeGet() / OT_US_PER_MS);  
#else
    return xTaskGetTickCount() * portTICK_RATE_MS;
#endif
}

/*
 * Radio clock drift compensation.
 *
 * Every radio time that reaches OpenThread is corrected here, and every time
 * given back to the radio is converted back:
 *
 *     corrected = anchor_cor + d - d * ppb / 1e9,  d = raw - anchor_raw
 *
 * ppb > 0: the radio clock is fast. 0 = off. The anchor follows "now" so d
 * stays small and 32-bit wraps cancel.
 */
#ifndef OT_PORT_RTC_PPB
#define OT_PORT_RTC_PPB 0
#endif
#define OT_PORT_RTC_REANCHOR_US 0x10000000UL /* ~4.5 min */

static volatile int32_t  sRtcPpb = OT_PORT_RTC_PPB;
static volatile uint32_t sRtcAnchorRaw;
static volatile uint32_t sRtcAnchorCor;

static inline int32_t otPortRtcScale(int32_t d, int32_t ppb) {
    return (int32_t)(((int64_t)d * ppb) / 1000000000LL);
}

uint32_t otPortRtcRawToCor(uint32_t raw) {
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    int32_t  ppb = sRtcPpb;
    int32_t  d   = (int32_t)(raw - sRtcAnchorRaw);
    uint32_t cor = sRtcAnchorCor + (uint32_t)d;
    __set_PRIMASK(primask);
    return ppb ? cor - (uint32_t)otPortRtcScale(d, ppb) : cor;
}

uint32_t otPortRtcCorToRaw(uint32_t cor) {
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    int32_t  ppb = sRtcPpb;
    int32_t  e   = (int32_t)(cor - sRtcAnchorCor);
    uint32_t raw = sRtcAnchorRaw + (uint32_t)e;
    __set_PRIMASK(primask);
    return ppb ? raw + (uint32_t)otPortRtcScale(e, ppb) : raw;
}

/* The radio clock now, raw (for times handed back to the radio) */
uint32_t otPortRtcRawNow(void) {
    uint32_t raw;
    lmac15p4_rtc_time_read(&raw);
    return raw;
}

int32_t otPortRtcPpbGet(void) {
    return sRtcPpb;
}

/* Time asleep has its own rate. After every sleep the anchor is moved by what
 * the sleep rate differs from sRtcPpb over the time asleep:
 *
 *     corrected -= asleep * (sleep ppb - ppb) / 1e9
 *
 * Called with interrupts off right after the wake-up, before any time is read,
 * so corrected time never steps back. */
/* Starting sleep rate (ppb, + = the radio clock runs fast while asleep).
 * csltrack (SSED) learns it from CSL frames; SED has nothing to learn from,
 * so it keeps this value (CMakeLists.txt, per chip family). */
#ifndef OT_PORT_RTC_SLEEP_PPB
#define OT_PORT_RTC_SLEEP_PPB 0
#endif
static volatile int32_t  sRtcSleepPpb = OT_PORT_RTC_SLEEP_PPB;
static volatile uint32_t sRtcSleepUs;
static volatile uint32_t sRtcSleepN; /* sleeps noted so far */

uint32_t otPortRtcSleepCount(void) {
    return sRtcSleepN;
}

int32_t otPortRtcSleepPpbGet(void) {
    return sRtcSleepPpb;
}

void otPortRtcSleepPpbSet(int32_t ppb) {
    sRtcSleepPpb = ppb;
}

uint32_t otPortRtcSleepUs(void) {
    return sRtcSleepUs;
}

void otPortRtcSleepNote(uint32_t us) {
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    int32_t diff = sRtcSleepPpb - sRtcPpb;

    sRtcSleepUs += us;
    sRtcSleepN++;
    if (diff != 0 && us < 0x7FFFFFFFUL) {
        sRtcAnchorCor -= (uint32_t)otPortRtcScale((int32_t)us, diff);
    }
    __set_PRIMASK(primask);
}

/* The tickless idle steps the tick count by the time it slept: the one place
 * that knows the sleep's length. Hooked with --wrap, which the build adds
 * exactly when OT_PORT_STEP_TICK_WRAP is 1 (ot_sed_cfg.h, CMakeLists.txt);
 * with neither csltrack nor msalarm built in, it only passes the call on. */
#if (OT_PORT_STEP_TICK_WRAP == 1)
void __real_vTaskStepTick(TickType_t xTicksToJump);

void __wrap_vTaskStepTick(TickType_t xTicksToJump) {
#if (OT_PORT_SLEEP_NOTE == 1)
    otPortRtcSleepNote((uint32_t)xTicksToJump * portTICK_PERIOD_MS * 1000UL);
#endif
    __real_vTaskStepTick(xTicksToJump);
}
#endif

/* Change the correction without a jump: re-anchor at "now" first. */
void otPortRtcPpbSet(int32_t ppb) {
    uint32_t raw = otPortRtcRawNow();
    uint32_t cor = otPortRtcRawToCor(raw);
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    sRtcAnchorRaw = raw;
    sRtcAnchorCor = cor;
    sRtcPpb = ppb;
    __set_PRIMASK(primask);
}

#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
inline uint32_t otPlatAlarmMicroGetNow(void) {
    uint32_t raw = otPortRtcRawNow();
    uint32_t cor = otPortRtcRawToCor(raw);

    if (sRtcPpb != 0) {
        uint32_t primask = __get_PRIMASK();
        __disable_irq();
        int32_t d = (int32_t)(raw - sRtcAnchorRaw);
        /* also when d is negative: the first anchor is (0, 0) and the radio
         * clock may already be past 2^31 at boot */
        if (d > (int32_t)OT_PORT_RTC_REANCHOR_US || d < -(int32_t)OT_PORT_RTC_REANCHOR_US) {
            sRtcAnchorRaw = raw; /* keep d far from the 32-bit wrap */
            sRtcAnchorCor = cor;
        }
        __set_PRIMASK(primask);
    }
    return cor;
}

/* debug record of the current microsecond alarm, see ot_alarmMicroDebug() */
static uint32_t s_dbg_target;
static uint8_t  s_dbg_arms;
static bool     s_dbg_awake;

void ot_alarmMicroDebug(uint32_t* target, uint8_t* arms, bool* last_awake) {
    *target = s_dbg_target;
    *arms = s_dbg_arms;
    *last_awake = s_dbg_awake;
}

#if (OT_PORT_CSL_WINDOW_ADAPT == 1)
/* the alarm as set, below; OpenThread's calls pass the CSL window first */
static void usAlarmStartAt(otInstance* aInstance, uint32_t aT0, uint32_t aDt) {
#else
void otPlatAlarmMicroStartAt(otInstance* aInstance, uint32_t aT0,
                             uint32_t aDt) {
#endif
    OT_UNUSED_VARIABLE(aInstance);
    #if defined(CONFIG_SOC_SERIES_RT58X)
    timern_t* TIMER = TIMER3;
    #elif defined(CONFIG_SOC_SERIES_RT584)
    slowtimern_t* TIMER = SLOWTIMER1;
    #endif
    uint32_t Curr_us = otPlatTimeGet();
    uint32_t fireTime = (aT0 + aDt);
    uint32_t diff = Curr_us - fireTime;  
    bool isExpired = (diff & (1U << 31)) == 0;

    if (fireTime != s_dbg_target) { /* a new alarm, not a re-arm of the same */
        s_dbg_target = fireTime;
        s_dbg_arms = 0;
        s_dbg_awake = false;
    }
    if (!isExpired) {
        uint32_t remaining = fireTime - Curr_us;
        bool stayAwake = (OT_PORT_US_ALARM_STAY_AWAKE_US > 0) &&
                         (remaining <= OT_PORT_US_ALARM_STAY_AWAKE_US);
        if (s_dbg_arms < 255) {
            s_dbg_arms++;
        }
        s_dbg_awake = stayAwake;
#if (OT_PORT_US_ALARM_AWAKE_LATE_US > 0)
        if (stayAwake) {
            if (remaining <= OT_PORT_US_ALARM_AWAKE_LATE_US) {
                /* closer than the handling delay: hand it to the OT task now;
                 * OpenThread re-arms it until the time has come (a short spin) */
                ot_alarmStayAwake(true);
                OT_NOTIFY(OT_SYSTEM_EVENT_ALARM_US_EXPIRED);
                return;
            }
            remaining -= OT_PORT_US_ALARM_AWAKE_LATE_US;
        }
#endif
        bool oneWake = false;
#if (OT_PORT_US_ALARM_ONE_WAKE == 1) && defined(SLOWCAL)
        /* the calibration already takes the wake-up delay off (slowcal_ticks) */
        if (!stayAwake && s_cal_n >= SLOWCAL_APPLY_N) {
            uint32_t early = (uint32_t)(((uint64_t)remaining * OT_PORT_US_ALARM_ONE_WAKE_PPM) / 1000000ULL) +
                             OT_PORT_US_ALARM_ONE_WAKE_FIXED_US;
            remaining = remaining > early ? remaining - early : 1;
            oneWake = true;
        }
#endif
        if (!oneWake) {
#if (OT_PORT_US_ALARM_EARLY_PERMILLE > 0)
            if (remaining > OT_PORT_US_ALARM_EARLY_MIN_US) {
                remaining -= remaining / 1000 * OT_PORT_US_ALARM_EARLY_PERMILLE +
                             OT_PORT_US_ALARM_EARLY_FIXED_US;
            }
#endif
#if (CONFIG_HOSAL_SOC_IDLE_SLEEP == 1)
            /* staying awake: no wake-up time to allow for */
            if (!stayAwake &&
                remaining > (ALRAM_SLEEP_WAKE_UP_COST_MS * OT_US_PER_MS)) {
                remaining -= (ALRAM_SLEEP_WAKE_UP_COST_MS * OT_US_PER_MS);
            }
#endif
        }
        ot_alarmStayAwake(stayAwake);
        {
#ifdef SLOWCAL
            s_arm_ticks = slowcal_ticks(remaining, !stayAwake);
            s_arm_req_us = remaining;
            s_arm_sleeps = !stayAwake;
            s_arm_rtc = Curr_us;
            s_arm_valid = true;
            s_cal_fired = false;
            TIMER->load = s_arm_ticks;
#else
            TIMER->load = ALARM_MICRO_SEC_TO_TIMER_TICK(remaining);
#endif

            TIMER->clear = 1;
            TIMER->control.bit.int_enable = 1;
            TIMER->control.bit.en = 1;
        }
    } else {
        OT_NOTIFY(OT_SYSTEM_EVENT_ALARM_US_EXPIRED);
    }
}

#if (OT_PORT_CSL_WINDOW_ADAPT == 1)
void otPlatAlarmMicroStartAt(otInstance* aInstance, uint32_t aT0, uint32_t aDt) {
    s_win_ot = aT0 + aDt;
    s_win_at = s_win_ot;
    s_win_move = otPortCslWindowAlarm((uint32_t)otPlatTimeGet(), &s_win_at);
    if (s_win_move == OT_PORT_CSL_WINDOW_NONE) {
        usAlarmStartAt(aInstance, aT0, aDt);
    } else {
        usAlarmStartAt(aInstance, s_win_at, 0);
    }
}

/* The alarm went off. true: it is not OpenThread's yet (early wake-up before a
 * moved time, or the earlier end of a window) and is set again. */
static bool usAlarmWindow(otInstance* aInstance) {
    otPortCslWindowMove_t move = s_win_move;

    if (move == OT_PORT_CSL_WINDOW_NONE) {
        return false;
    }
    if ((int32_t)(s_win_at - (uint32_t)otPlatTimeGet()) > 0) {
        usAlarmStartAt(aInstance, s_win_at, 0);
        return true;
    }
    s_win_move = OT_PORT_CSL_WINDOW_NONE;
    otPortCslWindowDone(move);
    if (move == OT_PORT_CSL_WINDOW_CLOSE) {
        usAlarmStartAt(aInstance, s_win_ot, 0); /* OpenThread's own end */
        return true;
    }
    return false;
}
#endif

void otPlatAlarmMicroStop(otInstance* aInstance) {
    OT_UNUSED_VARIABLE(aInstance);
#if (OT_PORT_CSL_WINDOW_ADAPT == 1)
    s_win_move = OT_PORT_CSL_WINDOW_NONE;
#endif
    #if defined(CONFIG_SOC_SERIES_RT58X)
    timern_t* TIMER = TIMER3;
    #elif defined(CONFIG_SOC_SERIES_RT584)
    slowtimern_t* TIMER = SLOWTIMER1;
    #endif
    TIMER->control.bit.en = 0;
    TIMER->control.bit.int_enable = 0;
    TIMER->clear = 1; /*clear interrupt*/
    ot_alarmStayAwake(false);
#ifdef SLOWCAL
    s_arm_valid = false; /* cancelled: not a sample */
#endif
}
#endif

uint64_t otPlatTimeGet(void) {
    static uint32_t timerWraps = 0U;
    static uint32_t prev32Time = 0U;
    uint32_t now32Time;
    uint64_t now64Time;
    enter_critical_section();
#if (OPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE == 1)
    now32Time = otPlatAlarmMicroGetNow();
#else
    now32Time = otPlatAlarmMilliGetNow();
#endif
    
    if (now32Time < prev32Time) {
        timerWraps += 1U;
    }
    prev32Time = now32Time;
    
    now64Time = ((uint64_t)timerWraps << 32) + now32Time;
    leave_critical_section();

    return now64Time;
}

#if defined(MSCOMP) && defined(CONFIG_BUILD_COMPONENT_CLI)
#include <string.h>
#include "cli.h"

/* "msalarm": rate and fixed are the learnt correction, last is how late the
 * last sampled alarm was handled, early counts alarms armed again. */
static int cli_cmd_msalarm(int argc, char** argv, cb_shell_out_t log_out, void* pExtra) {
    (void)pExtra;
    if (argc > 1 && (strcmp(argv[1], "on") == 0 || strcmp(argv[1], "off") == 0)) {
        s_ms_on = strcmp(argv[1], "on") == 0;
    }
    if (argc > 1 && strcmp(argv[1], "clear") == 0) {
        s_ms_fixed_us = s_ms_rate_ppm = 0;
        s_ms_samples = s_ms_early = 0;
        s_ms_last_err = 0;
#ifdef MSP
        s_msp_waits = s_msp_late = s_msp_far = 0;
        s_msp_wait_max_us = 0;
        s_msp_late_max_us = 0;
#endif
    }
#ifdef MSP
    if (argc > 2 && strcmp(argv[1], "precise") == 0) {
        s_msp_on = strcmp(argv[2], "on") == 0;
    }
#endif
    /* the shell passes at most 3 arguments through */
    log_out("ms alarm: %s, rate %ld ppm, fixed %ld us", s_ms_on ? "on" : "off",
            (long)s_ms_rate_ppm, (long)s_ms_fixed_us);
    log_out(", samples %lu, last %ld us, early %lu\r\n", (unsigned long)s_ms_samples,
            (long)s_ms_last_err, (unsigned long)s_ms_early);
#ifdef MSP
    log_out("precise: %s, waited %lu (max %lu us)", s_msp_on ? "on" : "off",
            (unsigned long)s_msp_waits, (unsigned long)s_msp_wait_max_us);
    log_out(", late %lu (max %ld us), too early %lu\r\n", (unsigned long)s_msp_late,
            (long)s_msp_late_max_us, (unsigned long)s_msp_far);
#endif
    return 0;
}

const sh_cmd_t g_cli_cmd_msalarm STATIC_CLI_CMD_ATTRIBUTE = {
    .pCmd_name    = "msalarm",
    .pDescription = "millisecond alarm sleep correction (msalarm [on|off|clear|precise on|off])",
    .cmd_exec     = cli_cmd_msalarm,
};
#endif

/* ---- RT58X: RCO tracking off (OT_PORT_RCO_TRACK_OFF, ot_sed_cfg.h) ----
 * The radio clock counts on the 40 kHz RCO while the chip sleeps, and the RCO
 * calibration (rco40k_analog_calibration, system_mcu.c) keeps trimming it while
 * the chip is awake, so every sleep may start from another trim. Freeze the
 * trim once the calibration has locked: the sleep rate stays one value. With
 * the diagnostics (OT_PORT_CSL_DIAG) "rcotrack [on|off]" shows the state and
 * switches the tracking at run time. */
#if defined(OT_PORT_RCO_TRACK_OFF) && (OT_PORT_RCO_TRACK_OFF == 1) && defined(CONFIG_SOC_SERIES_RT58X)
static uint32_t s_rco_lock_polls;  /* polls until the calibration was locked */
static bool     s_rco_locked;      /* it was locked when the tracking went off */

static void ot_rcoTrackOff(void) {
    for (s_rco_lock_polls = 0; s_rco_lock_polls < 2000000UL; s_rco_lock_polls++) {
        if (PMU->pmu_cal32k_result0.bit.cal32k_lock == 1) {
            break;
        }
    }
    s_rco_locked = (PMU->pmu_cal32k_result0.bit.cal32k_lock == 1);
    PMU->pmu_cal32k_cfg1.bit.cfg_cal32k_track_en = 0;
}

#if defined(CONFIG_BUILD_COMPONENT_CLI) && defined(OT_PORT_CSL_DIAG) && (OT_PORT_CSL_DIAG == 1)
#include "cli.h"

static int cli_cmd_rcotrack(int argc, char** argv, cb_shell_out_t log_out, void* pExtra) {
    (void)pExtra;
    if (argc > 1 && (strcmp(argv[1], "on") == 0 || strcmp(argv[1], "off") == 0)) {
        PMU->pmu_cal32k_cfg1.bit.cfg_cal32k_track_en = strcmp(argv[1], "on") == 0;
    }
    pmu_cal32k_r0_t r0 = PMU->pmu_cal32k_result0;
    /* the shell passes at most 3 arguments through */
    log_out("rco tracking %s, lock %u, at boot %u",
            PMU->pmu_cal32k_cfg1.bit.cfg_cal32k_track_en ? "on" : "off",
            (unsigned)r0.bit.cal32k_lock, (unsigned)s_rco_locked);
    log_out(" (%lu polls), est %lu valid %u", (unsigned long)s_rco_lock_polls,
            (unsigned long)r0.bit.est_32k_result, (unsigned)r0.bit.est_32k_result_valid);
    log_out(", calibration %s, 0x5C %08lx\r\n", PMU->pmu_cal32k_cfg0.bit.cfg_cal32k_en ? "on" : "off",
            (unsigned long)PMU->pmu_reserved5c);
    return 0;
}

const sh_cmd_t g_cli_cmd_rcotrack STATIC_CLI_CMD_ATTRIBUTE = {
    .pCmd_name    = "rcotrack",
    .pDescription = "RT58X RCO calibration tracking (rcotrack [on|off])",
    .cmd_exec     = cli_cmd_rcotrack,
};
#endif
#endif
