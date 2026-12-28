/**
 * @file ot_sed_cfg.h
 * @brief CSL, SSED and SED tuning of the Rafael OpenThread port, by chip family.
 *
 * One place for the measured values, read by every build of this port:
 *   - the OpenThread core, as its platform config file
 *     (OPENTHREAD_PLATFORM_CORE_CONFIG_FILE), for the OPENTHREAD_CONFIG_* values;
 *   - the port sources (ot_alarm.c, ot_radio.c, ...), included first;
 *   - other build systems (Matter GN) the same way, so they get the same values.
 *
 * The build only sets the switches:
 *   OT_PORT_SLEEPY_CHILD  1: a child that sleeps (SSED and/or SED), 0: one that
 *                         does not (FTD, NCP), or a router / parent
 *   OT_PORT_SSED_TUNING   1: the SSED (CSL receiver) group below   } default 1
 *   OT_PORT_SED_TUNING    1: the SED (data poll) group below       } when sleepy
 * Every value is inside #ifndef: a project config or a -D given before this
 * file wins.
 *
 * Chip families (one board measured per family):
 *   RT582 / RT583                          Cortex-M3, not measured yet
 *   RT584H / RT584HA4 / RT584L / RT584LC4  2.4 GHz, measured on RT584L
 * RF1301 and the 915 MHz band get only CSL_RECEIVE_TIME_AHEAD. Inside a family
 * the values are grouped by what they were measured for:
 *   CSL child / CSL parent : every build
 *   sleep, shared          : the sleeping child, SSED or SED
 *   SSED                   : the sleeping child receiving in CSL windows
 *   SED                    : the sleeping child polling its parent
 *
 * Link options cannot be set here; the build adds them:
 *   -Wl,--wrap=vTaskStepTick  when idle sleep is on and SSED (csltrack) or SED
 *                             (msalarm) is: the port needs every sleep's length
 */
#ifndef OT_SED_CFG_H_
#define OT_SED_CFG_H_

#ifndef OT_PORT_SLEEPY_CHILD
#define OT_PORT_SLEEPY_CHILD 0
#endif
#if OT_PORT_SLEEPY_CHILD
#ifndef OT_PORT_SSED_TUNING
#define OT_PORT_SSED_TUNING 1
#endif
#ifndef OT_PORT_SED_TUNING
#define OT_PORT_SED_TUNING 1
#endif
#else
#undef OT_PORT_SSED_TUNING
#undef OT_PORT_SED_TUNING
#define OT_PORT_SSED_TUNING 0
#define OT_PORT_SED_TUNING 0
#endif

#if defined(CONFIG_RT584H) || defined(CONFIG_RT584HA4) || defined(CONFIG_RT584L) || \
    defined(CONFIG_RT584LC4)
#define OT_PORT_CHIP_RT584 1
#else
#define OT_PORT_CHIP_RT584 0
#endif

/* ========================================================================== */
/* RT582 / RT583                                                               */
/* ========================================================================== */
#if defined(CONFIG_RT582) || defined(CONFIG_RT583)

#ifndef OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD
#define OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD 320
#endif

/* Not tuned yet: every group below is empty, so the port's built-in defaults
 * apply. Filled in after measuring an RT582 or RT583 board, group by group,
 * the same way as RT584. */

/* ---- CSL child, every build ----
 * (none yet: OT_PORT_CSL_PHASE_LATENCY_US, OT_PORT_CSL_PHASE_PER_BYTE_US,
 *  OT_PORT_CSL_MAX_FRAME_RETRIES, OT_PORT_CSL_UNCERTAINTY) */

/* ---- CSL parent, every build ----
 * (none yet: OPENTHREAD_CONFIG_CSL_TRANSMIT_TIME_AHEAD,
 *  OPENTHREAD_CONFIG_MAC_CSL_REQUEST_AHEAD_US, OT_PORT_CSL_TX_LEAD_*) */

#if OT_PORT_SLEEPY_CHILD
/* ---- sleep, shared by SSED and SED ----
 * (none yet: OT_PORT_US_ALARM_STAY_AWAKE_US, OT_PORT_US_ALARM_AWAKE_LATE_US,
 *  OT_PORT_SLOWTIMER_SELF_CAL, OT_PORT_RTC_PPB) */

#if OT_PORT_SSED_TUNING
/* ---- SSED: CSL receiver ----
 * (none yet: OT_PORT_RECEIVE_TIMING, OPENTHREAD_CONFIG_MIN_RECEIVE_ON_*,
 *  OT_PORT_CSL_ACCURACY, OT_PORT_US_ALARM_ONE_WAKE*, OT_PORT_CSL_CLOCK_TRACK) */
#endif

#if OT_PORT_SED_TUNING
/* ---- SED: data poll ----
 * (none yet: OT_PORT_MS_ALARM_SLEEP_COMP, OT_PORT_MS_ALARM_PRECISE,
 *  OT_PORT_RTC_SLEEP_PPB) */
#endif
#endif /* OT_PORT_SLEEPY_CHILD */

/* ========================================================================== */
/* RT584 family, 2.4 GHz (measured on RT584L)                                  */
/* ========================================================================== */
#elif OT_PORT_CHIP_RT584 && !defined(CONFIG_OT_BAND_SUBG_915)

/* the first wake-up needs more than 1.2 ms to arm the window timer */
#ifndef OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD
#define OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD 3000
#endif

/* ---- CSL child, every build: CSL phase to on air, plus a part per byte ---- */
#ifndef OT_PORT_CSL_PHASE_LATENCY_US
#define OT_PORT_CSL_PHASE_LATENCY_US 1750
#endif
#ifndef OT_PORT_CSL_PHASE_PER_BYTE_US
#define OT_PORT_CSL_PHASE_PER_BYTE_US 7
#endif
#ifndef OT_PORT_CSL_MAX_FRAME_RETRIES
#define OT_PORT_CSL_MAX_FRAME_RETRIES 3
#endif
#ifndef OT_PORT_CSL_UNCERTAINTY
#define OT_PORT_CSL_UNCERTAINTY 100
#endif

/* ---- CSL parent, every build: transmit call to on air, plus a part per byte ---- */
#ifndef OPENTHREAD_CONFIG_CSL_TRANSMIT_TIME_AHEAD
#define OPENTHREAD_CONFIG_CSL_TRANSMIT_TIME_AHEAD 4000
#endif
#ifndef OPENTHREAD_CONFIG_MAC_CSL_REQUEST_AHEAD_US
#define OPENTHREAD_CONFIG_MAC_CSL_REQUEST_AHEAD_US 7000
#endif
#ifndef OT_PORT_CSL_TX_LEAD_BASE_US
#define OT_PORT_CSL_TX_LEAD_BASE_US 2210
#endif
#ifndef OT_PORT_CSL_TX_LEAD_PER_BYTE_US
#define OT_PORT_CSL_TX_LEAD_PER_BYTE_US 6
#endif
#ifndef OT_PORT_CSL_TX_MAX_CSMA_BACKOFFS
#define OT_PORT_CSL_TX_MAX_CSMA_BACKOFFS 1
#endif

/* ---- microsecond alarm, every build ---- */
#ifndef OT_PORT_US_ALARM_EARLY_FIXED_US
#define OT_PORT_US_ALARM_EARLY_FIXED_US 1000
#endif

#if OT_PORT_SLEEPY_CHILD
/* ---- sleep, shared (SSED and SED) ---- */
/* keep the radio receiving after a frame with frame pending set (fragments),
 * up to 300 ms, instead of sleeping between them; also stays awake between
 * the fragments it sends (fragment tests) */
#ifndef OPENTHREAD_CONFIG_MAC_STAY_AWAKE_BETWEEN_FRAGMENTS
#define OPENTHREAD_CONFIG_MAC_STAY_AWAKE_BETWEEN_FRAGMENTS 1
#endif
/* microsecond alarm: stay awake when due soon, wake early for the slow RC
 * timer, and measure that timer's real rate */
#ifndef OT_PORT_US_ALARM_STAY_AWAKE_US
#define OT_PORT_US_ALARM_STAY_AWAKE_US 8000
#endif
#ifndef OT_PORT_US_ALARM_AWAKE_LATE_US
#define OT_PORT_US_ALARM_AWAKE_LATE_US 350
#endif
#ifndef OT_PORT_US_ALARM_EARLY_PERMILLE
#define OT_PORT_US_ALARM_EARLY_PERMILLE 5
#endif
#ifndef OT_PORT_SLOWTIMER_SELF_CAL
#define OT_PORT_SLOWTIMER_SELF_CAL 1
#endif
/* radio clock: fixed correction (ppb) */
#ifndef OT_PORT_RTC_PPB
#define OT_PORT_RTC_PPB 0
#endif

#if OT_PORT_SSED_TUNING
/* ---- SSED: CSL receiver (CSL tests, directions A and C) ---- */
/* the radio opens the CSL window by itself (receive-at); 0 = the MCU opens
 * and closes it */
#ifndef OT_PORT_RECEIVE_TIMING
#define OT_PORT_RECEIVE_TIMING 1
#endif
/* book the window again right after each transmission (1 = only when the
 * radio is put to sleep) */
#ifndef OT_PORT_RX_AT_REBOOK_ON_SLEEP
#define OT_PORT_RX_AT_REBOOK_ON_SLEEP 0
#endif
/* window: opens this long before the sample time, closes at it */
#ifndef OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD
#define OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD 3200
#endif
#ifndef OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER
#define OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER 0
#endif
/* ppm, covers the drift of the sleep clock */
#ifndef OT_PORT_CSL_ACCURACY
#define OT_PORT_CSL_ACCURACY 250
#endif
/* retry in software, so each retry carries a fresh CSL phase */
#ifndef OT_PORT_CSL_SW_RETX
#define OT_PORT_CSL_SW_RETX 1
#endif
/* send the frames with a CSL IE at a chosen time: lead = send to on air,
 * margin = room for the work before it */
#ifndef OT_PORT_CSL_IE_TIMED_TX
#define OT_PORT_CSL_IE_TIMED_TX 1
#endif
#ifndef OT_PORT_CSL_IE_TX_OFFSET_US
#define OT_PORT_CSL_IE_TX_OFFSET_US 0
#endif
#ifndef OT_PORT_CSL_IE_TX_LEAD_US
#define OT_PORT_CSL_IE_TX_LEAD_US 520
#endif
#ifndef OT_PORT_CSL_IE_TX_MARGIN_US
#define OT_PORT_CSL_IE_TX_MARGIN_US 3000
#endif
/* once calibrated: wake once, 600 ppm + 3 ms early, and wait the rest awake
 * (receive-at needs no exact wake-up; 0 = wake twice) */
#ifndef OT_PORT_US_ALARM_ONE_WAKE
#define OT_PORT_US_ALARM_ONE_WAKE 1
#endif
#ifndef OT_PORT_US_ALARM_ONE_WAKE_PPM
#define OT_PORT_US_ALARM_ONE_WAKE_PPM 600
#endif
#ifndef OT_PORT_US_ALARM_ONE_WAKE_FIXED_US
#define OT_PORT_US_ALARM_ONE_WAKE_FIXED_US 3000
#endif
/* radio clock learnt from the frames received in CSL windows ("csltrack") */
#ifndef OT_PORT_CSL_CLOCK_TRACK
#define OT_PORT_CSL_CLOCK_TRACK 1
#endif
#endif /* OT_PORT_SSED_TUNING */

#if OT_PORT_SED_TUNING
/* ---- SED: data poll (SED poll tests, directions A, B and C) ---- */
/* millisecond alarm (poll interval): make up for the ticks lost asleep
 * ("msalarm") */
#ifndef OT_PORT_MS_ALARM_SLEEP_COMP
#define OT_PORT_MS_ALARM_SLEEP_COMP 1
#endif
/* fire it on time to the microsecond, not on a 1 ms tick: wake 2 ms early
 * and wait the rest on the cycle counter ("msalarm precise on|off") */
#ifndef OT_PORT_MS_ALARM_PRECISE
#define OT_PORT_MS_ALARM_PRECISE 1
#endif
/* radio clock rate while asleep, ppb (+ = fast): SED has no CSL frames to
 * learn it from. Measured on RT584L 2026-12-25: polls of 3-10 s came about
 * 120 ppm early. SSED's csltrack starts from it too. */
#ifndef OT_PORT_RTC_SLEEP_PPB
#define OT_PORT_RTC_SLEEP_PPB 120000
#endif
#endif /* OT_PORT_SED_TUNING */

#else /* !OT_PORT_SLEEPY_CHILD */
/* ---- CSL child that does not sleep (FTD, NCP) ---- */
#ifndef OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD
#define OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD 2600
#endif
#ifndef OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER
#define OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER 0
#endif
#ifndef OT_PORT_CSL_ACCURACY
#define OT_PORT_CSL_ACCURACY 50
#endif
#ifndef OT_PORT_US_ALARM_EARLY_PERMILLE
#define OT_PORT_US_ALARM_EARLY_PERMILLE 5
#endif
#endif /* OT_PORT_SLEEPY_CHILD */

/* ========================================================================== */
/* RT584 family on 915 MHz, RF1301                                             */
/* ========================================================================== */
#elif OT_PORT_CHIP_RT584 || defined(CONFIG_RF1301)

#ifndef OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD
#define OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD 1200
#endif

#endif /* chip family */

#endif /* OT_SED_CFG_H_ */
