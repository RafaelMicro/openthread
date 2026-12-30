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
 * First by band, then by chip family (CONFIG_SOC_SERIES_*); each family has its
 * own values, measured on one board:
 *   Sub-GHz  RF1301: only CSL_RECEIVE_TIME_AHEAD so far
 *   2.4 GHz  RT58X  (RT582 / RT583)  Cortex-M3, measured on RT582
 *            RT584  (RT584H / RT584HA4 / RT584L / RT584LC4)  Cortex-M33,
 *                   measured on RT584L
 * Inside a family the values are grouped by what they were measured for:
 *   CSL child / CSL parent : every build
 *   sleep, shared          : the sleeping child, SSED or SED
 *   SSED                   : the sleeping child receiving in CSL windows
 *   SED                    : the sleeping child polling its parent
 *
 * Link options cannot be set here; the build adds them:
 *   -Wl,--wrap=vTaskStepTick  when idle sleep is on and SSED (csltrack) or SED
 *                             (msalarm) is: the port needs every sleep's length
 *                             (OT_PORT_STEP_TICK_WRAP below says when)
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

/* Sub-GHz: RF1301 */
#if defined(CONFIG_SOC_RF1301)
#define OT_PORT_CHIP_RF1301 1
#else
#define OT_PORT_CHIP_RF1301 0
#endif

/* 2.4 GHz, RT584 family */
#if defined(CONFIG_SOC_RT584H) || defined(CONFIG_SOC_RT584HA4) || \
    defined(CONFIG_SOC_RT584L) || defined(CONFIG_SOC_RT584LC4)
#define OT_PORT_CHIP_RT584 1
#else
#define OT_PORT_CHIP_RT584 0
#endif

/* 2.4 GHz, RT58X family */
#if defined(CONFIG_SOC_RT582) || defined(CONFIG_SOC_RT583)
#define OT_PORT_CHIP_RT58X 1
#else
#define OT_PORT_CHIP_RT58X 0
#endif

/* The build links with -Wl,--wrap=vTaskStepTick exactly when this is 1
 * (CMakeLists.txt has the same rule), so ot_alarm.c then defines the wrapper. */
#if defined(CONFIG_HOSAL_SOC_IDLE_SLEEP) && (CONFIG_HOSAL_SOC_IDLE_SLEEP == 1) && \
    OT_PORT_SLEEPY_CHILD && \
    (OT_PORT_SSED_TUNING || OT_PORT_SED_TUNING) && \
    (OT_PORT_CHIP_RT584 || OT_PORT_CHIP_RT58X)
#define OT_PORT_STEP_TICK_WRAP 1
#else
#define OT_PORT_STEP_TICK_WRAP 0
#endif

/* ========================================================================== */
/* Sub-GHz: RF1301                                                             */
/* ========================================================================== */
#if OT_PORT_CHIP_RF1301
/* not tuned for the sleepy child yet: only the first wake-up time */

#ifndef OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD
#define OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD 1200
#endif

/* ========================================================================== */
/* 2.4 GHz: one set of values per chip family                                  */
/* ========================================================================== */
#else /* 2.4 GHz */

/* -------------------------------------------------------------------------- */
/* 2.4 GHz, RT58X family (RT582 / RT583), measured on RT582                    */
/* -------------------------------------------------------------------------- */
#if OT_PORT_CHIP_RT58X

/* The RT58X family has its own values, measured on RT582 (Cortex-M3, RT569
 * radio, 40 kHz slow timer); they are not taken from RT584. A value is set
 * here once it is measured, with the date and what it was measured from.
 * Until then the port's built-in default applies (listed in each group), so
 * an empty group behaves as the unmodified port. SLOWCAL and ONE_WAKE are
 * written for the RT584 32 kHz timer and do nothing here. */

/* 2026-12-29, second try, the way RT584 was tuned: on RT584 the first wake-up
 * needed more than 1.2 ms to arm the window timer, and RT582 missed CSL frames
 * that reached the air (no duplicates at the child, so it was not listening).
 * Wake up as early as RT584 does; to check on RT582. */
#ifndef OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD
#define OPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD 3000
#endif

/* ---- CSL child, every build ----
 * not measured yet (port default): the CSL phase is right already (sniffer
 * offset 0.15-0.18 ms with the defaults):
 *   OT_PORT_CSL_PHASE_LATENCY_US 0, OT_PORT_CSL_PHASE_PER_BYTE_US 0,
 *   OT_PORT_CSL_MAX_FRAME_RETRIES, OT_PORT_CSL_UNCERTAINTY */

/* ---- CSL parent, every build: transmit call to on air, plus a part per byte ----
 * 2026-12-30: with the port defaults RT582 sent every CSL frame 2.0-2.4 ms late
 * to a Nordic child (sniffer; TC041, TC056, TC127, TC129), past the 1.4 ms the
 * child's window allows at 1 s. RT584's values for a start; to check on RT582.
 * The lead is also used by a sleepy child for CSL_IE_TIMED_TX below. */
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

/* ---- microsecond alarm, every build ----
 * not measured yet (port default): OT_PORT_US_ALARM_EARLY_FIXED_US 0 */

#if OT_PORT_SLEEPY_CHILD
/* ---- sleep, shared (SSED and SED) ---- */
/* 1 = stop the hardware tracking of the RCO once it has locked (ot_alarm.c).
 * The radio clock counts on the RCO asleep, and with the tracking on every
 * sleep starts from another trim. 2026-12-29, RT582 at 10 s: 95 % of the
 * errors within +-11.4 ms with it on, +-7.7 ms with it off. The trim then
 * stays as it was at boot: drift with temperature is not measured yet.
 * What is left is the RCO itself: the rate differs from one 10 s sleep to the
 * next by up to +-1000 ppm, and the MCU's sleep timer moves with the radio
 * clock (1.8 ms apart, both 5 ms off the parent). Stopping the calibration
 * altogether was tried the same day (TC121): no change, -6.4..+7.8 ms. */
#ifndef OT_PORT_RCO_TRACK_OFF
#define OT_PORT_RCO_TRACK_OFF 1
#endif
/* 2026-12-29, second try, as on RT584: keep receiving after a frame with
 * frame pending set (fragments), up to 300 ms, instead of sleeping between
 * them. RT582 TC118 (128 B, 2 fragments): the second fragment was missed in
 * 9 of 10 pings. */
#ifndef OPENTHREAD_CONFIG_MAC_STAY_AWAKE_BETWEEN_FRAGMENTS
#define OPENTHREAD_CONFIG_MAC_STAY_AWAKE_BETWEEN_FRAGMENTS 1
#endif
/* 2026-12-29, RT582 baseline: polls of 1 s came 7-31 ms late (median +8.5 ms,
 * about 0.85 %) and CSL frames were missed at 1 s and 10 s: wake 1 % early
 * and wait the rest awake. First try, to check with the next round. */
#ifndef OT_PORT_US_ALARM_EARLY_PERMILLE
#define OT_PORT_US_ALARM_EARLY_PERMILLE 10
#endif
#ifndef OT_PORT_US_ALARM_STAY_AWAKE_US
#define OT_PORT_US_ALARM_STAY_AWAKE_US 8000
#endif
/* 2026-12-29, the same mechanisms as RT584 (values RT584's until measured on
 * RT582): an alarm the MCU stays awake for is armed this much early */
#ifndef OT_PORT_US_ALARM_AWAKE_LATE_US
#define OT_PORT_US_ALARM_AWAKE_LATE_US 350
#endif
/* not measured yet (port default): OT_PORT_RTC_PPB 0. RT584 only (its 32 kHz
 * SLOWTIMER1): OT_PORT_SLOWTIMER_SELF_CAL, OT_PORT_US_ALARM_ONE_WAKE */

#if OT_PORT_SSED_TUNING
/* ---- SSED: CSL receiver ---- */
/* 2026-12-29, RT582 baseline: with the window opened 192 us ahead, frames on
 * air were missed at 1 s too (TC118 first-tx 11/20). First try: open it 2 ms
 * ahead, and learn the radio clock from the CSL frames ("csltrack"). */
/* second try, as on RT584: open it 3.2 ms ahead, report 250 ppm so the
 * parent's window allows for the sleep clock, and retry in software so each
 * retry carries a fresh CSL phase. */
/* 2026-12-29, TC121 (10 s, "csltime"): the receiver is really on only about
 * 3.5-5 ms before the agreed time (wake-up and a 2 ms receive command come off
 * the 8 ms lead), frames came -4.8..+4.4 ms from it: 2 ms more. */
/* With OT_PORT_CSL_WINDOW_ADAPT (below) this and AFTER are only the outer limit:
 * wide enough for the longest gap, the port makes the window shorter. */
#ifndef OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD
#define OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD 14000
#endif
/* The window by the time since the last sync. 2026-12-29, RT582, 100 ms - 10 s,
 * 89 frames, largest error by that time: 0.8 ms up to 1.6 s, 2.2 up to 4.5 s,
 * 3.3 up to 7 s, 9.7 up to 12 s, 7.5 from 17 s. Later the same day, with 2 ms +
 * 1 ms per second and at most 12 ms: 248 of 250 frames on the first send, but
 * -14.0 ms once at 10 s. Now 1.3 ms per second, at most 15 ms. OPEN: receive command to receiver on
 * (3-4.5 ms). CLOSE: for a frame just starting. */
#ifndef OT_PORT_CSL_WINDOW_ADAPT
#define OT_PORT_CSL_WINDOW_ADAPT 1
#endif
#ifndef OT_PORT_CSL_WINDOW_MIN_US
#define OT_PORT_CSL_WINDOW_MIN_US 2000
#endif
#ifndef OT_PORT_CSL_WINDOW_PPM
#define OT_PORT_CSL_WINDOW_PPM 1300
#endif
#ifndef OT_PORT_CSL_WINDOW_MAX_US
#define OT_PORT_CSL_WINDOW_MAX_US 15000
#endif
#ifndef OT_PORT_CSL_WINDOW_OPEN_US
#define OT_PORT_CSL_WINDOW_OPEN_US 4000
#endif
#ifndef OT_PORT_CSL_WINDOW_CLOSE_US
#define OT_PORT_CSL_WINDOW_CLOSE_US 1000
#endif
/* same run: the second fragment was missed after the first poll in the 7 pings
 * where the receiver had been turned off before the poll, and received in the
 * 3 where it had not. Keep it on meanwhile (ot_radio.c). */
#ifndef OT_PORT_RX_HOLD_PENDING_MS
#define OT_PORT_RX_HOLD_PENDING_MS 40
#endif
#ifndef OT_PORT_CSL_ACCURACY
#define OT_PORT_CSL_ACCURACY 250
#endif
#ifndef OT_PORT_CSL_SW_RETX
#define OT_PORT_CSL_SW_RETX 1
#endif
#ifndef OT_PORT_CSL_CLOCK_TRACK
#define OT_PORT_CSL_CLOCK_TRACK 1
#endif
/* 2026-12-29, third try: RT582 TC026 (10 s), sniffer and PPK2 lined up by the
 * child's ACKs: after some of the child's frames its RX opened 5-10 ms after
 * the time its CSL IE announced, in every later wake, so the parent's frames
 * came before the window until the child sent again. The phase is estimated
 * when the frame is handed over (now + latency); send those frames at a chosen
 * time instead and announce that time, as on RT584. Lead values are RT584's
 * for a start ("cslie log" shows how far off they are). */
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
/* Receive-at (the radio opens the CSL window by itself, as on RT584) stays off
 * on RT58X. Tried on RT582, 2026-12-29: single frames are received, but
 * the receiver is off after a data poll, so later fragments are lost (TC121,
 * 10 s: 0 of 3 pings, and 4 of 7 with the next window booked only when the
 * radio sleeps). The MCU opens the window. */
#ifndef OT_PORT_RECEIVE_TIMING
#define OT_PORT_RECEIVE_TIMING 0
#endif
/* outer limit, see OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD above */
#ifndef OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER
#define OPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER 11000
#endif
#endif

#if OT_PORT_SED_TUNING
/* ---- SED: data poll ---- */
/* 2026-12-29, RT582 baseline: polls of 1 s came median +8.5 ms late (min +7,
 * max +31). Learn that lateness per sleep ("msalarm") and fire on time to the
 * us. First try. */
#ifndef OT_PORT_MS_ALARM_SLEEP_COMP
#define OT_PORT_MS_ALARM_SLEEP_COMP 1
#endif
#ifndef OT_PORT_MS_ALARM_PRECISE
#define OT_PORT_MS_ALARM_PRECISE 1
#endif
/* not measured yet (port default): OT_PORT_RTC_SLEEP_PPB 0 */
#endif
#endif /* OT_PORT_SLEEPY_CHILD */

/* -------------------------------------------------------------------------- */
/* 2.4 GHz, RT584 family (RT584H / HA4 / L / LC4), measured on RT584L          */
/* -------------------------------------------------------------------------- */
#elif OT_PORT_CHIP_RT584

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

#endif /* 2.4 GHz chip family */

#endif /* band */

#endif /* OT_SED_CFG_H_ */
