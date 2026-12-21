message("\t+ thread")

set(CMAKE_BUILD_TYPE Debug)
set(OT_PLATFORM "external" CACHE STRING "")
option(OT_BUILD_EXECUTABLES "" OFF)
option(BUILD_TESTING "" OFF)

sdk_add_include_directories(
    ${CMAKE_CURRENT_LIST_DIR}/openthread/include/openthread
    ${CMAKE_CURRENT_LIST_DIR}/openthread/include/openthread/platform
    ${CMAKE_CURRENT_LIST_DIR}/openthread/src/core
    ${CMAKE_CURRENT_LIST_DIR}/openthread/src/core/config
    ${CMAKE_CURRENT_LIST_DIR}/openthread/src
    ${CMAKE_CURRENT_LIST_DIR}/openthread/src/include
    ${CMAKE_CURRENT_LIST_DIR}/openthread_port/include
    ${CMAKE_CURRENT_LIST_DIR}/openthread/examples/config/
)

set(OT_PACKAGE_NAME "OPENTHREAD" CACHE STRING "OpenThread Package Name")
set(OT_PACKAGE_VERSION "v2026.11.0" CACHE STRING "OpenThread Package Version")

# mebtls configuration
add_compile_options(
    -I${CMAKE_CURRENT_LIST_DIR}/openthread_port/include
    -I${CMAKE_CURRENT_LIST_DIR}/openthread/third_party/mbedtls/repo/include
    -DMBEDTLS_AES_ALT=1
    -DMBEDTLS_SHA256_ALT=1
    -DMBEDTLS_ECJPAKE_ALT=1
    # -DMBEDTLS_DEBUG_C=1
)

# OpenThread configuration
if(CONFIG_OT_DEVICE_TYPE_FTD)
    sdk_add_link_libraries(openthread-ftd)
    sdk_add_link_libraries(openthread-cli-ftd)
    option(OT_FTD "" ON)
    option(OT_MTD "" OFF)
    option(OT_RCP "" OFF)
    add_compile_options(
        -DOPENTHREAD_CONFIG_ASSERT_ENABLE=1
        -DOPENTHREAD_CONFIG_BACKBONE_ROUTER_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_AGENT_ENABLE=1
        -DOPENTHREAD_CONFIG_BORDER_AGENT_ID_ENABLE=1
        -DOPENTHREAD_CONFIG_BORDER_AGENT_EPHEMERAL_KEY_ENABLE=1
        -DOPENTHREAD_CONFIG_BORDER_ROUTER_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_ROUTING_DHCP6_PD_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_ROUTING_ENABLE=0
        -DOPENTHREAD_CONFIG_CHANNEL_MANAGER_ENABLE=1
        -DOPENTHREAD_CONFIG_CHANNEL_MONITOR_ENABLE=1
        -DOPENTHREAD_CONFIG_COAP_API_ENABLE=1
        -DOPENTHREAD_CONFIG_COAP_BLOCKWISE_TRANSFER_ENABLE=0
        -DOPENTHREAD_CONFIG_COAP_OBSERVE_API_ENABLE=0
        -DOPENTHREAD_CONFIG_COAP_SECURE_API_ENABLE=1
        -DOPENTHREAD_CONFIG_COMMISSIONER_ENABLE=1
        -DOPENTHREAD_CONFIG_DATASET_UPDATER_ENABLE=1
        -DOPENTHREAD_CONFIG_DHCP6_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_DHCP6_SERVER_ENABLE=1
        -DOPENTHREAD_CONFIG_DIAG_ENABLE=0               # modified
        -DOPENTHREAD_CONFIG_DNSSD_SERVER_ENABLE=0
        -DOPENTHREAD_CONFIG_DNS_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_DNS_DSO_ENABLE=0
        -DOPENTHREAD_CONFIG_DNS_UPSTREAM_QUERY_ENABLE=0
        -DOPENTHREAD_CONFIG_DUA_ENABLE=1
        -DOPENTHREAD_CONFIG_ECDSA_ENABLE=1
        -DOPENTHREAD_CONFIG_HISTORY_TRACKER_ENABLE=0
        -DOPENTHREAD_CONFIG_IP6_BR_COUNTERS_ENABLE=0
        -DOPENTHREAD_CONFIG_IP6_SLAAC_ENABLE=1
        -DOPENTHREAD_CONFIG_JAM_DETECTION_ENABLE=1
        -DOPENTHREAD_CONFIG_JOINER_ENABLE=1
        -DOPENTHREAD_CONFIG_LINK_METRICS_MANAGER_ENABLE=1
        -DOPENTHREAD_CONFIG_LINK_RAW_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_FILTER_ENABLE=1
        -DOPENTHREAD_CONFIG_MESH_DIAG_ENABLE=1
        -DOPENTHREAD_CONFIG_MESSAGE_USE_HEAP_ENABLE=0   # modified
        -DOPENTHREAD_CONFIG_MLE_DEVICE_PROPERTY_LEADER_WEIGHT_ENABLE=1
        -DOPENTHREAD_CONFIG_MLE_LINK_METRICS_INITIATOR_ENABLE=1
        -DOPENTHREAD_CONFIG_MLE_LINK_METRICS_SUBJECT_ENABLE=1
        -DOPENTHREAD_CONFIG_MLR_ENABLE=1
        -DOPENTHREAD_CONFIG_MULTIPLE_INSTANCE_ENABLE=0
        -DOPENTHREAD_CONFIG_NAT64_BORDER_ROUTING_ENABLE=0
        -DOPENTHREAD_CONFIG_NAT64_TRANSLATOR_ENABLE=0
        -DOPENTHREAD_CONFIG_NETDATA_PUBLISHER_ENABLE=0
        -DOPENTHREAD_CONFIG_PING_SENDER_ENABLE=1
        -DOPENTHREAD_CONFIG_SNTP_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_SRP_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_SRP_SERVER_ENABLE=0
        -DOPENTHREAD_CONFIG_TIME_SYNC_ENABLE=0
        -DOPENTHREAD_CONFIG_TMF_ANYCAST_LOCATOR_ENABLE=1
        -DOPENTHREAD_CONFIG_TMF_NETDATA_SERVICE_ENABLE=1
        -DOPENTHREAD_CONFIG_TMF_NETDIAG_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_TX_QUEUE_STATISTICS_ENABLE=0
        -DOPENTHREAD_CONFIG_UDP_FORWARD_ENABLE=1
        -DOPENTHREAD_CONFIG_UPTIME_ENABLE=1

        # Additional features 
        -DOPENTHREAD_CONFIG_DNS_CLIENT_OVER_TCP_ENABLE=1
        -DOPENTHREAD_CONFIG_IP6_FRAGMENTATION_ENABLE=1
        -DOPENTHREAD_CONFIG_REFERENCE_DEVICE_ENABLE=1   # Test Harness
        -DOPENTHREAD_CONFIG_SRP_CLIENT_DOMAIN_NAME_API_ENABLE=1
        -DOPENTHREAD_CONFIG_BORDER_ROUTING_MOCK_PLAT_APIS_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_SOFTWARE_TX_SECURITY_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_SOFTWARE_ENERGY_SCAN_ENABLE=1
        -DOPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE=1
        -DOPENTHREAD_CONFIG_NUM_MESSAGE_BUFFERS=120
        -DOPENTHREAD_CONFIG_MLE_MAX_CHILDREN=16
    )
elseif(CONFIG_OT_DEVICE_TYPE_MTD)
    sdk_add_link_libraries(openthread-mtd)
    sdk_add_link_libraries(openthread-cli-mtd)
    option(OT_FTD "" OFF)
    option(OT_MTD "" ON)
    option(OT_RCP "" OFF)
    add_compile_options(
        -DOPENTHREAD_CONFIG_ASSERT_ENABLE=1
        -DOPENTHREAD_CONFIG_BACKBONE_ROUTER_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_AGENT_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_AGENT_ID_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_AGENT_EPHEMERAL_KEY_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_ROUTER_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_ROUTING_DHCP6_PD_ENABLE=0
        -DOPENTHREAD_CONFIG_BORDER_ROUTING_ENABLE=0
        -DOPENTHREAD_CONFIG_CHANNEL_MANAGER_ENABLE=0
        -DOPENTHREAD_CONFIG_CHANNEL_MONITOR_ENABLE=0
        -DOPENTHREAD_CONFIG_COAP_API_ENABLE=1
        -DOPENTHREAD_CONFIG_COAP_BLOCKWISE_TRANSFER_ENABLE=0
        -DOPENTHREAD_CONFIG_COAP_OBSERVE_API_ENABLE=0
        -DOPENTHREAD_CONFIG_COAP_SECURE_API_ENABLE=1
        -DOPENTHREAD_CONFIG_COMMISSIONER_ENABLE=0
        -DOPENTHREAD_CONFIG_DATASET_UPDATER_ENABLE=0
        -DOPENTHREAD_CONFIG_DHCP6_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_DHCP6_SERVER_ENABLE=0
        -DOPENTHREAD_CONFIG_DIAG_ENABLE=0      # modified
        -DOPENTHREAD_CONFIG_DNSSD_SERVER_ENABLE=0
        -DOPENTHREAD_CONFIG_DNS_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_DNS_DSO_ENABLE=0
        -DOPENTHREAD_CONFIG_DNS_UPSTREAM_QUERY_ENABLE=0
        -DOPENTHREAD_CONFIG_DUA_ENABLE=1
        -DOPENTHREAD_CONFIG_ECDSA_ENABLE=1
        -DOPENTHREAD_CONFIG_HISTORY_TRACKER_ENABLE=0
        -DOPENTHREAD_CONFIG_IP6_BR_COUNTERS_ENABLE=0
        -DOPENTHREAD_CONFIG_IP6_SLAAC_ENABLE=1
        -DOPENTHREAD_CONFIG_JAM_DETECTION_ENABLE=0
        -DOPENTHREAD_CONFIG_JOINER_ENABLE=1
        -DOPENTHREAD_CONFIG_LINK_METRICS_MANAGER_ENABLE=0
        -DOPENTHREAD_CONFIG_LINK_RAW_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE=0
        -DOPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_FILTER_ENABLE=1
        -DOPENTHREAD_CONFIG_MESH_DIAG_ENABLE=0
        -DOPENTHREAD_CONFIG_MESSAGE_USE_HEAP_ENABLE=0   # modified
        -DOPENTHREAD_CONFIG_MLE_DEVICE_PROPERTY_LEADER_WEIGHT_ENABLE=0
        -DOPENTHREAD_CONFIG_MLE_LINK_METRICS_INITIATOR_ENABLE=0
        -DOPENTHREAD_CONFIG_MLE_LINK_METRICS_SUBJECT_ENABLE=1
        -DOPENTHREAD_CONFIG_MLR_ENABLE=1
        -DOPENTHREAD_CONFIG_MULTIPLE_INSTANCE_ENABLE=0
        -DOPENTHREAD_CONFIG_NAT64_BORDER_ROUTING_ENABLE=0
        -DOPENTHREAD_CONFIG_NAT64_TRANSLATOR_ENABLE=0
        -DOPENTHREAD_CONFIG_NETDATA_PUBLISHER_ENABLE=0
        -DOPENTHREAD_CONFIG_PING_SENDER_ENABLE=1
        -DOPENTHREAD_CONFIG_SNTP_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_SRP_CLIENT_ENABLE=1
        -DOPENTHREAD_CONFIG_SRP_SERVER_ENABLE=0
        -DOPENTHREAD_CONFIG_TIME_SYNC_ENABLE=0
        -DOPENTHREAD_CONFIG_TMF_ANYCAST_LOCATOR_ENABLE=1
        -DOPENTHREAD_CONFIG_TMF_NETDATA_SERVICE_ENABLE=0
        -DOPENTHREAD_CONFIG_TMF_NETDIAG_CLIENT_ENABLE=0
        -DOPENTHREAD_CONFIG_TX_QUEUE_STATISTICS_ENABLE=0
        -DOPENTHREAD_CONFIG_UDP_FORWARD_ENABLE=1
        -DOPENTHREAD_CONFIG_UPTIME_ENABLE=1

        # Additional features 
        -DOPENTHREAD_CONFIG_MAC_SOFTWARE_TX_SECURITY_ENABLE=1
        -DOPENTHREAD_CONFIG_MAC_SOFTWARE_ENERGY_SCAN_ENABLE=1
        -DOPENTHREAD_CONFIG_PLATFORM_USEC_TIMER_ENABLE=1
        -DOPENTHREAD_CONFIG_NUM_MESSAGE_BUFFERS=120
    )
elseif(CONFIG_OT_DEVICE_TYPE_RCP)
    sdk_add_link_libraries(openthread-rcp)
    sdk_add_link_libraries(openthread-cli-radio)
    option(OT_FTD "" OFF)
    option(OT_MTD "" OFF)
    option(OT_RCP "" ON)
    add_compile_options(
        -DOPENTHREAD_CONFIG_MAC_SOFTWARE_TX_SECURITY_ENABLE=1
    )
endif()

add_compile_options(
    -D__int64_t_defined=1
    -Wimplicit-fallthrough=0 -Wno-switch-default
    # OpenThread adds -Wformat-nonliteral, which GCC ignores (with a warning)
    # unless -Wformat is on; the SDK builds with -Wno-format
    -Wformat
    -DOT_FREERTOS_ENABLE=1

    -DOPENTHREAD_CONFIG_PLATFORM_INFO="${CONFIG_CHIP}"
    -DOPENTHREAD_CONFIG_THREAD_VERSION=OT_THREAD_VERSION_1_4
    -DOPENTHREAD_CONFIG_LOG_LEVEL=OT_LOG_LEVEL_DEBG
    -DOPENTHREAD_CONFIG_LOG_LEVEL_INIT=OT_LOG_LEVEL_NONE
    -DOPENTHREAD_CONFIG_LOG_LEVEL_DYNAMIC_ENABLE=1

    #-DOPENTHREAD_CONFIG_NCP_CPC_ENABLE=1
    #-DOPENTHREAD_CONFIG_COPROCESSOR_RPC_ENABLE=0
)

# RT584H / RT584HA4 / RT584L / RT584LC4 on 2.4 GHz share the CSL and sleep settings below
# (measured on RT584L).
set(OT_PORT_RT584_24G FALSE)
if(((${CONFIG_CHIP} STREQUAL "RT584H") OR (${CONFIG_CHIP} STREQUAL "RT584HA4") OR (${CONFIG_CHIP} STREQUAL "RT584L") OR (${CONFIG_CHIP} STREQUAL "RT584LC4"))
   AND NOT CONFIG_OT_BAND_SUBG_915)
    set(OT_PORT_RT584_24G TRUE)
endif()

if((${CONFIG_CHIP} STREQUAL "RT581") OR (${CONFIG_CHIP} STREQUAL "RT582") OR (${CONFIG_CHIP} STREQUAL "RT583"))
    add_compile_options(
        -DOPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD=320
    )
elseif((${CONFIG_CHIP} STREQUAL "RT584H") OR (${CONFIG_CHIP} STREQUAL "RT584HA4") OR (${CONFIG_CHIP} STREQUAL "RT584L") OR (${CONFIG_CHIP} STREQUAL "RT584LC4") OR (${CONFIG_CHIP} STREQUAL "RF1301"))
    # the first wake-up needs more than 1.2 ms to arm the window timer
    if(OT_PORT_RT584_24G)
        add_compile_options(-DOPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD=3000)
    else()
        add_compile_options(-DOPENTHREAD_CONFIG_CSL_RECEIVE_TIME_AHEAD=1200)
    endif()
endif()

# CSL timing (us), all builds
if(OT_PORT_RT584_24G)
    add_compile_options(
        # child: CSL phase to on air, plus a part per byte
        -DOT_PORT_CSL_PHASE_LATENCY_US=1750
        -DOT_PORT_CSL_PHASE_PER_BYTE_US=7
        -DOT_PORT_CSL_MAX_FRAME_RETRIES=3
        # parent: transmit call to on air, plus a part per byte
        -DOPENTHREAD_CONFIG_CSL_TRANSMIT_TIME_AHEAD=4000
        -DOPENTHREAD_CONFIG_MAC_CSL_REQUEST_AHEAD_US=7000
        -DOT_PORT_CSL_TX_LEAD_BASE_US=2210
        -DOT_PORT_CSL_TX_LEAD_PER_BYTE_US=6
        -DOT_PORT_CSL_TX_MAX_CSMA_BACKOFFS=1
        -DOT_PORT_US_ALARM_EARLY_FIXED_US=1000
        -DOT_PORT_CSL_UNCERTAINTY=100
    )
    if(CONFIG_BUILD_PROJECT STREQUAL "ot-cli-mtd-sleep")
        # sleeping child
        add_compile_options(
            # the MCU opens the CSL window (not the radio's own receive-at)
            -DOT_PORT_RECEIVE_TIMING=0
            # window: opens this long before the sample time, closes at it
            -DOPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD=3200
            -DOPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER=0
            # ppm, covers the drift of the sleep clock
            -DOT_PORT_CSL_ACCURACY=250
            # retry in software, so each retry carries a fresh CSL phase
            -DOT_PORT_CSL_SW_RETX=1
            # send the frames with a CSL IE at a chosen time: lead = send to
            # on air, margin = room for the work before it
            -DOT_PORT_CSL_IE_TIMED_TX=1
            -DOT_PORT_CSL_IE_TX_OFFSET_US=0
            -DOT_PORT_CSL_IE_TX_LEAD_US=520
            -DOT_PORT_CSL_IE_TX_MARGIN_US=3000
            # microsecond alarm: stay awake when due soon, wake early for the
            # slow RC timer, and measure that timer's real rate
            -DOT_PORT_US_ALARM_STAY_AWAKE_US=8000
            -DOT_PORT_US_ALARM_AWAKE_LATE_US=350
            -DOT_PORT_US_ALARM_EARLY_PERMILLE=5
            -DOT_PORT_SLOWTIMER_SELF_CAL=1
            # radio clock: fixed correction (ppb), and one learnt from the
            # frames received in CSL windows ("csltrack")
            -DOT_PORT_RTC_PPB=0
            -DOT_PORT_CSL_CLOCK_TRACK=1
            # millisecond alarm: make up for the ticks lost asleep ("msalarm")
            -DOT_PORT_MS_ALARM_SLEEP_COMP=1
        )
        # the two corrections above need the length of every sleep
        if(CONFIG_HOSAL_SOC_IDLE_SLEEP)
            sdk_add_link_options(-Wl,--wrap=vTaskStepTick)
        endif()
        # when this CLI example may sleep and how the UART wakes it
        # (ot_cli_sleep.c); one more state-changed handler, for the application
        if(CONFIG_HOSAL_SOC_IDLE_SLEEP AND CONFIG_BUILD_COMPONENT_CLI)
            set(OT_PORT_CLI_SLEEP 1)
            add_compile_options(-DOT_PORT_CLI_SLEEP=1
                                -DOPENTHREAD_CONFIG_MAX_STATECHANGE_HANDLERS=2)
        endif()
        # "csltime" diagnostics, on here; cmake OT_PORT_CSL_DIAG=0 leaves them out
        if(NOT DEFINED OT_PORT_CSL_DIAG)
            set(OT_PORT_CSL_DIAG 1)
        endif()
    else()
        add_compile_options(-DOPENTHREAD_CONFIG_MIN_RECEIVE_ON_AHEAD=2600
                            -DOPENTHREAD_CONFIG_MIN_RECEIVE_ON_AFTER=0
                            -DOT_PORT_CSL_ACCURACY=50
                            -DOT_PORT_US_ALARM_EARLY_PERMILLE=5)
    endif()
endif()

# "csltime" diagnostics (ot_csl_diag.c). Not for a product: it watches these
# calls through --wrap, SDK functions outside this port included.
if(OT_PORT_CSL_DIAG)
    add_compile_options(-DOT_PORT_CSL_DIAG=1)
    foreach(fn Receive ReceiveAt Sleep Transmit TxDone ReceiveDone UpdateCslSampleTime)
        sdk_add_link_options(-Wl,--wrap=otPlatRadio${fn})
    endforeach()
    sdk_add_link_options(-Wl,--wrap=otPlatAlarmMicroFired
                         -Wl,--wrap=hosal_rf_ioctl -Wl,--wrap=lmac15p4_cb_set
                         -Wl,--wrap=vTaskSwitchContext
                         -Wl,--wrap=hosal_crypto_aes_init
                         -Wl,--wrap=hosal_crypto_aes_operation)
    if(CONFIG_HOSAL_SOC_IDLE_SLEEP)
        sdk_add_link_options(-Wl,--wrap=vPortSuppressTicksAndSleep
                             -Wl,--wrap=lpm_enter_low_power_mode)
    endif()
endif()

# Radio band (Kconfig OT_RADIO_BAND). 2.4 GHz is the OpenThread default and needs
# no extra options. 915 MHz Sub-G uses OpenThread's PROPRIETARY radio mode, the same
# way Silicon Labs' single-band proprietary sub-GHz support does: the two standard
# bands are switched off and a channel page / range / mask is given instead.
# The channel -> frequency mapping lives in openthread_port (ot_radio_band.h).
if(CONFIG_OT_BAND_SUBG_915)
    # Same defaults as Kconfig, in case an older .config does not list them.
    if(NOT DEFINED CONFIG_OT_SUBG_CHANNEL_PAGE)
        set(CONFIG_OT_SUBG_CHANNEL_PAGE 23)
    endif()
    if(NOT DEFINED CONFIG_OT_SUBG_CHANNEL_MIN)
        set(CONFIG_OT_SUBG_CHANNEL_MIN 0)
    endif()
    if(NOT DEFINED CONFIG_OT_SUBG_CHANNEL_MAX)
        set(CONFIG_OT_SUBG_CHANNEL_MAX 24)
    endif()
    math(EXPR OT_SUBG_CHANNEL_MASK
         "((1 << (${CONFIG_OT_SUBG_CHANNEL_MAX} + 1)) - 1) & ~((1 << ${CONFIG_OT_SUBG_CHANNEL_MIN}) - 1)"
         OUTPUT_FORMAT HEXADECIMAL)
    add_compile_options(
        -DOPENTHREAD_CONFIG_PLATFORM_RADIO_PROPRIETARY_SUPPORT=1
        -DOPENTHREAD_CONFIG_RADIO_2P4GHZ_OQPSK_SUPPORT=0
        -DOPENTHREAD_CONFIG_RADIO_915MHZ_OQPSK_SUPPORT=0
        -DOPENTHREAD_CONFIG_PLATFORM_RADIO_PROPRIETARY_CHANNEL_PAGE=${CONFIG_OT_SUBG_CHANNEL_PAGE}
        -DOPENTHREAD_CONFIG_PLATFORM_RADIO_PROPRIETARY_CHANNEL_MIN=${CONFIG_OT_SUBG_CHANNEL_MIN}
        -DOPENTHREAD_CONFIG_PLATFORM_RADIO_PROPRIETARY_CHANNEL_MAX=${CONFIG_OT_SUBG_CHANNEL_MAX}
        -DOPENTHREAD_CONFIG_PLATFORM_RADIO_PROPRIETARY_CHANNEL_MASK=${OT_SUBG_CHANNEL_MASK}
        -DOPENTHREAD_CONFIG_DEFAULT_CHANNEL=${CONFIG_OT_SUBG_CHANNEL_MIN}
        # CSL timing is derived from the 2.4 GHz PHY constants (250 kbps); the 25 kbps
        # Sub-G PHY does not match, so CSL is off in this band. -U first because the
        # FTD/MTD blocks above already define these with -D. The value is written
        # as 0x0, not 0: CMake drops a repeated identical option (the MTD block
        # already has =0), which would leave only the -U and undefine the macro.
        -UOPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE
        -DOPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE=0x0
        -UOPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
        -DOPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE=0x0
    )
endif()

sdk_add_subdirectory_ifdef(CONFIG_BUILD_COMPONENT_OPENTHREAD ${CMAKE_CURRENT_LIST_DIR}/openthread)
sdk_add_subdirectory_ifdef(CONFIG_BUILD_COMPONENT_OPENTHREAD_PORT ${CMAKE_CURRENT_LIST_DIR}/openthread_port)