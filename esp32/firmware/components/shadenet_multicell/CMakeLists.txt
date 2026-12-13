# Modem bring-up for the multicell firmware (cargo feature `multicell`). Only built when
# tools/build-multicell.sh points ESP_IDF_SYS_EXTRA_COMPONENTS_FILE at ../multicell.toml; the
# ESP32 and Heltec builds never see this directory.
idf_component_register(
    SRCS "cell.c" "uart_modem.c" "usb_modem.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_netif esp_event
    PRIV_REQUIRES esp_driver_gpio esp_driver_uart lwip
                  espressif__esp_modem espressif__iot_usbh_modem espressif__iot_usbh_cdc espressif__modem_at esp_timer)

# Two build-time patches of downloaded components, each by a script that refuses a file whose
# SHA-256 is not the one it was written against, writes a patched copy into the build
# directory, and that copy replaces the original in the component's sources; the downloaded
# components and the shared ESP-IDF are not modified.
#  * esp_modem 2.1.0, src/esp_modem_netif.cpp (tools/patch_modem_netif.py, from the bench): its
#    netif glue registers IP_EVENT_PPP_GOT_IP/LOST_IP and NETIF_PPP_STATUS handlers that act on
#    whichever PPP netif raised the event, so the USB modem's link going up or down would also
#    drive the UART modem's netif.
#  * iot_usbh_modem 2.2.0, src/usbh_modem.c (tools/patch_usbh_modem.py): usbh_modem_ppp_stop()
#    could block forever and left usbh_modem_ppp_start() unable to start, and STAGE_ERROR was
#    left only by a detach; adds the redial the USB supervisor uses (usb_modem.c).
# A component's target is defined by its own CMakeLists, which may run after this one, so the
# swaps are deferred to the end of the top-level directory.
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    idf_build_get_property(shadenet_python PYTHON)

    function(shadenet_swap_source lib name patched)
        get_target_property(sources ${lib} SOURCES)
        set(before ${sources})
        string(REPLACE "." "[.]" pattern "${name}")
        list(FILTER sources EXCLUDE REGEX "(^|/)${pattern}$")
        list(LENGTH before n_before)
        list(LENGTH sources n_after)
        math(EXPR removed "${n_before} - ${n_after}")
        if(NOT removed EQUAL 1)
            message(FATAL_ERROR "shadenet_multicell: expected one ${name} in ${lib}, found ${removed}")
        endif()
        list(APPEND sources "${patched}")
        set_property(TARGET ${lib} PROPERTY SOURCES "${sources}")
        message(STATUS "shadenet_multicell: ${name} replaced by ${patched}")
    endfunction()

    # component, file in its directory, patch script, patched copy
    foreach(spec
            "espressif__esp_modem|src/esp_modem_netif.cpp|patch_modem_netif.py|shadenet_multicell_esp_modem_netif.cpp"
            "espressif__iot_usbh_modem|src/usbh_modem.c|patch_usbh_modem.py|shadenet_multicell_usbh_modem.c")
        string(REPLACE "|" ";" spec "${spec}")
        list(GET spec 0 component)
        list(GET spec 1 file)
        list(GET spec 2 script)
        list(GET spec 3 copy)
        idf_component_get_property(dir ${component} COMPONENT_DIR)
        idf_component_get_property(lib ${component} COMPONENT_LIB)
        set(patched "${CMAKE_BINARY_DIR}/${copy}")
        execute_process(
            COMMAND "${shadenet_python}" "${COMPONENT_DIR}/tools/${script}" "${dir}/${file}" "${patched}"
            COMMAND_ERROR_IS_FATAL ANY)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
            "${COMPONENT_DIR}/tools/${script}" "${dir}/${file}")
        get_filename_component(name "${file}" NAME)
        # Arguments of a deferred call are expanded when it runs (in the top-level scope, where
        # these variables do not exist), so the values are baked into the call text here.
        cmake_language(EVAL CODE
            "cmake_language(DEFER DIRECTORY [[${CMAKE_SOURCE_DIR}]] CALL shadenet_swap_source [[${lib}]] [[${name}]] [[${patched}]])")
    endforeach()
endif()
