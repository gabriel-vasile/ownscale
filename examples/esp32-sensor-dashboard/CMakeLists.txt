cmake_minimum_required(VERSION 3.16)

# Site-specific settings (Wi-Fi, auth key, control server) live in the
# git-ignored sdkconfig.credentials. Like any sdkconfig defaults file, it
# only applies when sdkconfig is created: delete sdkconfig after editing it.
if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.credentials")
    if(NOT SDKCONFIG_DEFAULTS)
        set(SDKCONFIG_DEFAULTS "sdkconfig.defaults")
    endif()
    list(APPEND SDKCONFIG_DEFAULTS "sdkconfig.credentials")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32_sensor_dashboard)
