cmake_minimum_required(VERSION 3.20)
set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "Minimum macOS")
project(pptp_client LANGUAGES CXX OBJCXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT APPLE)
    message(FATAL_ERROR "This project targets macOS only.")
endif()

add_executable(pptp_client
    main.cpp
    logging.cpp
    pptp_control.cpp
    gre.cpp
    hdlc.cpp
    pppd.cpp
)

target_include_directories(pptp_client PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(pptp_client PRIVATE __STDC_WANT_LIB_EXT1__=1)
target_compile_options(pptp_client PRIVATE -Wall -Wextra -O2)

# openpty() lives in libSystem on Darwin — no -lutil needed.
add_executable(tray MACOSX_BUNDLE Tray.mm)
set_target_properties(tray PROPERTIES OUTPUT_NAME "UPPTP"
    MACOSX_BUNDLE_BUNDLE_VERSION "1" MACOSX_BUNDLE_SHORT_VERSION_STRING "1.0.0"
    MACOSX_BUNDLE_GUI_IDENTIFIER "local.pptp.client" OBJCXX_STANDARD 17)
target_compile_options(tray PRIVATE -fobjc-arc -Wall)
target_link_libraries(tray PRIVATE "-framework AppKit" "-framework Security")
add_dependencies(tray pptp_client)
set_property(TARGET tray APPEND PROPERTY LINK_DEPENDS "$<TARGET_FILE:pptp_client>")
add_custom_command(TARGET tray POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:pptp_client>" "$<TARGET_FILE_DIR:tray>/pptp_client"
    COMMAND /usr/bin/codesign --force --sign - "$<TARGET_FILE_DIR:tray>/pptp_client"
    COMMAND /usr/bin/plutil -replace LSUIElement -bool YES "$<TARGET_BUNDLE_DIR:tray>/Contents/Info.plist"
    COMMAND /usr/bin/codesign --force --sign - "$<TARGET_BUNDLE_DIR:tray>" VERBATIM)

include(CTest)

if(BUILD_TESTING)
    find_package(Threads REQUIRED)

    add_executable(hdlc_tests
        tests/hdlc_tests.cpp
        hdlc.cpp
        logging.cpp
    )
    target_include_directories(hdlc_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_compile_options(hdlc_tests PRIVATE -Wall -Wextra -O2)
    add_test(NAME hdlc_codec COMMAND hdlc_tests)

    add_executable(pptp_control_tests
        tests/pptp_control_tests.cpp
        pptp_control.cpp
        logging.cpp
    )
    target_include_directories(pptp_control_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_compile_options(pptp_control_tests PRIVATE -Wall -Wextra -O2)
    target_link_libraries(pptp_control_tests PRIVATE Threads::Threads)
    add_test(NAME pptp_control_parser COMMAND pptp_control_tests)
    set_tests_properties(pptp_control_parser PROPERTIES TIMEOUT 15)
endif()
