cmake_minimum_required(VERSION 3.20)

project(custom_firewall
    VERSION 0.1.0
    LANGUAGES CXX)

option(CUSTOM_FIREWALL_BUILD_TESTS "Build unit tests" ON)
option(CUSTOM_FIREWALL_BUILD_EXAMPLES "Build example applications" ON)
option(CUSTOM_FIREWALL_ENABLE_NFTNL "Enable the Linux libnftnl backend" ON)

add_library(custom_firewall
    src/firewall_client.cpp
    src/rule_model.cpp
    src/ruleset_builder.cpp)

add_library(custom_firewall::custom_firewall ALIAS custom_firewall)

target_compile_features(custom_firewall PUBLIC cxx_std_20)
target_include_directories(custom_firewall
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

if(CUSTOM_FIREWALL_ENABLE_NFTNL AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBMNL REQUIRED IMPORTED_TARGET libmnl)
    pkg_check_modules(LIBNFTNL REQUIRED IMPORTED_TARGET libnftnl)

    target_sources(custom_firewall PRIVATE
        src/linux/nft_backend.cpp
        src/linux/nft_netlink.cpp)
    target_compile_definitions(custom_firewall PUBLIC CUSTOM_FIREWALL_HAS_NFTNL=1)
    target_link_libraries(custom_firewall PRIVATE
        PkgConfig::LIBMNL
        PkgConfig::LIBNFTNL)
else()
    target_sources(custom_firewall PRIVATE src/null_backend.cpp)
    target_compile_definitions(custom_firewall PUBLIC CUSTOM_FIREWALL_HAS_NFTNL=0)
endif()

if(CUSTOM_FIREWALL_BUILD_TESTS)
    enable_testing()
    add_executable(custom_firewall_model_tests tests/rule_model_tests.cpp)
    target_link_libraries(custom_firewall_model_tests PRIVATE custom_firewall)
    add_test(NAME custom_firewall_model_tests COMMAND custom_firewall_model_tests)
endif()

if(CUSTOM_FIREWALL_BUILD_EXAMPLES)
    add_executable(custom_firewall_apply_example examples/apply_test_ruleset.cpp)
    target_link_libraries(custom_firewall_apply_example PRIVATE custom_firewall)

    add_executable(custom_firewall_add_filter_input_rule examples/add_filter_input_rule.cpp)
    target_link_libraries(custom_firewall_add_filter_input_rule PRIVATE custom_firewall)

    add_executable(custom_firewall_monitor_rules examples/monitor_rules.cpp)
    target_link_libraries(custom_firewall_monitor_rules PRIVATE custom_firewall)
endif()
