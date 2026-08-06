cmake_minimum_required(VERSION 3.20)

project(custom_firewall_c
    VERSION 0.1.0
    LANGUAGES C)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBMNL REQUIRED IMPORTED_TARGET libmnl)
pkg_check_modules(LIBNFTNL REQUIRED IMPORTED_TARGET libnftnl)

add_library(cfw_c
    src/firewall.c)

target_compile_features(cfw_c PUBLIC c_std_11)
target_include_directories(cfw_c PUBLIC include)
target_link_libraries(cfw_c PRIVATE
    PkgConfig::LIBMNL
    PkgConfig::LIBNFTNL)

add_executable(cfw_c_apply_test examples/apply_test_ruleset.c)
target_link_libraries(cfw_c_apply_test PRIVATE cfw_c)

add_executable(cfw_c_add_filter_input_rule examples/add_filter_input_rule.c)
target_link_libraries(cfw_c_add_filter_input_rule PRIVATE cfw_c)

add_executable(cfw_c_monitor examples/monitor_rules.c)
target_link_libraries(cfw_c_monitor PRIVATE cfw_c)

