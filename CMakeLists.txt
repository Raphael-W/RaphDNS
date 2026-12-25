cmake_minimum_required(VERSION 3.20)
project(raphdns C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(SQLite3 REQUIRED)

add_library(dnscore STATIC
        src/helpers.c
        src/packet.c
        src/network.c
        src/cache.c
        src/pending.c
        src/resolver.c
        src/blocklist.c
        src/local.c
        src/popular.c
        src/config.c
        src/query_log.c
        src/chaos.c
        src/stats.c
        src/db.c)

target_include_directories(dnscore PUBLIC include)
# Newer CMake versions renamed SQLite::SQLite3 to SQLite3::SQLite3
if(TARGET SQLite3::SQLite3)
    target_link_libraries(dnscore PUBLIC SQLite3::SQLite3)
else()
    target_link_libraries(dnscore PUBLIC SQLite::SQLite3)
endif()

add_executable(raphdns src/main.c)
target_link_libraries(raphdns PRIVATE dnscore)

enable_testing()
foreach(name packet cache helpers pending blocklist resolver network local popular config query_log chaos stats)
    add_executable(test_${name} tests/test_${name}.c)
    target_link_libraries(test_${name} PRIVATE dnscore)
    add_test(NAME ${name} COMMAND test_${name})
endforeach()

# main.c only parses arguments before starting the server, so check that by running it
add_test(NAME cli_help COMMAND raphdns -h)
foreach(args "-p;0" "-p;65536" "-p;12abc" "-p;" "-b;256.0.0.1" "-c;" "-c;/nonexistent_dir/counts.txt" "-s;" "-s;/nonexistent_dir/raphdns.db" "-q;queries.db" "-d;/nonexistent_dir/block.txt" "-f;/nonexistent_dir/raphdns.conf" "-a;10.0.0.0/33" "-a" "-x")
    string(REPLACE ";" "_" test_name "cli_rejects${args}")
    add_test(NAME ${test_name} COMMAND raphdns ${args})
    set_tests_properties(${test_name} PROPERTIES WILL_FAIL TRUE)
endforeach()

# Runs the server and queries it with dig. Exits 77 (skipped) if dig isn't installed
add_test(NAME dig COMMAND sh ${PROJECT_SOURCE_DIR}/tests/test_dig.sh $<TARGET_FILE:raphdns>)
set_tests_properties(dig PROPERTIES SKIP_RETURN_CODE 77)

execute_process(
        COMMAND git describe --tags --always --dirty
        WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}
        OUTPUT_VARIABLE GIT_VERSION
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
if(NOT GIT_VERSION)
    set(GIT_VERSION "unknown")
endif()

target_compile_options(dnscore PUBLIC -Wall -Wextra -g -O2)
target_compile_definitions(dnscore PUBLIC
        DEFAULT_BLOCKLIST="${PROJECT_SOURCE_DIR}/blocklist.txt"
        DEFAULT_DATA_DIR="${PROJECT_SOURCE_DIR}/data"
        DEFAULT_DATABASE="${PROJECT_SOURCE_DIR}/data/raphdns.db"
        DEFAULT_COUNTS_FILE="${PROJECT_SOURCE_DIR}/popular_counts.txt"
        VERSION="${GIT_VERSION}")
