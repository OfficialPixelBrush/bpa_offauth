cmake_minimum_required(VERSION 3.16)
project(bpa_offauth LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# --- SQLite: use the system copy if available, otherwise fetch the amalgamation ---
find_package(SQLite3 QUIET)

if(NOT SQLite3_FOUND)
    message(STATUS "System SQLite3 not found, fetching the amalgamation")
    include(FetchContent)
    FetchContent_Declare(
        sqlite_amalgamation
        URL https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip
        DOWNLOAD_EXTRACT_TIMESTAMP ON
    )
    FetchContent_MakeAvailable(sqlite_amalgamation)

    add_library(sqlite3_bundled STATIC ${sqlite_amalgamation_SOURCE_DIR}/sqlite3.c)
    target_include_directories(sqlite3_bundled PUBLIC ${sqlite_amalgamation_SOURCE_DIR})
    set_target_properties(sqlite3_bundled PROPERTIES POSITION_INDEPENDENT_CODE ON)
    add_library(SQLite::SQLite3 ALIAS sqlite3_bundled)
endif()

add_library(bpa_offauth MODULE bpa_offauth.cpp)

target_link_libraries(bpa_offauth PRIVATE SQLite::SQLite3)

target_compile_options(bpa_offauth PRIVATE $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-fvisibility=hidden>)
set_target_properties(bpa_offauth PROPERTIES PREFIX "" BUILD_RPATH_USE_ORIGIN ON INSTALL_RPATH "$ORIGIN")