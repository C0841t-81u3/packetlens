cmake_minimum_required(VERSION 3.16)
project(packetlens LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# --- Working CLI target -----------------------------------------------------
# Requires libpcap (apt: libpcap-dev / brew: libpcap / Windows: Npcap SDK).
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED libpcap)

add_executable(packetlens src/main.cpp)
target_compile_options(packetlens PRIVATE -Wall -Wextra)
target_include_directories(packetlens PRIVATE ${PCAP_INCLUDE_DIRS})
target_link_libraries(packetlens PRIVATE ${PCAP_LIBRARIES})
target_link_directories(packetlens PRIVATE ${PCAP_LIBRARY_DIRS})

# --- GUI frontend (Qt) — not yet implemented ---------------------------------
# Build with: cmake -DBUILD_GUI=ON ..
# Qt is a real prerequisite here (not fetched), same as any normal Qt project:
# install qt6-base-dev (Linux), or Qt via the official installer / Homebrew.
# The CLI above is fully functional on its own and does not need Qt at all.
option(BUILD_GUI "Locate Qt6 Widgets and prepare the GUI frontend target" OFF)

if(BUILD_GUI)
    find_package(Qt6 COMPONENTS Widgets QUIET)
    if(Qt6_FOUND)
        message(STATUS "Qt6 found at ${Qt6_DIR}.")
    else()
        message(WARNING "Qt6 Widgets not found — install qt6-base-dev (or the Qt6 SDK) "
                         "to build the GUI target.")
    endif()
    message(STATUS "TODO: add a packetlens-gui target (src/gui_main.cpp, Qt Widgets),")
    message(STATUS "      reusing the capture/parse loop in src/main.cpp as a library and")
    message(STATUS "      streaming decoded packets into a QTableView / protocol tree view.")
endif()
