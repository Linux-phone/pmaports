# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.16)
project(fingerprint-spot LANGUAGES C CXX) # C: the protocol code wayland-scanner generates

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Gui GuiPrivate DBus WaylandClient WaylandClientPrivate)
find_package(LayerShellQt REQUIRED)
find_package(PlasmaWaylandProtocols REQUIRED)

add_executable(fingerprint-spot main.cpp)
qt6_generate_wayland_protocol_client_sources(fingerprint-spot PRIVATE_CODE FILES
    ${PLASMA_WAYLAND_PROTOCOLS_DIR}/kde-lockscreen-overlay-v1.xml)
target_link_libraries(fingerprint-spot PRIVATE
    Qt6::Gui Qt6::GuiPrivate Qt6::DBus Qt6::WaylandClient Qt6::WaylandClientPrivate
    LayerShellQt::Interface)

install(TARGETS fingerprint-spot DESTINATION bin)
install(FILES fingerprint-spot.desktop DESTINATION /etc/xdg/autostart)
