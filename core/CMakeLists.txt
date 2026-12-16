cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

project(debuggercore)

if((NOT BN_API_PATH) AND (NOT BN_INTERNAL_BUILD))
	set(BN_API_PATH $ENV{BN_API_PATH})
	if(NOT BN_API_PATH)
		message(FATAL_ERROR "Provide path to Binary Ninja API source in BN_API_PATH")
	endif()
endif()
if(NOT BN_INTERNAL_BUILD)
	add_subdirectory(${BN_API_PATH} ${PROJECT_BINARY_DIR}/api)
endif()

file(GLOB COMMON_SOURCES CONFIGURE_DEPENDS
    *.cpp
    *.h
    ../vendor/pugixml/*.cpp
    ../vendor/pugixml/*.hpp
    ../vendor/fmt/*.h
	../vendor/intx/intx.hpp
    )

file(GLOB ADAPTER_SOURCES CONFIGURE_DEPENDS
		adapters/lldbadapter.cpp
		adapters/lldbadapter.h
		adapters/gdbadapter.cpp
		adapters/gdbadapter.h
		adapters/gdbmiconnector.cpp
		adapters/gdbmiconnector.h
		adapters/gdbmiadapter.cpp
		adapters/gdbmiadapter.h
		adapters/rspconnector.cpp
		adapters/rspconnector.h
		adapters/corelliumadapter.cpp
		adapters/corelliumadapter.h
		adapters/esrevenadapter.cpp
		adapters/esrevenadapter.h
		adapters/lldbcoredumpadapter.cpp
		adapters/lldbcoredumpadapter.h
		adapters/x2winrpcadapter.cpp
		adapters/x2winrpcadapter.h
	)

if(WIN32)
	set(SOURCES ${COMMON_SOURCES} ${ADAPTER_SOURCES}
			adapters/dbgengadapter.cpp
			adapters/dbgengadapter.h
			adapters/dbgengttdadapter.cpp
			adapters/dbgengttdadapter.h
			adapters/windowskerneladapter.cpp
			adapters/windowskerneladapter.h
			adapters/localwindowskerneladapter.cpp
			adapters/localwindowskerneladapter.h
			adapters/windowsdumpfile.cpp
			adapters/windowsdumpfile.h
			adapters/windowsnativeadapter.cpp
			adapters/windowsnativeadapter.h
			)
else()
	set(SOURCES ${COMMON_SOURCES} ${ADAPTER_SOURCES})
endif()

if(DEMO)
	add_library(debuggercore STATIC ${SOURCES})
else()
	add_library(debuggercore SHARED ${SOURCES})
endif()

target_link_libraries(debuggercore binaryninjaapi)

if(WIN32)
    target_link_libraries(debuggercore Msi.lib delayimp.lib wsock32 ws2_32 dbghelp.lib)
    target_link_libraries(debuggercore dbgengengine)
	target_link_options(debuggercore PRIVATE /DELAYLOAD:liblldb.dll /DELAYLOAD:dbghelp.dll)
endif()

set_target_properties(debuggercore PROPERTIES
    CXX_STANDARD 20
	CXX_VISIBILITY_PRESET hidden
	CXX_STANDARD_REQUIRED ON
    VISIBILITY_INLINES_HIDDEN ON
	POSITION_INDEPENDENT_CODE ON
)

if(BN_INTERNAL_BUILD)
	bn_plugin(debuggercore EXPORTS BN*Debugger* BN*DebugAdapter*)
	set(LIBRARY_OUTPUT_DIRECTORY_PATH "${BN_CORE_PLUGIN_DIR}")
else()
	set(LIBRARY_OUTPUT_DIRECTORY_PATH "${CMAKE_BINARY_DIR}/out/plugins")
endif()

set_target_properties(debuggercore PROPERTIES
		LIBRARY_OUTPUT_DIRECTORY ${LIBRARY_OUTPUT_DIRECTORY_PATH}
		RUNTIME_OUTPUT_DIRECTORY ${LIBRARY_OUTPUT_DIRECTORY_PATH}
		)

# This does not work right now
#bn_install_plugin(${PROJECT_NAME})

target_compile_definitions(debuggercore PRIVATE DEBUGGER_LIBRARY)

# LLVM_VERSION drives the versioned lldb library names below (e.g. liblldb.so.${LLVM_VERSION}),
# so it must be defined on every path -- including when LLDB_PATH is supplied directly via the
# environment (as the CI build does after extracting the lldb artifact). Keep it out of the
# LLDB_PATH-resolution branches.
set(LLVM_VERSION 22.1.8 CACHE STRING "Version of LLVM to use")
if(ASAN)
	# Require asan clang to prevent spurious use-after-poison reports
	set(LLVM_VERSION_DIR "${LLVM_VERSION}-asan")
else()
	set(LLVM_VERSION_DIR "${LLVM_VERSION}")
endif()

if(DEFINED ENV{LLDB_PATH})
	set(LLDB_PATH $ENV{LLDB_PATH})
endif()

if(NOT LLDB_PATH)
	if(DEFINED LLVM_PATH)
		set(LLDB_PATH ${LLVM_PATH})
	else()
		if(DEFINED ENV{LLVM_INSTALL_DIR})
			set(LLDB_PATH $ENV{LLVM_INSTALL_DIR}/${LLVM_VERSION_DIR})
		elseif(WIN32)
			set(LLDB_PATH $ENV{HOMEDRIVE}$ENV{HOMEPATH}/libclang/${LLVM_VERSION_DIR})
		else()
			set(LLDB_PATH $ENV{HOME}/libclang/${LLVM_VERSION_DIR})
		endif()
	endif()
endif()
message(STATUS "lldb: using install at ${LLDB_PATH}")

set(GDB_VERSION 17.2 CACHE STRING "Version of GDB to use")
if(DEFINED ENV{GDB_PATH})
	set(GDB_PATH "$ENV{GDB_PATH}" CACHE PATH "GDB install tree to bundle" FORCE)
endif()
if(WIN32)
	set(GDB_DEFAULT_PATH "$ENV{USERPROFILE}/GDB/${GDB_VERSION}")
else()
	set(GDB_DEFAULT_PATH "$ENV{HOME}/GDB/${GDB_VERSION}")
endif()
if(NOT GDB_PATH AND (EXISTS "${GDB_DEFAULT_PATH}/bin/gdb" OR EXISTS "${GDB_DEFAULT_PATH}/bin/gdb.exe"))
	set(GDB_PATH "${GDB_DEFAULT_PATH}" CACHE PATH "GDB install tree to bundle" FORCE)
endif()
set(GDB_PATH "${GDB_PATH}" CACHE PATH "GDB install tree to bundle (defaults to ~/GDB/${GDB_VERSION} when installed)")

if(GDB_PATH)
	if(NOT EXISTS "${GDB_PATH}/bin/gdb" AND NOT EXISTS "${GDB_PATH}/bin/gdb.exe")
		message(FATAL_ERROR "GDB_PATH does not contain bin/gdb or bin/gdb.exe: ${GDB_PATH}")
	endif()
	message(STATUS "gdb: bundling install from ${GDB_PATH}")
	file(GLOB_RECURSE GDB_INPUTS CONFIGURE_DEPENDS LIST_DIRECTORIES false "${GDB_PATH}/*")
	set(GDB_OUTPUTS)
	if(APPLE AND BN_INTERNAL_BUILD)
		get_filename_component(GDB_CONTENTS_DIRECTORY "${LIBRARY_OUTPUT_DIRECTORY_PATH}/../.." ABSOLUTE)
		set(GDB_PLUGIN_DIR "${GDB_CONTENTS_DIRECTORY}/MacOS/plugins")
		set(GDB_RESOURCE_DIR "${GDB_CONTENTS_DIRECTORY}/Resources/gdb")
		set(GDB_METADATA)
		list(APPEND GDB_OUTPUTS "${GDB_PLUGIN_DIR}/gdb")
		foreach(input IN LISTS GDB_INPUTS)
			file(RELATIVE_PATH relative "${GDB_PATH}" "${input}")
			if(relative MATCHES "^share/gdb/(.+)$")
				list(APPEND GDB_OUTPUTS "${GDB_RESOURCE_DIR}/${CMAKE_MATCH_1}")
			elseif(relative STREQUAL "COPYING")
				list(APPEND GDB_OUTPUTS "${GDB_RESOURCE_DIR}/${relative}")
				list(APPEND GDB_METADATA "${input}")
			endif()
		endforeach()
		set(GDB_COPY_METADATA)
		if(GDB_METADATA)
			set(GDB_COPY_METADATA COMMAND ${CMAKE_COMMAND} -E copy ${GDB_METADATA} "${GDB_RESOURCE_DIR}")
		endif()
		add_custom_command(OUTPUT ${GDB_OUTPUTS}
			COMMAND ${CMAKE_COMMAND} -E make_directory "${GDB_PLUGIN_DIR}" "${GDB_RESOURCE_DIR}"
			COMMAND ${CMAKE_COMMAND} -E copy "${GDB_PATH}/bin/gdb" "${GDB_PLUGIN_DIR}/gdb"
			COMMAND ${CMAKE_COMMAND} -E copy_directory "${GDB_PATH}/share/gdb" "${GDB_RESOURCE_DIR}"
			${GDB_COPY_METADATA}
			DEPENDS ${GDB_INPUTS}
			COMMENT "Bundling macOS GDB code and resources" VERBATIM)
	else()
		set(GDB_BUNDLE_DIRECTORY "${LIBRARY_OUTPUT_DIRECTORY_PATH}/gdb")
		foreach(input IN LISTS GDB_INPUTS)
			file(RELATIVE_PATH relative "${GDB_PATH}" "${input}")
			list(APPEND GDB_OUTPUTS "${GDB_BUNDLE_DIRECTORY}/${relative}")
		endforeach()
		add_custom_command(OUTPUT ${GDB_OUTPUTS}
			COMMAND ${CMAKE_COMMAND} -E copy_directory "${GDB_PATH}" "${GDB_BUNDLE_DIRECTORY}"
			DEPENDS ${GDB_INPUTS}
			COMMENT "Copying bundled GDB installation" VERBATIM)
	endif()
	add_custom_target(bundle_gdb DEPENDS ${GDB_OUTPUTS})
	add_dependencies(debuggercore bundle_gdb)
else()
	message(STATUS "gdb: no bundled install configured")
endif()

if (APPLE)
	find_library(lib_lldb NAMES lldb.${LLVM_VERSION} lldb PATHS ${LLDB_PATH}/lib REQUIRED NO_DEFAULT_PATH)
	target_link_libraries(debuggercore ${lib_lldb})
	target_include_directories(debuggercore PRIVATE ${LLDB_PATH}/include)
	set_property(TARGET debuggercore APPEND PROPERTY INSTALL_RPATH "@loader_path/lldb/lib")
	set_target_properties(debuggercore PROPERTIES
		BUILD_WITH_INSTALL_RPATH TRUE)
	set(MACOSX_RPATH TRUE)
#	The way we extract the lldb-build artifact zip file causes files to lose executable permissions.
#	Here, we add it back directly.
	file(
		COPY ${LLDB_PATH}/bin/lldb
		DESTINATION ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/bin
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	file(
		COPY ${LLDB_PATH}/bin/lldb-server
		DESTINATION ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/bin
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	file(
		COPY ${LLDB_PATH}/bin/debugserver
		DESTINATION ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/bin
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	file(
		COPY ${LLDB_PATH}/bin/lldb-argdumper
		DESTINATION ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/bin
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	file(
		COPY ${LLDB_PATH}/bin/darwin-debug
		DESTINATION ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/bin
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	file(
		COPY ${LLDB_PATH}/lib/liblldb.${LLVM_VERSION}.dylib
		DESTINATION ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/lib
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
elseif (UNIX)
	string(REGEX MATCH "^[0-9]+\.[0-9]+" LLVM_VERSION_MAJOR_MINOR ${LLVM_VERSION})
	if(NOT EXISTS ${LLDB_PATH}/lib/liblldb.so.${LLVM_VERSION_MAJOR_MINOR})
		file(
			COPY_FILE
				${LLDB_PATH}/lib/liblldb.so.${LLVM_VERSION}
				${LLDB_PATH}/lib/liblldb.so.${LLVM_VERSION_MAJOR_MINOR}
		)
	endif()
	find_library(lib_lldb NAMES liblldb.so.${LLVM_VERSION_MAJOR_MINOR} lldb PATHS ${LLDB_PATH}/lib REQUIRED NO_DEFAULT_PATH)
	target_link_libraries(debuggercore ${lib_lldb})
	target_include_directories(debuggercore PRIVATE ${LLDB_PATH}/include)
	set_property(TARGET debuggercore APPEND PROPERTY INSTALL_RPATH "\$ORIGIN/lldb/lib")
	set_target_properties(debuggercore PROPERTIES
		BUILD_WITH_INSTALL_RPATH TRUE)
	file(
		COPY
			${LLDB_PATH}/bin/lldb
			${LLDB_PATH}/bin/lldb-server
			${LLDB_PATH}/bin/lldb-argdumper
		DESTINATION
			${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/bin
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	file(
		COPY
			${LLDB_PATH}/lib/liblldb.so.${LLVM_VERSION_MAJOR_MINOR}
		DESTINATION
			${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/lib
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
else()
	find_library(lib_lldb NAMES liblldb PATHS ${LLDB_PATH}/lib REQUIRED NO_DEFAULT_PATH)
	target_link_libraries(debuggercore ${lib_lldb})
	target_include_directories(debuggercore PRIVATE ${LLDB_PATH}/include)
	add_custom_command(TARGET debuggercore PRE_LINK
			COMMAND ${CMAKE_COMMAND} -E echo "Copying LLDB Libs"
			COMMAND ${CMAKE_COMMAND} -E make_directory ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb
			COMMAND ${CMAKE_COMMAND} -E copy ${LLDB_PATH}/bin/lldb.exe ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb
			COMMAND ${CMAKE_COMMAND} -E copy ${LLDB_PATH}/bin/lldb-server.exe ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb
			COMMAND ${CMAKE_COMMAND} -E copy ${LLDB_PATH}/bin/lldb-argdumper.exe ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb
			COMMAND ${CMAKE_COMMAND} -E copy ${LLDB_PATH}/bin/liblldb.dll ${LIBRARY_OUTPUT_DIRECTORY_PATH}
			)
endif()

# FlatBuffers for the x2win RPC protocol (protocol/x2win.fbs), generated once at the top-level
# CMakeLists.txt and shared with x2winstub/CMakeLists.txt.
#
# Deliberately not target_link_libraries(debuggercore x2win_fbs): every other
# target_link_libraries() call on debuggercore in this file uses the plain (no PUBLIC/PRIVATE)
# signature, and CMake forbids mixing plain and keyword signatures for the same target anywhere
# in the project -- so a PRIVATE-only x2win_fbs link isn't an option here. Plain/public would
# instead propagate x2win_fbs's generated-header "source" to every downstream consumer of
# debuggercore (ui, cli), which fails to configure because that generated file, from their
# directory scope, isn't recognized as a build product (GENERATED doesn't propagate cross-directory
# pre-CMake 3.20 semantics). Depending on the include dir + generation step directly sidesteps
# target_link_libraries entirely, so it stays private to debuggercore without touching the
# project's existing plain-signature convention.
add_dependencies(debuggercore GENERATE_x2win_fbs)
target_include_directories(debuggercore PRIVATE
    $<TARGET_PROPERTY:x2win_fbs,INTERFACE_INCLUDE_DIRECTORIES>
    ${CMAKE_CURRENT_SOURCE_DIR}/../vendor/flatbuffers/include
)


if (WIN32)
	add_custom_command(TARGET debuggercore PRE_LINK
		COMMAND ${CMAKE_COMMAND} -E echo "Copying DbgEng DLLs"
		COMMAND ${CMAKE_COMMAND} -E copy_directory
			"${PROJECT_SOURCE_DIR}/adapters/dbgeng/"
			${LIBRARY_OUTPUT_DIRECTORY_PATH}/dbgeng
		)
endif()

if(APPLE)
	add_custom_command(TARGET debuggercore POST_BUILD
		COMMAND ${CMAKE_COMMAND} -E copy_directory ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-arm64 ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-arm64-signed
		COMMAND chmod +x ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-arm64-signed/*
		COMMAND codesign --deep --options runtime --entitlements ${PROJECT_SOURCE_DIR}/../test/entitlements.plist -s - ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-arm64-signed/*

		COMMAND ${CMAKE_COMMAND} -E copy_directory ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-x86_64 ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-x86_64-signed
		COMMAND chmod +x ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-x86_64-signed/*
		COMMAND codesign --deep --options runtime --entitlements ${PROJECT_SOURCE_DIR}/../test/entitlements.plist -s - ${PROJECT_SOURCE_DIR}/../test/binaries/Darwin-x86_64-signed/*
		)
endif()

# Add core unit tests if requested
option(BUILD_CORE_TESTS "Build core unit tests" OFF)
if(BUILD_CORE_TESTS)
    add_subdirectory(tests)
endif()
