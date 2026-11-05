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
	if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
		list(APPEND SOURCES
			adapters/ptrace/ptraceadapter.cpp
			adapters/ptrace/ptraceadapter.h
			adapters/ptrace/ptracearch.cpp
			adapters/ptrace/ptracearch.h
			adapters/ptrace/ptracecmdline.cpp
			adapters/ptrace/ptracecmdline.h
			adapters/ptrace/ptraceelf.cpp
			adapters/ptrace/ptraceelf.h
			adapters/ptrace/ptraceengine.cpp
			adapters/ptrace/ptraceengine.h
			adapters/ptrace/ptracemodule.cpp
			adapters/ptrace/ptracemodule.h
			adapters/ptrace/ptracesignal.cpp
			adapters/ptrace/ptracesignal.h
			adapters/ptrace/ptracestep.cpp
			adapters/ptrace/ptracestep.h
			adapters/ptrace/ptracesyscall.cpp
			adapters/ptrace/ptracesyscall.h
			)
	endif()
endif()

if(DEMO)
	add_library(debuggercore STATIC ${SOURCES})
else()
	add_library(debuggercore SHARED ${SOURCES})
endif()

target_link_libraries(debuggercore binaryninjaapi)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
	if(NOT TARGET elfio::elfio)
		add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../vendor/elfio ${CMAKE_CURRENT_BINARY_DIR}/elfio EXCLUDE_FROM_ALL)
	endif()
	target_link_libraries(debuggercore elfio::elfio)
endif()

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

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
	configure_file(${CMAKE_CURRENT_SOURCE_DIR}/../vendor/elfio/LICENSE.txt
		${LIBRARY_OUTPUT_DIRECTORY_PATH}/licenses/ELFIO.txt COPYONLY)
endif()

set_target_properties(debuggercore PROPERTIES
		LIBRARY_OUTPUT_DIRECTORY ${LIBRARY_OUTPUT_DIRECTORY_PATH}
		RUNTIME_OUTPUT_DIRECTORY ${LIBRARY_OUTPUT_DIRECTORY_PATH}
		)

# This does not work right now
#bn_install_plugin(${PROJECT_NAME})

target_compile_definitions(debuggercore PRIVATE DEBUGGER_LIBRARY)

# BN_LLVM_VERSION drives the versioned lldb library names below,
# so it must be defined on every path -- including when LLDB_PATH is supplied directly via the
# environment (as the CI build does after extracting the lldb artifact). Keep it out of the
# LLDB_PATH-resolution branches.
set(LLVM_VERSION 22.1.8 CACHE STRING "Version of LLVM to use")
set(LLVM_VERSION_SUFFIX "-binaryninja" CACHE STRING "LLVM shared library version suffix")
# LLVM's package config overwrites LLVM_VERSION with its suffixed package version.
if(NOT DEFINED BN_LLVM_VERSION)
	set(BN_LLVM_VERSION "${LLVM_VERSION}")
endif()
if(ASAN)
	# Require asan clang to prevent spurious use-after-poison reports
	set(LLVM_VERSION_DIR "${BN_LLVM_VERSION}-asan")
else()
	set(LLVM_VERSION_DIR "${BN_LLVM_VERSION}")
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

if (APPLE)
	find_library(lib_lldb NAMES lldb.${BN_LLVM_VERSION}${LLVM_VERSION_SUFFIX} lldb PATHS ${LLDB_PATH}/lib REQUIRED NO_DEFAULT_PATH)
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
		COPY ${LLDB_PATH}/lib/liblldb.${BN_LLVM_VERSION}${LLVM_VERSION_SUFFIX}.dylib
		DESTINATION ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/lib
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	if(NOT BN_INTERNAL_BUILD AND LLVM_VERSION_SUFFIX)
		# LLDB's subprocesses need these even when the host already loaded them.
		file(COPY
			"${LLDB_PATH}/lib/libclang-cpp.dylib"
			"${LLDB_PATH}/lib/libLLVM.dylib"
			DESTINATION "${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/lib")
	endif()
elseif (UNIX)
	string(REGEX MATCH "^[0-9]+\.[0-9]+" LLVM_VERSION_MAJOR_MINOR ${BN_LLVM_VERSION})
	if(NOT EXISTS ${LLDB_PATH}/lib/liblldb.so.${LLVM_VERSION_MAJOR_MINOR}${LLVM_VERSION_SUFFIX})
		file(
			COPY_FILE
				${LLDB_PATH}/lib/liblldb.so.${BN_LLVM_VERSION}${LLVM_VERSION_SUFFIX}
				${LLDB_PATH}/lib/liblldb.so.${LLVM_VERSION_MAJOR_MINOR}${LLVM_VERSION_SUFFIX}
		)
	endif()
	find_library(lib_lldb NAMES liblldb.so.${LLVM_VERSION_MAJOR_MINOR}${LLVM_VERSION_SUFFIX} lldb PATHS ${LLDB_PATH}/lib REQUIRED NO_DEFAULT_PATH)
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
			${LLDB_PATH}/lib/liblldb.so.${LLVM_VERSION_MAJOR_MINOR}${LLVM_VERSION_SUFFIX}
		DESTINATION
			${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/lib
		FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE
	)
	if(NOT BN_INTERNAL_BUILD AND LLVM_VERSION_SUFFIX)
		# LLDB's helpers resolve their shared dependencies in ../lib.
		file(COPY
			"${LLDB_PATH}/lib/libclang-cpp.so.${LLVM_VERSION_MAJOR_MINOR}${LLVM_VERSION_SUFFIX}"
			"${LLDB_PATH}/lib/libLLVM.so.${LLVM_VERSION_MAJOR_MINOR}${LLVM_VERSION_SUFFIX}"
			DESTINATION "${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/lib")
	endif()
else()
	find_library(lib_lldb NAMES liblldb PATHS ${LLDB_PATH}/lib REQUIRED NO_DEFAULT_PATH)
	target_link_libraries(debuggercore ${lib_lldb})
	target_include_directories(debuggercore PRIVATE ${LLDB_PATH}/include)

	set(LLDB_RUNTIME_FILES
		"${LLDB_PATH}/bin/Vector35.LLVM.manifest"
		"${LLDB_PATH}/bin/liblldb.dll")
	if(BN_INTERNAL_BUILD)
		# Internal builds place these next to binaryninja.exe
		get_filename_component(LLDB_RUNTIME_DIRECTORY "${LIBRARY_OUTPUT_DIRECTORY_PATH}" DIRECTORY)
	else()
		set(LLDB_RUNTIME_DIRECTORY "${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb")
		# Standalone builds need to copy LLVM too
		string(REGEX MATCH "^[0-9]+" LLVM_VERSION_MAJOR "${BN_LLVM_VERSION}")
		list(APPEND LLDB_RUNTIME_FILES "${LLDB_PATH}/bin/LLVM-${LLVM_VERSION_MAJOR}${LLVM_VERSION_SUFFIX}.dll")
	endif()
	add_custom_command(TARGET debuggercore PRE_LINK
			COMMAND ${CMAKE_COMMAND} -E echo "Copying LLDB Libs"
			COMMAND ${CMAKE_COMMAND} -E make_directory ${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb
			COMMAND ${CMAKE_COMMAND} -E copy_if_different ${LLDB_RUNTIME_FILES} "${LLDB_RUNTIME_DIRECTORY}"
			VERBATIM)
	foreach(LLDB_TOOL lldb lldb-server lldb-argdumper)
		add_custom_command(TARGET debuggercore PRE_LINK
				COMMAND ${CMAKE_COMMAND} -E copy_if_different "${LLDB_PATH}/bin/${LLDB_TOOL}.exe" "${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/${LLDB_TOOL}.exe"
				COMMAND ${CMAKE_COMMAND} -E copy_if_different "${LLDB_PATH}/bin/${LLDB_TOOL}.exe.config" "${LIBRARY_OUTPUT_DIRECTORY_PATH}/lldb/${LLDB_TOOL}.exe.config"
				VERBATIM)
	endforeach()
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

# The ptrace engine can be tested without linking or loading Binary Ninja.
option(BUILD_PTRACE_TESTS "Build the standalone ptrace engine regression tests" OFF)
if(BUILD_PTRACE_TESTS AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
	add_subdirectory(../test/ptrace_engine ${CMAKE_BINARY_DIR}/test/ptrace_engine)
endif()
