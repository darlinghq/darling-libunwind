project(darling-libsystem_unwind)

cmake_minimum_required(VERSION 3.13)
enable_language(C ASM)

set(CMAKE_CXX_LINKER_PREFERENCE_PROPAGATES 0)
set(CMAKE_CXX_IMPLICIT_LINK_LIBRARIES "")
set(CMAKE_CXX_IMPLICIT_LINK_DIRECTORIES "")

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -D_LIBUNWIND_IS_NATIVE_ONLY -nostdinc -nostdinc++ -fno-rtti -fno-exceptions -funwind-tables -ggdb -O0")
# DARLING: -msse* is x86-only; gate by target arch.
# The SSE options are for the Intel slices only
darling_archs(_sse_archs FAMILY x86)
darling_xarch_flags(_sse_flags ARCHS ${_sse_archs} OPTIONS -msse -msse2 -msse3)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${_sse_flags}")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -w -nostdinc -fno-rtti -funwind-tables -ggdb -O0")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -D__DARWIN_UNIX03 -fPIC -w")
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -nostdlib -Wl,-flat_namespace -Wl,-undefined,suppress")

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/libunwind/src)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/libunwind/include)

set(LIBUNWIND_CXX_SOURCES
    libunwind/src/libunwind.cpp
    libunwind/src/Unwind-EHABI.cpp
    libunwind/src/Unwind-seh.cpp
	libunwind/src/Unwind_AppleExtras.cpp
)

set(LIBUNWIND_C_SOURCES
    libunwind/src/UnwindLevel1.c
    libunwind/src/UnwindLevel1-gcc-ext.c
    libunwind/src/Unwind-sjlj.c
)

set(LIBUNWIND_ASM_SOURCES
    libunwind/src/UnwindRegistersRestore.S
    libunwind/src/UnwindRegistersSave.S
)

set(LIBUNWIND_SOURCES
    ${LIBUNWIND_CXX_SOURCES}
    ${LIBUNWIND_C_SOURCES}
    ${LIBUNWIND_ASM_SOURCES}
)

set(DYLIB_INSTALL_NAME "/usr/lib/system/libunwind.dylib")
# the ppc assembly is written with %-prefixed register names, which the Mach-O assembler does not know
set_source_files_properties(libunwind/src/UnwindRegistersRestore.S libunwind/src/UnwindRegistersSave.S PROPERTIES PPC_PERCENT_REGISTERS TRUE)

add_circular(unwind FAT PPC PPC_STRICT
	PPC_SIBLINGS system_kernel system_c system_malloc system_pthread platform system_dyld compiler_rt keymgr macho
	# unwind tables, as the other slices have (-funwind-tables above): the unwinder steps out of its own frames; and
	# no C++ exceptions or run-time type information, as the other slices
	PPC_OPTIONS -D_LIBUNWIND_IS_NATIVE_ONLY -funwind-tables -fno-exceptions -fno-rtti
	SOURCES
		${LIBUNWIND_SOURCES}
	SIBLINGS
		system_c
		system_dyld
		keymgr
)
#target_link_libraries(unwind PRIVATE system_c keymgr)
#set_target_properties(unwind PROPERTIES LINKER_LANGUAGE C)
#make_fat(unwind)

include(darling_static_lib)
add_darling_static_library(unwind_static SOURCES ${LIBUNWIND_SOURCES})
set_target_properties(unwind_static PROPERTIES COMPILE_FLAGS "-DNDEBUG=1")
make_fat(unwind_static)

install(TARGETS unwind DESTINATION libexec/darling/usr/lib/system)
