set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreadedDLL)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
# CMake 4.4 also queries the C runtime flag for assembly, where it has no effect.
set(CMAKE_ASM_NASM_COMPILE_OPTIONS_MSVC_RUNTIME_LIBRARY_MultiThreadedDLL "")
