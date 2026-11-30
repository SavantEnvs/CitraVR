# Injected after upstream's project(citra) via -DCMAKE_PROJECT_citra_INCLUDE (mayhem/build.sh), so the
# fuzz targets live in the mayhem/ layer without editing upstream CMake files. The target definitions
# are deferred to the end of the top-level CMakeLists.txt, when citra_core etc. exist.
set(MAYHEM_CMAKE_DIR "${CMAKE_CURRENT_LIST_DIR}")
cmake_language(DEFER CALL include "${MAYHEM_CMAKE_DIR}/fuzz_targets.cmake")
