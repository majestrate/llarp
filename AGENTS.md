# llarpd agents file 

Rules:

* C++20 is the standard currently used by this project
* this is a cmake project, run unit tests with make check after setting up the build directory
* run ./contrib/format.sh to format the code before committing
* unit tests MUST pass before committing
* code MUST compile without errors before committing
* code MUST compile with warnings as errors before committing
* code MUST pass clang-tidy before committing
* code MUST be formatted with ./contrib/format.sh before committing
* ALL builds MUST use -DCMAKE_BUILD_TYPE=Debug when testing changes
* ALWAYS prefer coroutines over using a blocking call or mutex / lock
