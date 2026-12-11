/*
  Dummy shared library (.dll / .so / .dylib) used by integration tests to verify
  multi-refcount remote dynamic library unloading.
*/
#if defined(_WIN32)
#  include <windows.h>
extern "C" __declspec(dllexport) int unlocker_test_plugin_ping() { return 42; }
BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }
#else
extern "C" int unlocker_test_plugin_ping() { return 42; }
#endif
