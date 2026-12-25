#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef int32_t(__cdecl *helper_fn_t)(int32_t, int32_t);

static uint32_t fnv1a_u32(uint32_t h, uint32_t v) {
  h ^= (v & 0xffU);
  h *= 16777619U;
  h ^= ((v >> 8) & 0xffU);
  h *= 16777619U;
  h ^= ((v >> 16) & 0xffU);
  h *= 16777619U;
  h ^= ((v >> 24) & 0xffU);
  h *= 16777619U;
  return h;
}

int main(int argc, char **argv) {
  /* Runtime inputs prevent compiler constant folding of MulDiv calls */
  int32_t seed = (argc > 1) ? (int32_t)strtol(argv[1], NULL, 10) : 42;
  int32_t iterations = (argc > 2) ? (int32_t)strtol(argv[2], NULL, 10) : 100000;
  const char *branch = (argc > 3) ? argv[3] : "a";

  uint32_t checksum = 2166136261U;
  int32_t acc = seed;

  /* Unreplaced Win32 API call: verify GetTickCount64 is callable and monotonic */
  ULONGLONG t0 = GetTickCount64();

  /* Hot kernel32!MulDiv workload */
  for (int32_t i = 1; i <= iterations; i++) {
    int32_t a = acc ^ (i * 2654435761);
    int32_t b = (i % 997) - 498;
    int32_t c = (i % 251) + 1;
    int32_t r = MulDiv(a, b, c);
    checksum = fnv1a_u32(checksum, (uint32_t)r);
    acc = r ^ i;
  }
  printf("API_CALL kernel32.dll!MulDiv count=%d\n", iterations);

  /* Conditional dynamic DLL load: trace vs replay can exercise different branches */
  const char *symbolName = (strcmp(branch, "b") == 0) ? "helper_alt" : "helper_mix";
  HMODULE hHelper = LoadLibraryA("probe_helper.dll");
  if (!hHelper) {
    fprintf(stderr, "ERROR: failed to load probe_helper.dll (err=%lu)\n", (unsigned long)GetLastError());
    return 2;
  }
  printf("DYNAMIC_LOAD probe_helper.dll\n");

  helper_fn_t fn = (helper_fn_t)GetProcAddress(hHelper, symbolName);
  if (!fn) {
    fprintf(stderr, "ERROR: failed to resolve %s\n", symbolName);
    FreeLibrary(hHelper);
    return 3;
  }
  int32_t mixed = fn(acc, seed);
  checksum = fnv1a_u32(checksum, (uint32_t)mixed);
  FreeLibrary(hHelper);

  /* Negative dynamic load path: nonexistent DLL must return NULL cleanly */
  HMODULE hMissing = LoadLibraryA("nonexistent_winecute_test.dll");
  if (hMissing != NULL) {
    fprintf(stderr, "ERROR: nonexistent DLL unexpectedly loaded\n");
    FreeLibrary(hMissing);
    return 4;
  }
  printf("MISSING_LOAD nonexistent_winecute_test.dll\n");

  ULONGLONG t1 = GetTickCount64();
  if (t1 < t0) {
    fprintf(stderr, "ERROR: non-monotonic GetTickCount64\n");
    return 5;
  }

  printf("MULDIV_CALLS=%d\n", iterations);
  printf("CHECKSUM=0x%08x\n", checksum);
  printf("WINECUTE_PROBE_DONE\n");
  return 0;
}
