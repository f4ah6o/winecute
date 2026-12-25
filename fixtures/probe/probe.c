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
  int32_t seed = 42;
  int32_t iterations = 100000;
  char branch[32] = "a";
  char trial_id[128] = "default";

  /* Allow deterministic input injection via C:\winecute_input.txt (for browser runners
   * without CLI argv forwarding) while preserving CLI argv support on host Wine. */
  FILE *fp = fopen("winecute_input.txt", "r");
  if (!fp) {
    fp = fopen("C:\\winecute_input.txt", "r");
  }
  if (fp) {
    long s_val = 42;
    long it_val = 100000;
    char br_buf[32] = "a";
    char tid_buf[128] = "default";
    int n = fscanf(fp, "%127s %ld %ld %31s", tid_buf, &s_val, &it_val, br_buf);
    fclose(fp);
    if (n >= 4) {
      strncpy(trial_id, tid_buf, sizeof(trial_id) - 1);
      trial_id[sizeof(trial_id) - 1] = '\0';
      seed = (int32_t)s_val;
      iterations = (int32_t)it_val;
      strncpy(branch, br_buf, sizeof(branch) - 1);
      branch[sizeof(branch) - 1] = '\0';
    }
  } else {
    if (argc > 1) seed = (int32_t)strtol(argv[1], NULL, 10);
    if (argc > 2) iterations = (int32_t)strtol(argv[2], NULL, 10);
    if (argc > 3) {
      strncpy(branch, argv[3], sizeof(branch) - 1);
      branch[sizeof(branch) - 1] = '\0';
    }
    if (argc > 4) {
      strncpy(trial_id, argv[4], sizeof(trial_id) - 1);
      trial_id[sizeof(trial_id) - 1] = '\0';
    }
  }

  /* Emit guest start marker immediately for chunk-safe firstResponseMs measurement */
  printf("WINECUTE_PROBE_START TRIAL_ID=%s SEED=%d ITERATIONS=%d BRANCH=%s\n",
         trial_id, seed, iterations, branch);
  fflush(stdout);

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

  /* Common dynamic DLL load exercised on both branches */
  const char *symbolName = (strcmp(branch, "b") == 0) ? "helper_alt" : "helper_mix";
  HMODULE hHelper = LoadLibraryA("probe_helper.dll");
  if (!hHelper) {
    unsigned long err = (unsigned long)GetLastError();
    printf("ERROR: failed to load probe_helper.dll (err=%lu)\n", err);
    fprintf(stderr, "ERROR: failed to load probe_helper.dll (err=%lu)\n", err);
    fflush(stdout);
    fflush(stderr);
    return 2;
  }
  printf("DYNAMIC_LOAD probe_helper.dll\n");

  helper_fn_t fn = (helper_fn_t)GetProcAddress(hHelper, symbolName);
  if (!fn) {
    printf("ERROR: failed to resolve %s\n", symbolName);
    fprintf(stderr, "ERROR: failed to resolve %s\n", symbolName);
    FreeLibrary(hHelper);
    fflush(stdout);
    fflush(stderr);
    return 3;
  }
  int32_t mixed = fn(acc, seed);
  checksum = fnv1a_u32(checksum, (uint32_t)mixed);
  FreeLibrary(hHelper);

  /* Branch-B-only dynamic DLL load: distinguishes training branch (a) from replay branch (b) */
  if (strcmp(branch, "b") == 0) {
    HMODULE hBranchB = LoadLibraryA("probe_branch_b.dll");
    if (!hBranchB) {
      unsigned long err = (unsigned long)GetLastError();
      printf("ERROR: failed to load probe_branch_b.dll (err=%lu)\n", err);
      fprintf(stderr, "ERROR: failed to load probe_branch_b.dll (err=%lu)\n", err);
      fflush(stdout);
      fflush(stderr);
      return 6;
    }
    printf("DYNAMIC_LOAD probe_branch_b.dll\n");
    helper_fn_t bfn = (helper_fn_t)GetProcAddress(hBranchB, "branch_b_compute");
    if (!bfn) {
      printf("ERROR: failed to resolve branch_b_compute\n");
      fprintf(stderr, "ERROR: failed to resolve branch_b_compute\n");
      FreeLibrary(hBranchB);
      fflush(stdout);
      fflush(stderr);
      return 7;
    }
    int32_t bval = bfn(mixed, seed);
    checksum = fnv1a_u32(checksum, (uint32_t)bval);
    FreeLibrary(hBranchB);
  }

  /* Negative dynamic load path: nonexistent optional existence-probe DLL must return NULL cleanly */
  HMODULE hMissing = LoadLibraryA("nonexistent_winecute_test.dll");
  if (hMissing != NULL) {
    printf("ERROR: nonexistent DLL unexpectedly loaded\n");
    fprintf(stderr, "ERROR: nonexistent DLL unexpectedly loaded\n");
    FreeLibrary(hMissing);
    fflush(stdout);
    fflush(stderr);
    return 4;
  }
  printf("MISSING_LOAD nonexistent_winecute_test.dll\n");

  ULONGLONG t1 = GetTickCount64();
  if (t1 < t0) {
    printf("ERROR: non-monotonic GetTickCount64\n");
    fprintf(stderr, "ERROR: non-monotonic GetTickCount64\n");
    fflush(stdout);
    fflush(stderr);
    return 5;
  }

  printf("MULDIV_CALLS=%d\n", iterations);
  printf("CHECKSUM=0x%08x\n", checksum);
  printf("WINECUTE_PROBE_DONE\n");
  fflush(stdout);
  return 0;
}
