#include <conio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef int32_t(__cdecl *helper_fn_t)(int32_t, int32_t);

static void emit_out(const char *fmt, ...) {
  char buf[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n <= 0) return;
  size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
  buf[len] = '\0';
  HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
  if (hOut != NULL && hOut != INVALID_HANDLE_VALUE) {
    DWORD ft = GetFileType(hOut);
    if (ft == FILE_TYPE_PIPE || ft == FILE_TYPE_DISK) {
      DWORD written = 0;
      if (WriteFile(hOut, buf, (DWORD)len, &written, NULL) && written > 0) {
        return;
      }
    }
  }
  _cputs(buf);
}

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
  emit_out("WINECUTE_PROBE_START TRIAL_ID=%s SEED=%d ITERATIONS=%d BRANCH=%s\n",
           trial_id, seed, iterations, branch);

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
  emit_out("API_CALL kernel32.dll!MulDiv count=%d\n", iterations);

  /* Common dynamic DLL load exercised on both branches */
  const char *symbolName = (strcmp(branch, "b") == 0) ? "helper_alt" : "helper_mix";
  HMODULE hHelper = LoadLibraryA("probe_helper.dll");
  if (!hHelper) {
    unsigned long err = (unsigned long)GetLastError();
    emit_out("ERROR: failed to load probe_helper.dll (err=%lu)\n", err);
    return 2;
  }
  emit_out("DYNAMIC_LOAD probe_helper.dll\n");

  helper_fn_t fn = (helper_fn_t)GetProcAddress(hHelper, symbolName);
  if (!fn) {
    emit_out("ERROR: failed to resolve %s\n", symbolName);
    FreeLibrary(hHelper);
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
      emit_out("ERROR: failed to load probe_branch_b.dll (err=%lu)\n", err);
      return 6;
    }
    emit_out("DYNAMIC_LOAD probe_branch_b.dll\n");
    helper_fn_t bfn = (helper_fn_t)GetProcAddress(hBranchB, "branch_b_compute");
    if (!bfn) {
      emit_out("ERROR: failed to resolve branch_b_compute\n");
      FreeLibrary(hBranchB);
      return 7;
    }
    int32_t bval = bfn(mixed, seed);
    checksum = fnv1a_u32(checksum, (uint32_t)bval);
    FreeLibrary(hBranchB);
  }

  /* Negative dynamic load path: nonexistent optional existence-probe DLL must return NULL cleanly */
  HMODULE hMissing = LoadLibraryA("nonexistent_winecute_test.dll");
  if (hMissing != NULL) {
    emit_out("ERROR: nonexistent DLL unexpectedly loaded\n");
    FreeLibrary(hMissing);
    return 4;
  }
  emit_out("MISSING_LOAD nonexistent_winecute_test.dll\n");

  ULONGLONG t1 = GetTickCount64();
  if (t1 < t0) {
    emit_out("ERROR: non-monotonic GetTickCount64\n");
    return 5;
  }

  emit_out("MULDIV_CALLS=%d\n", iterations);
  emit_out("CHECKSUM=0x%08x\n", checksum);
  emit_out("WINECUTE_PROBE_DONE\n");
  return 0;
}
