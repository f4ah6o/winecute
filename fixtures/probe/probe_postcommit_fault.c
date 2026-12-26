#include <conio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <windows.h>

static void emit_out(const char *fmt, ...) {
  char buf[256];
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

int main(void) {
  emit_out("WINECUTE_POSTCOMMIT_FAULT_START\n");
  HMODULE hKb = GetModuleHandleA("kernelbase.dll");
  if (!hKb) {
    hKb = LoadLibraryA("kernelbase.dll");
  }
  if (!hKb) {
    hKb = GetModuleHandleA("kernel32.dll");
  }
  FARPROC fn = hKb ? GetProcAddress(hKb, "MulDiv") : NULL;
  if (!fn) {
    emit_out("ERROR: failed to resolve MulDiv\n");
    return 10;
  }

  /* Post-commit fault test: keep valid RSP so [RSP] is readable, push an
   * unmapped return address (0x1000), and jump to kernelbase.dll!MulDiv.
   * The runtime hook commits EAX/RSP/RIP=0x1000 (committed=1, delegated=0),
   * and the guest faults on instruction fetch at 0x1000 without replaying
   * the original MulDiv implementation. */
  __asm__ volatile(
      "mov $7, %%ecx\n\t"
      "mov $11, %%edx\n\t"
      "mov $3, %%r8d\n\t"
      "pushq $0x1000\n\t"
      "jmp *%0\n\t"
      :
      : "r"(fn)
      : "rcx", "rdx", "r8", "memory");

  emit_out("WINECUTE_POSTCOMMIT_FAULT_UNEXPECTED_RETURN\n");
  return 0;
}
