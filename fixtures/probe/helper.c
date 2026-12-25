#include <stdint.h>

__declspec(dllexport) int32_t __cdecl helper_mix(int32_t a, int32_t b) {
  return (a * 31) ^ (b + 17);
}

__declspec(dllexport) int32_t __cdecl helper_alt(int32_t a, int32_t b) {
  return (a * 131) + (b ^ 0x5a5a);
}
