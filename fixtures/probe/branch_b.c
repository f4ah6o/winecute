#include <stdint.h>

__declspec(dllexport) int32_t __cdecl branch_b_compute(int32_t acc, int32_t seed) {
  uint32_t x = (uint32_t)acc ^ ((uint32_t)seed * 2654435761U);
  x = (x << 7) | (x >> 25);
  return (int32_t)(x ^ 0x13572468U);
}
