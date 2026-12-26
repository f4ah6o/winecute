#include <conio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef int (WINAPI *muldiv_fn_t)(int, int, int);

typedef struct {
  int32_t x;
  int32_t y;
  int32_t w;
  int32_t h;
  int32_t vx;
  int32_t vy;
  int32_t z;
  int32_t flags;
} GeomNode;

static GeomNode g_nodes[64];
static volatile int32_t g_mem_sink = 0;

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

static uint32_t xorshift32(uint32_t *state) {
  uint32_t x = *state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *state = x;
  return x;
}

int main(int argc, char **argv) {
  int32_t seed = 1337;
  int32_t entities = 1500;
  char branch[32] = "a"; /* "a" = low MulDiv frequency, "b" = high MulDiv frequency */
  char trial_id[128] = "default";

  FILE *fp = fopen("winecute_input.txt", "r");
  if (!fp) {
    fp = fopen("C:\\winecute_input.txt", "r");
  }
  if (fp) {
    long s_val = 1337;
    long e_val = 1500;
    char br_buf[32] = "a";
    char tid_buf[128] = "default";
    int n = fscanf(fp, "%127s %ld %ld %31s", tid_buf, &s_val, &e_val, br_buf);
    fclose(fp);
    if (n >= 4) {
      strncpy(trial_id, tid_buf, sizeof(trial_id) - 1);
      trial_id[sizeof(trial_id) - 1] = '\0';
      seed = (int32_t)s_val;
      entities = (int32_t)e_val;
      strncpy(branch, br_buf, sizeof(branch) - 1);
      branch[sizeof(branch) - 1] = '\0';
    }
  } else {
    if (argc > 1) seed = (int32_t)strtol(argv[1], NULL, 10);
    if (argc > 2) entities = (int32_t)strtol(argv[2], NULL, 10);
    if (argc > 3) {
      strncpy(branch, argv[3], sizeof(branch) - 1);
      branch[sizeof(branch) - 1] = '\0';
    }
    if (argc > 4) {
      strncpy(trial_id, argv[4], sizeof(trial_id) - 1);
      trial_id[sizeof(trial_id) - 1] = '\0';
    }
  }

  const int high_freq = (strcmp(branch, "b") == 0);
  const char *mode_label = high_freq ? "high" : "low";

  emit_out("WINECUTE_GEOM_START TRIAL_ID=%s SEED=%d ITERATIONS=%d BRANCH=%s\n",
           trial_id, seed, entities, branch);

  /* Resolve indirect MulDiv function pointer via GetProcAddress (non-IAT call site). */
  HMODULE hK32 = GetModuleHandleA("kernel32.dll");
  if (!hK32) {
    emit_out("ERROR: failed to get kernel32.dll handle\n");
    return 2;
  }
  volatile muldiv_fn_t indirect_muldiv = (muldiv_fn_t)(void *)GetProcAddress(hK32, "MulDiv");
  if (!indirect_muldiv) {
    emit_out("ERROR: failed to resolve kernel32!MulDiv\n");
    return 3;
  }

  uint32_t checksum = 2166136261U;
  uint32_t direct_calls = 0;
  uint32_t indirect_calls = 0;
  uint32_t visible_count = 0;
  uint32_t clipped_count = 0;

  /* Calibration & Win64 LastError preservation check (target tuple (31, 47, 13) for single-call perturbation). */
  SetLastError(0x24681357U);
  int32_t cal = MulDiv(31, 47, 13);
  direct_calls++;
  DWORD err_after = GetLastError();
  if (err_after != 0x24681357U) {
    emit_out("ERROR: LAST_ERROR_CLOBBERED err=0x%08lx\n", (unsigned long)err_after);
    return 4;
  }
  checksum = fnv1a_u32(checksum, (uint32_t)cal);

  /* Initialize 64-entry GeomNode ring buffer deterministically from seed. */
  uint32_t rng = ((uint32_t)seed * 2654435761U) ^ 0x9e3779b9U;
  if (rng == 0) rng = 0x12345678U;
  for (int i = 0; i < 64; i++) {
    g_nodes[i].x = (int32_t)(xorshift32(&rng) % 2400U) - 600;
    g_nodes[i].y = (int32_t)(xorshift32(&rng) % 1600U) - 400;
    g_nodes[i].w = (int32_t)(xorshift32(&rng) % 240U) + 16;
    g_nodes[i].h = (int32_t)(xorshift32(&rng) % 180U) + 16;
    g_nodes[i].vx = (int32_t)(xorshift32(&rng) % 31U) - 15;
    g_nodes[i].vy = (int32_t)(xorshift32(&rng) % 29U) - 14;
    g_nodes[i].z = (int32_t)(xorshift32(&rng) % 128U) + 32;
    g_nodes[i].flags = (int32_t)(xorshift32(&rng) & 0xffU);
  }

  const int32_t vp_x0 = 0;
  const int32_t vp_y0 = 0;
  const int32_t vp_x1 = 1280;
  const int32_t vp_y1 = 720;
  int32_t cam_x = (seed & 0xff) - 128;
  int32_t cam_y = ((seed >> 8) & 0xff) - 128;

  for (int32_t i = 0; i < entities; i++) {
    GeomNode *node = &g_nodes[i & 63];
    const GeomNode *nbr = &g_nodes[(i + 17) & 63];

    /* Integer physics & memory-access step over ring buffer */
    node->x += node->vx + ((nbr->x - node->x) >> 6);
    node->y += node->vy + ((nbr->y - node->y) >> 6);
    if (node->x < -800 || node->x > 2200) node->vx = -node->vx;
    if (node->y < -600 || node->y > 1400) node->vy = -node->vy;
    node->z = ((node->z + (i & 7) + 1) & 255) + 24;

    if (!high_freq) {
      /* Low-frequency mode: additional integer/memory neighbor smoothing work between MulDiv calls */
      int32_t accum = 0;
      for (int k = 1; k <= 8; k++) {
        const GeomNode *p = &g_nodes[(i + k * 5) & 63];
        accum += ((p->x ^ p->y) >> 3) + (p->w - p->h);
      }
      node->flags = (node->flags ^ accum) & 0xffff;
      g_mem_sink = accum;
    }

    int32_t scale_num = 128 + ((i + node->flags) & 63);
    int32_t scale_den = node->z;

    /* Call site 1 & 2 (direct MulDiv): world-to-screen coordinate transform */
    int32_t sx = MulDiv(node->x - cam_x, scale_num, scale_den);
    direct_calls++;
    int32_t sy = MulDiv(node->y - cam_y, scale_num, scale_den);
    direct_calls++;

    /* Viewport rectangle clipping against [0, 0, 1280, 720] */
    int32_t rx0 = sx;
    int32_t ry0 = sy;
    int32_t rx1 = sx + node->w;
    int32_t ry1 = sy + node->h;

    int32_t cx0 = rx0 < vp_x0 ? vp_x0 : rx0;
    int32_t cy0 = ry0 < vp_y0 ? vp_y0 : ry0;
    int32_t cx1 = rx1 > vp_x1 ? vp_x1 : rx1;
    int32_t cy1 = ry1 > vp_y1 ? vp_y1 : ry1;

    int32_t clip_ratio = 0;
    if (cx1 > cx0 && cy1 > cy0) {
      visible_count++;
      int32_t cw = cx1 - cx0;
      int32_t ch = cy1 - cy0;
      if (cw < node->w || ch < node->h) {
        clipped_count++;
        /* Call site 3 (conditional direct MulDiv): data-dependent partial-clip coverage ratio */
        int32_t orig_area = node->w * node->h;
        clip_ratio = MulDiv(cw * 1000, ch, orig_area > 0 ? orig_area : 1);
        direct_calls++;
      } else {
        clip_ratio = 1000;
      }
    }

    /* Call site 4 (indirect MulDiv via GetProcAddress pointer) */
    int32_t lod_val = 0;
    if (high_freq || ((i & 3) == 0)) {
      lod_val = indirect_muldiv(node->w + node->h, scale_num, scale_den + 1);
      indirect_calls++;
    }

    /* Extra perspective depth pass in high-frequency mode for visible entities */
    int32_t depth_metric = 0;
    if (high_freq && clip_ratio > 0) {
      int32_t d1 = indirect_muldiv(sx ^ sy, clip_ratio + 1, node->z + 7);
      indirect_calls++;
      int32_t d2 = MulDiv(d1 + lod_val, 37, (node->w & 31) + 5);
      direct_calls++;
      depth_metric = d1 ^ d2;
    }

    cam_x += ((sx - cam_x) >> 10);
    cam_y += ((sy - cam_y) >> 10);

    uint32_t mix = (uint32_t)sx ^ ((uint32_t)sy << 1) ^ (uint32_t)(clip_ratio * 3) ^
                   (uint32_t)lod_val ^ (uint32_t)depth_metric ^ (uint32_t)node->flags;
    checksum = fnv1a_u32(checksum, mix);
  }

  uint32_t total_calls = direct_calls + indirect_calls;
  emit_out("GEOM_SUMMARY MODE=%s ENTITIES=%d VISIBLE=%u CLIPPED=%u DIRECT_CALLS=%u INDIRECT_CALLS=%u\n",
           mode_label, entities, visible_count, clipped_count, direct_calls, indirect_calls);
  emit_out("MULDIV_CALLS=%u\n", total_calls);
  emit_out("CHECKSUM=0x%08x\n", checksum);
  emit_out("WINECUTE_GEOM_DONE\n");
  return 0;
}
