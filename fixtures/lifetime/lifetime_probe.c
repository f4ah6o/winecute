/*
 * Custom Win64 PE fixture for winecute Round 8:
 * Same-core / same-process kwemu_entry PC lifetime & live prologue invalidation E2E.
 *
 * Scenarios (selected via branch = 'a' or 'b' in C:\winecute_input.txt or argv[3]):
 *   - branch 'a' (unmap_remap):
 *       1. Test invalid/non-executable PC registration rejections (null, unmapped, RW non-exec).
 *       2. VirtualAlloc 64KB region A -> copy Stub A (genuine MulDiv) -> VirtualProtect RX.
 *       3. Register region A as kwemu_entry PC (owner 101), test duplicate bind rejection,
 *          run N calls -> legitimate non-trap MoonBit Wasm delegation.
 *       4. VirtualFree(regionA, 0, MEM_RELEASE) -> host invalidate_pages clears registered PC.
 *          (Never calls during unmapped window.)
 *       5. VirtualAlloc(regionA, 65536, ...) forcing EXACT SAME VA reuse -> copy Stub B
 *          (IDENTICAL 8-byte prologue to Stub A, but returns MulDiv(a,b,c) ^ 0x13572468)
 *          -> VirtualProtect RX -> run N calls WITHOUT re-registering.
 *          Must execute Stub B in normal guest path (0 stale Wasm calls) matching Wine64 oracle.
 *       6. VirtualFree(regionB) -> VirtualAlloc(regionA, ...) -> copy Stub A -> VirtualProtect RX
 *          -> legitimately re-register owner C (owner 102, generation 2) -> run N calls
 *          -> delegation resumes -> VirtualFree -> teardown.
 *   - branch 'b' (prologue_mutate):
 *       1. VirtualAlloc 64KB RWX region (opt-in test-only fixture; no global W^X relaxation)
 *          -> copy Stub A -> Register owner 201 -> run N calls (delegated, 0 mismatches).
 *       2. Overwrite region in-place with Stub A2 (2-byte NOP prefix + Stub A: lawful equivalent
 *          MulDiv, DIFFERENT 8-byte prologue) -> FlushInstructionCache -> emit timestamp +
 *          before/after 8-byte hex.
 *       3. Run 1 trigger call -> observes prologue_mismatch, immediate clear, normal guest fallback
 *          matching Wine64 oracle, 0 Wasm calls.
 *       4. Run N subsequent calls -> proves NO revival of cleared registration (0 Wasm calls,
 *          prologueMismatches stays 1).
 *       5. Legitimately re-register owner 202 (generation 2) on mutated prologue -> run N calls
 *          -> delegation resumes -> VirtualFree -> teardown.
 *
 * Scoped strictly to this custom Win64 PE fixture. Do NOT extrapolate to general Windows games.
 */

#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int32_t (__stdcall *muldiv_fn_t)(int32_t a, int32_t b, int32_t c);

/*
 * Stub A (25 bytes): genuine Win64 MulDiv(ecx=a, edx=b, r8d=c) for positive a, b, c > 0.
 *   48 63 c1        movsxd rax, ecx
 *   48 63 d2        movsxd rdx, edx
 *   48 0f af c2     imul rax, rdx
 *   45 89 c1        mov r9d, r8d
 *   41 d1 e9        shr r9d, 1
 *   4c 01 c8        add rax, r9
 *   48 99           cqo
 *   4d 63 c0        movsxd r8, r8d
 *   49 f7 f8        idiv r8
 *   c3              ret
 * 8-byte prologue: 4863c14863d2480f
 */
static const uint8_t STUB_A[28] = {
    0x48, 0x63, 0xc1,
    0x48, 0x63, 0xd2,
    0x48, 0x0f, 0xaf, 0xc2,
    0x45, 0x89, 0xc1,
    0x41, 0xd1, 0xe9,
    0x4c, 0x01, 0xc8,
    0x48, 0x99,
    0x4d, 0x63, 0xc0,
    0x49, 0xf7, 0xf8,
    0xc3
};

/*
 * Stub B (30 bytes): IDENTICAL 8-byte prologue (4863c14863d2480f) to Stub A,
 * returns MulDiv(a, b, c) ^ 0x13572468 so stale Wasm delegation would diverge from Wine64 oracle.
 */
static const uint8_t STUB_B[33] = {
    0x48, 0x63, 0xc1,
    0x48, 0x63, 0xd2,
    0x48, 0x0f, 0xaf, 0xc2,
    0x45, 0x89, 0xc1,
    0x41, 0xd1, 0xe9,
    0x4c, 0x01, 0xc8,
    0x48, 0x99,
    0x4d, 0x63, 0xc0,
    0x49, 0xf7, 0xf8,
    0x35, 0x68, 0x24, 0x57, 0x13,
    0xc3
};

/*
 * Stub A2 (30 bytes): lawful equivalent MulDiv with DIFFERENT 8-byte prologue (90904863c14863d2).
 *   90 90           nop; nop
 *   <STUB_A>
 */
static const uint8_t STUB_A2[30] = {
    0x90, 0x90,
    0x48, 0x63, 0xc1,
    0x48, 0x63, 0xd2,
    0x48, 0x0f, 0xaf, 0xc2,
    0x45, 0x89, 0xc1,
    0x41, 0xd1, 0xe9,
    0x4c, 0x01, 0xc8,
    0x48, 0x99,
    0x4d, 0x63, 0xc0,
    0x49, 0xf7, 0xf8,
    0xc3
};

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    if (x == 0) x = 0x6d2b79f5u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static uint32_t mix_hash(uint32_t h, uint32_t v) {
    h ^= v + 0x9e3779b9u + (h << 6) + (h >> 2);
    return h;
}

static void format_hex8(const uint8_t *p, char out[17]) {
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        out[i * 2] = HEX[(p[i] >> 4) & 0xf];
        out[i * 2 + 1] = HEX[p[i] & 0xf];
    }
    out[16] = '\0';
}

static uint32_t run_batch(muldiv_fn_t fn, uint32_t *rng, int count, uint32_t *total_calls) {
    uint32_t h = 0x811c9dc5u;
    for (int i = 0; i < count; i++) {
        int32_t a = (int32_t)(xorshift32(rng) % 50000u) + 1;
        int32_t b = (int32_t)(xorshift32(rng) % 50000u) + 1;
        int32_t c = (int32_t)(xorshift32(rng) % 4093u) + 1;
        int32_t r = fn(a, b, c);
        h = mix_hash(h, (uint32_t)r);
        (*total_calls)++;
    }
    return h;
}

static void emit_cmd(const char *line) {
    printf("%s\n", line);
    fflush(stdout);
}

static int run_unmap_remap(const char *trial_id, uint32_t seed, int calls_per_phase) {
    DWORD pid = GetCurrentProcessId();
    uintptr_t img_base = (uintptr_t)GetModuleHandleA(NULL);
    uintptr_t img_end = img_base + 0x100000u;
    uint32_t rng = seed ? seed : 1337u;
    uint32_t total_calls = 0;
    uint32_t overall_hash = 0x243f6a88u;
    char cmd[256];
    char hex_a[17], hex_b[17], hex_c[17];

    printf("WINECUTE_LIFETIME_START TRIAL_ID=%s SEED=%u ITERATIONS=%d BRANCH=a\n",
           trial_id, seed, calls_per_phase);
    printf("LIFETIME_META PID=%lu SCENARIO=unmap_remap\n", (unsigned long)pid);
    fflush(stdout);

    /* Phase 0: Invalid / non-executable PC registration attempts must be safely rejected */
    emit_cmd("WINECUTE_LIFETIME_CMD REGISTER_EXPECT_REJECT null_pc 901 0x0");
    emit_cmd("WINECUTE_LIFETIME_CMD REGISTER_EXPECT_REJECT unmapped_pc 902 0x10000");

    uint8_t *rw_page = (uint8_t *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rw_page) {
        fprintf(stderr, "ERROR: VirtualAlloc rw_page failed\n");
        return 10;
    }
    memcpy(rw_page, STUB_A, sizeof(STUB_A));
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD REGISTER_EXPECT_REJECT non_exec_rw 903 0x%llx",
             (unsigned long long)(uintptr_t)rw_page);
    emit_cmd(cmd);
    VirtualFree(rw_page, 0, MEM_RELEASE);

    /* Phase 1: Map region A (Stub A), VirtualProtect RX, register owner 101, run delegated batch */
    uint8_t *region_a = (uint8_t *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!region_a) {
        fprintf(stderr, "ERROR: VirtualAlloc region_a failed\n");
        return 11;
    }
    memcpy(region_a, STUB_A, sizeof(STUB_A));
    format_hex8(region_a, hex_a);
    DWORD old_prot = 0;
    if (!VirtualProtect(region_a, 65536, PAGE_EXECUTE_READ, &old_prot)) {
        fprintf(stderr, "ERROR: VirtualProtect RX region_a failed\n");
        return 12;
    }
    FlushInstructionCache(GetCurrentProcess(), region_a, sizeof(STUB_A));

    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD REGISTER owner_a 101 0x%llx 0x%llx 0x%llx",
             (unsigned long long)(uintptr_t)region_a,
             (unsigned long long)img_base,
             (unsigned long long)img_end);
    emit_cmd(cmd);

    /* Duplicate bind while already bound must be rejected */
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD REGISTER_EXPECT_REJECT already_bound 904 0x%llx",
             (unsigned long long)(uintptr_t)region_a);
    emit_cmd(cmd);

    uint32_t h1 = run_batch((muldiv_fn_t)(void *)region_a, &rng, calls_per_phase, &total_calls);
    overall_hash = mix_hash(overall_hash, h1);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_owner_a_calls 0x%llx",
             (unsigned long long)(uintptr_t)region_a);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=owner_a_delegated PC=0x%llx PROLOGUE=%s CALLS=%d CHECKSUM=0x%08x\n",
           (unsigned long long)(uintptr_t)region_a, hex_a, calls_per_phase, h1);
    fflush(stdout);

    /* Phase 2: Unmap region A (never call during unmapped window) */
    uintptr_t target_va = (uintptr_t)region_a;
    if (!VirtualFree(region_a, 0, MEM_RELEASE)) {
        fprintf(stderr, "ERROR: VirtualFree region_a failed\n");
        return 13;
    }
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_unmap_a 0x%llx",
             (unsigned long long)target_va);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=unmap_a PC=0x%llx UNMAPPED=1\n", (unsigned long long)target_va);
    fflush(stdout);

    /* Phase 3: Remap region B forcing EXACT SAME VA reuse with IDENTICAL 8-byte prologue (Stub B) */
    uint8_t *region_b = (uint8_t *)VirtualAlloc((LPVOID)target_va, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    int reused_exact_va = (region_b != NULL && (uintptr_t)region_b == target_va) ? 1 : 0;
    if (!region_b) {
        printf("LIFETIME_PHASE NAME=remap_b_same_va TARGET_PC=0x%llx ACTUAL_PC=0x0 REUSED_EXACT_VA=0\n",
               (unsigned long long)target_va);
        fflush(stdout);
        return 14;
    }
    memcpy(region_b, STUB_B, sizeof(STUB_B));
    format_hex8(region_b, hex_b);
    if (!VirtualProtect(region_b, 65536, PAGE_EXECUTE_READ, &old_prot)) {
        fprintf(stderr, "ERROR: VirtualProtect RX region_b failed\n");
        return 15;
    }
    FlushInstructionCache(GetCurrentProcess(), region_b, sizeof(STUB_B));

    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_remap_b_before_calls 0x%llx",
             (unsigned long long)(uintptr_t)region_b);
    emit_cmd(cmd);

    uint32_t h2 = run_batch((muldiv_fn_t)(void *)region_b, &rng, calls_per_phase, &total_calls);
    overall_hash = mix_hash(overall_hash, h2);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_remap_b_calls 0x%llx",
             (unsigned long long)(uintptr_t)region_b);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=remap_b_unregistered TARGET_PC=0x%llx ACTUAL_PC=0x%llx REUSED_EXACT_VA=%d PROLOGUE=%s IDENTICAL_PROLOGUE=%d CALLS=%d CHECKSUM=0x%08x\n",
           (unsigned long long)target_va,
           (unsigned long long)(uintptr_t)region_b,
           reused_exact_va,
           hex_b,
           strcmp(hex_a, hex_b) == 0 ? 1 : 0,
           calls_per_phase,
           h2);
    fflush(stdout);

    /* Phase 4: Unmap B, remap C (Stub A) at exact same VA, legitimately re-register owner 102 */
    if (!VirtualFree(region_b, 0, MEM_RELEASE)) {
        fprintf(stderr, "ERROR: VirtualFree region_b failed\n");
        return 16;
    }
    uint8_t *region_c = (uint8_t *)VirtualAlloc((LPVOID)target_va, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    int reused_c_va = (region_c != NULL && (uintptr_t)region_c == target_va) ? 1 : 0;
    if (!region_c) {
        fprintf(stderr, "ERROR: VirtualAlloc region_c failed\n");
        return 17;
    }
    memcpy(region_c, STUB_A, sizeof(STUB_A));
    format_hex8(region_c, hex_c);
    if (!VirtualProtect(region_c, 65536, PAGE_EXECUTE_READ, &old_prot)) {
        fprintf(stderr, "ERROR: VirtualProtect RX region_c failed\n");
        return 18;
    }
    FlushInstructionCache(GetCurrentProcess(), region_c, sizeof(STUB_A));

    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD REGISTER owner_c 102 0x%llx 0x%llx 0x%llx",
             (unsigned long long)(uintptr_t)region_c,
             (unsigned long long)img_base,
             (unsigned long long)img_end);
    emit_cmd(cmd);

    uint32_t h3 = run_batch((muldiv_fn_t)(void *)region_c, &rng, calls_per_phase, &total_calls);
    overall_hash = mix_hash(overall_hash, h3);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_owner_c_calls 0x%llx",
             (unsigned long long)(uintptr_t)region_c);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=owner_c_reregistered TARGET_PC=0x%llx ACTUAL_PC=0x%llx REUSED_EXACT_VA=%d PROLOGUE=%s CALLS=%d CHECKSUM=0x%08x\n",
           (unsigned long long)target_va,
           (unsigned long long)(uintptr_t)region_c,
           reused_c_va,
           hex_c,
           calls_per_phase,
           h3);
    fflush(stdout);

    VirtualFree(region_c, 0, MEM_RELEASE);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_final_unmap 0x%llx",
             (unsigned long long)target_va);
    emit_cmd(cmd);

    printf("CHECKSUM=0x%08x\n", overall_hash);
    printf("MULDIV_CALLS=%u\n", total_calls);
    printf("WINECUTE_LIFETIME_DONE\n");
    fflush(stdout);
    return 0;
}

static int run_prologue_mutate(const char *trial_id, uint32_t seed, int calls_per_phase) {
    DWORD pid = GetCurrentProcessId();
    uintptr_t img_base = (uintptr_t)GetModuleHandleA(NULL);
    uintptr_t img_end = img_base + 0x100000u;
    uint32_t rng = seed ? seed : 2026u;
    uint32_t total_calls = 0;
    uint32_t overall_hash = 0x517cc1b7u;
    char cmd[256];
    char before_hex[17], after_hex[17];

    printf("WINECUTE_LIFETIME_START TRIAL_ID=%s SEED=%u ITERATIONS=%d BRANCH=b\n",
           trial_id, seed, calls_per_phase);
    printf("LIFETIME_META PID=%lu SCENARIO=prologue_mutate\n", (unsigned long)pid);
    fflush(stdout);

    /* Opt-in test-only single RWX page for in-place live prologue mutation (no global W^X change) */
    uint8_t *region = (uint8_t *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!region) {
        fprintf(stderr, "ERROR: VirtualAlloc RWX region failed\n");
        return 21;
    }
    memcpy(region, STUB_A, sizeof(STUB_A));
    FlushInstructionCache(GetCurrentProcess(), region, sizeof(STUB_A));
    format_hex8(region, before_hex);

    /* Phase 1: Register owner 201 and execute >= 1 legitimate delegated batch */
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD REGISTER prologue_v1 201 0x%llx 0x%llx 0x%llx",
             (unsigned long long)(uintptr_t)region,
             (unsigned long long)img_base,
             (unsigned long long)img_end);
    emit_cmd(cmd);

    uint32_t h1 = run_batch((muldiv_fn_t)(void *)region, &rng, calls_per_phase, &total_calls);
    overall_hash = mix_hash(overall_hash, h1);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_v1_calls 0x%llx",
             (unsigned long long)(uintptr_t)region);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=prologue_v1_delegated PC=0x%llx PROLOGUE=%s CALLS=%d CHECKSUM=0x%08x\n",
           (unsigned long long)(uintptr_t)region, before_hex, calls_per_phase, h1);
    fflush(stdout);

    /* Phase 2: In-place live 8-byte prologue modification to lawful equivalent Stub A2 */
    memcpy(region, STUB_A2, sizeof(STUB_A2));
    FlushInstructionCache(GetCurrentProcess(), region, sizeof(STUB_A2));
    format_hex8(region, after_hex);

    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD RECORD_MUTATION live_patch_a2 0x%llx %s %s",
             (unsigned long long)(uintptr_t)region, before_hex, after_hex);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=live_prologue_mutated PC=0x%llx BEFORE_HEX=%s AFTER_HEX=%s\n",
           (unsigned long long)(uintptr_t)region, before_hex, after_hex);
    fflush(stdout);

    /* Phase 3: Single trigger call -> must detect prologue_mismatch, clear PC, and fall back to guest Stub A2 */
    uint32_t h2 = run_batch((muldiv_fn_t)(void *)region, &rng, 1, &total_calls);
    overall_hash = mix_hash(overall_hash, h2);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_trigger_call 0x%llx",
             (unsigned long long)(uintptr_t)region);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=mismatch_trigger_call PC=0x%llx CALLS=1 CHECKSUM=0x%08x\n",
           (unsigned long long)(uintptr_t)region, h2);
    fflush(stdout);

    /* Phase 4: Subsequent calls -> must NOT revive cleared registration (0 Wasm calls, mismatches stays 1) */
    uint32_t h3 = run_batch((muldiv_fn_t)(void *)region, &rng, calls_per_phase, &total_calls);
    overall_hash = mix_hash(overall_hash, h3);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_no_revival_calls 0x%llx",
             (unsigned long long)(uintptr_t)region);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=post_clear_no_revival PC=0x%llx CALLS=%d CHECKSUM=0x%08x\n",
           (unsigned long long)(uintptr_t)region, calls_per_phase, h3);
    fflush(stdout);

    /* Phase 5: Legitimate re-registration of owner 202 on mutated prologue -> delegation resumes */
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD REGISTER prologue_v2 202 0x%llx 0x%llx 0x%llx",
             (unsigned long long)(uintptr_t)region,
             (unsigned long long)img_base,
             (unsigned long long)img_end);
    emit_cmd(cmd);

    uint32_t h4 = run_batch((muldiv_fn_t)(void *)region, &rng, calls_per_phase, &total_calls);
    overall_hash = mix_hash(overall_hash, h4);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_v2_reregistered_calls 0x%llx",
             (unsigned long long)(uintptr_t)region);
    emit_cmd(cmd);
    printf("LIFETIME_PHASE NAME=prologue_v2_reregistered PC=0x%llx PROLOGUE=%s CALLS=%d CHECKSUM=0x%08x\n",
           (unsigned long long)(uintptr_t)region, after_hex, calls_per_phase, h4);
    fflush(stdout);

    VirtualFree(region, 0, MEM_RELEASE);
    snprintf(cmd, sizeof(cmd), "WINECUTE_LIFETIME_CMD SNAPSHOT after_final_unmap 0x%llx",
             (unsigned long long)(uintptr_t)region);
    emit_cmd(cmd);

    printf("CHECKSUM=0x%08x\n", overall_hash);
    printf("MULDIV_CALLS=%u\n", total_calls);
    printf("WINECUTE_LIFETIME_DONE\n");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    char trial_id[128] = "default";
    uint32_t seed = 1337u;
    int calls_per_phase = 64;
    char branch = 'a';

    FILE *fp = fopen("C:\\winecute_input.txt", "r");
    if (fp) {
        char b_str[16] = "a";
        if (fscanf(fp, "%127s %u %d %15s", trial_id, &seed, &calls_per_phase, b_str) == 4) {
            branch = b_str[0];
        }
        fclose(fp);
    } else if (argc >= 4) {
        seed = (uint32_t)strtoul(argv[1], NULL, 10);
        calls_per_phase = atoi(argv[2]);
        branch = argv[3][0];
        if (argc >= 5) {
            snprintf(trial_id, sizeof(trial_id), "%s", argv[4]);
        }
    }

    if (calls_per_phase < 1) calls_per_phase = 64;
    if (calls_per_phase > 4096) calls_per_phase = 4096;

    if (branch == 'b' || branch == 'B') {
        return run_prologue_mutate(trial_id, seed, calls_per_phase);
    }
    return run_unmap_remap(trial_id, seed, calls_per_phase);
}
