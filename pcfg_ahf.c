/*
 * pcfg_ahf.c - Adaptive Hybrid-Fuzzing generation
 *
 * Generates synthetic passwords using character-level Markov chains
 * trained from the OMEN data. Produces plausible passwords that were
 * never seen in training — exploring beyond the known terminal values.
 *
 * Approach:
 *   1. Load OMEN alphabet and n-gram tables (IP/CP/EP levels)
 *   2. For each base structure, generate synthetic terminal values
 *      character-by-character using Markov transition probabilities
 *   3. Output generated passwords interleaved with normal PCFG output
 *
 * Inspired by the AHF mode in hashcat's PCFG fork by matrix.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>
#include <unistd.h>

#include "pcfg.h"

/* ---- AHF generation: produce synthetic passwords ---- */
int pcfg_ahf_generate(const char *gramdir, GenCtx *ctx, int64_t count) {
    OmenModel *og = omen_model_load(gramdir);
    if (!og) {
        fprintf(stderr, "pcfg: AHF requires OMEN training data in grammar\n");
        return 1;
    }

    fprintf(stderr, "pcfg: AHF mode: ngram=%d, generating %" PRId64 " passwords\n",
            omen_model_ngram(og), count);

    /* Use base structures from grammar to determine patterns */
    if (pcfg_load(gramdir, ctx) < 0) return 1;

    char outbuf[1024 * 1024];
    int outpos = 0;
    int64_t generated = 0;
    unsigned int seed = (unsigned int)time(NULL) ^ (unsigned int)getpid();
    uint64_t orng = ((uint64_t)seed << 32) | 0x5bd1e995u;

    /* Only use top structures by probability — loading millions is wasteful.
     * Cap at 100K or nbases, whichever is smaller. */
    int max_structs = ctx->nbases < 100000 ? ctx->nbases : 100000;

    /* Multiple passes at increasing Markov levels for broader coverage */
    for (int level = 2; level <= 10 && generated < count; level++) {
    for (int si = 0; si < max_structs && generated < count; si++) {
        BaseStructure *bs = &ctx->bases[si];
        if (bs->nreplace <= 0) continue;

        /* Skip M-only structures */
        int has_real = 0;
        for (int j = 0; j < bs->nreplace; j++)
            if (bs->replacements[j][0] != 'M') has_real = 1;
        if (!has_real) continue;

        /* Scale attempts by probability — high-prob structures get more */
        int per_struct = (int)(bs->prob * 10000) + 5;
        if (per_struct > 500) per_struct = 500;

        for (int g = 0; g < per_struct && generated < count; g++) {
            char pw[256];
            int pwpos = 0;

            int ok = 1;
            for (int j = 0; j < bs->nreplace && ok; j++) {
                char *type = bs->replacements[j];
                int tlen = atoi(type + 1);
                if (tlen <= 0) tlen = 1;

                if (type[0] == 'A' || SemLetters[(unsigned char)type[0]]) {
                    /* Generate synthetic alpha word via OMEN */
                    char word[128];
                    int wlen = omen_walk(og, tlen, 0, level, word,
                                         (int)sizeof(word), &orng);
                    if (wlen > 0 && pwpos + wlen < 250) {
                        memcpy(pw + pwpos, word, wlen);
                        pwpos += wlen;
                    } else {
                        ok = 0;
                    }
                } else if (type[0] == 'D') {
                    /* Generate random digits */
                    for (int d = 0; d < tlen && pwpos < 250; d++) {
                        seed = seed * 1103515245 + 12345;
                        pw[pwpos++] = '0' + ((seed >> 16) % 10);
                    }
                } else if (type[0] == 'C') {
                    /* Apply random case mask to preceding alpha */
                    /* Skip — the alpha is already lowercase from OMEN */
                } else if (type[0] == 'O') {
                    /* Generate random special chars */
                    static const char specials[] = "!@#$%^&*()-_=+.,;:?/\\|~`'\"<>[]{}";
                    for (int d = 0; d < tlen && pwpos < 250; d++) {
                        seed = seed * 1103515245 + 12345;
                        pw[pwpos++] = specials[(seed >> 16) % (sizeof(specials) - 1)];
                    }
                } else if (type[0] == 'Y') {
                    /* Random year */
                    seed = seed * 1103515245 + 12345;
                    int year = 1980 + ((seed >> 16) % 46);
                    pwpos += snprintf(pw + pwpos, 250 - pwpos, "%d", year);
                } else if (type[0] == 'K') {
                    ok = 0;  /* Can't synthesize keyboard walks */
                } else if (type[0] == 'M') {
                    ok = 0;  /* Skip Markov-only slots */
                }
            }

            if (!ok || pwpos <= 0) continue;
            pw[pwpos] = '\0';

            /* Emit */
            if (outpos + pwpos + 1 >= (int)sizeof(outbuf)) {
                write(STDOUT_FILENO, outbuf, outpos);
                outpos = 0;
            }
            memcpy(outbuf + outpos, pw, pwpos);
            outpos += pwpos;
            outbuf[outpos++] = '\n';
            generated++;
        }
    }  /* end structure loop */

    fprintf(stderr, "\rpcfg: AHF level %d: %" PRId64 " passwords so far...", level, generated);
    }  /* end level loop */
    fprintf(stderr, "\n");

    if (outpos > 0)
        write(STDOUT_FILENO, outbuf, outpos);

    fprintf(stderr, "pcfg: AHF generated %" PRId64 " synthetic passwords\n", generated);
    return 0;
}
