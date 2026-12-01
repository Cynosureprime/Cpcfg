/*
 * pcfg_gen.c - Parallel guess generation
 *
 * Pipeline: popper (main thread) → workers (N threads)
 *
 * Popper: pops from priority queue, finds children, pushes PTItems
 *   to a work ring for expansion.
 * Workers: pull PTItems, expand into passwords in pre-allocated buffers,
 *   flush directly to stdout under a single write lock.
 *
 * All per-worker buffers are pre-allocated. No malloc in hot paths.
 * Guess count uses __sync atomic for -n limit enforcement.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>
#include <unistd.h>

#include "pcfg.h"
#include "yarn.h"

/* ---- Config ---- */
#define PT_RING_SIZE    1024
#define OUTBUF_SIZE     (1024 * 1024)
/* The case and leet nodes each save the word they overwrite for as long as
 * their subtree runs.  One shared buffer let a deeper node -- the next word's
 * leet or case mask -- overwrite the save, so the "restore" wrote the wrong
 * bytes back: buddies came back as the first 7 bytes of "pathetic", and every
 * later mask in the loop wrote a string no terminal could produce. */
#define SAVE_SIZE       (2 * PCFG_MAXLINE)

/* ---- Shared state ---- */
static GenCtx       *Gen;
static volatile int  gen_done;
static volatile int64_t guess_count;
static int64_t       guess_limit_val;

/* PT work ring: popper → workers */
static PTItem  *pt_ring;
static volatile int pt_head, pt_tail;
static lock    *pt_have;
static lock    *pt_space;

/* Write lock for stdout (parallel path only, NULL in single-threaded) */
static lock    *write_lock;


/* ---- Per-worker state (all pre-allocated) ---- */
typedef struct {
    char *outbuf;       /* OUTBUF_SIZE bytes for accumulated output */
    int   outpos;
    char *guessbuf;     /* PCFG_MAXLINE bytes for building guesses */
    char *saved;        /* SAVE_SIZE bytes: a stack of the words the case and
                           leet nodes overwrite, one slice per nesting level */
    int   savetop;
    int64_t count;
} Worker;

static void worker_flush(Worker *w) {
    if (w->outpos > 0) {
        if (write_lock) possess(write_lock);
        int remaining = w->outpos;
        char *p = w->outbuf;
        while (remaining > 0) {
            ssize_t n = write(STDOUT_FILENO, p, remaining);
            if (n <= 0) { gen_done = 1; break; }
            p += n;
            remaining -= n;
        }
        if (write_lock) twist(write_lock, TO, 0);
        w->outpos = 0;
    }
}

static inline void worker_emit(Worker *w, const char *guess, int len) {
    if (w->outpos + PCFG_HEXLINE_MAX(len) >= OUTBUF_SIZE)
        worker_flush(w);
    w->outpos += pcfg_emit_line(w->outbuf + w->outpos, guess, len);
    w->count++;
    guess_count++;
    if (guess_limit_val > 0 && guess_count >= guess_limit_val)
        gen_done = 1;
}

/* ---- Apply case mask (UTF-8) ---- */
static int apply_case_mask(const char *alpha, int alpha_bytelen,
                           const char *mask, char *out) {
    int oi = 0, ai = 0, mi = 0;
    while (ai < alpha_bytelen) {
        uint32_t cp;
        int n = utf8_decode(alpha + ai, alpha_bytelen - ai, &cp);
        if (n == 0) break;
        uint32_t mapped = (mask[mi] == 'U') ? utf8_to_upper(cp) : utf8_to_lower(cp);
        /* y-diaeresis and micro uppercase out of Latin-1 (U+0178, U+039C):
         * a single-byte terminal keeps its own byte for them. */
        if (n == 1 && mapped >= 0x100) mapped = cp;
        /* Preserve the width the terminal was stored in: a single-byte
         * terminal must generate single-byte candidates, or the guess
         * carries different bytes from the password it was trained on. */
        oi += utf8_encode_width(out + oi, mapped, n);
        ai += n;
        mi++;
    }
    return oi;
}

static int omen_emit(const char *guess, int len, void *arg) {
    worker_emit((Worker *)arg, guess, len);
    return gen_done;
}

static int case_mask_fits(const char *alpha, int len, const char *mask) {
    int ai = 0, mi = 0;
    while (ai < len && mask[mi]) {
        uint32_t cp;
        int n = utf8_decode(alpha + ai, len - ai, &cp);
        if (n == 0) break;
        if (mask[mi] == 'U') {
            uint32_t up = utf8_to_upper(cp);
            if (up == cp || (n == 1 && up >= 0x100)) return 0;
        }
        ai += n;
        mi++;
    }
    return 1;
}

/* ---- Recursive guess expansion ---- */
static void expand_item(GenCtx *ctx, PTNode *nodes, int nnodes,
                        int node_idx, char *buf, int bufpos, Worker *w) {
    if (gen_done) return;
    if (node_idx >= nnodes) {
        worker_emit(w, buf, bufpos);
        return;
    }

    PTNode *node = &nodes[node_idx];
    char type_char = node->type[0];

    GrammarEntryList *gel;
    if (node->gel_cache) {
        gel = (GrammarEntryList *)node->gel_cache;
    } else {
        Word_t *pv;
        JSLG(pv, ctx->grammar, (uint8_t *)node->type);
        if (!pv) return;
        gel = (GrammarEntryList *)*pv;
        node->gel_cache = gel;
    }
    if (node->index >= gel->nentries) return;
    GrammarEntry *ge = &gel->entries[node->index];

    if (type_char == ST_CASE) {
        for (int v = 0; v < ge->nvalues && !gen_done; v++) {
            char *mask = ge->values[v];
            int mlen = strlen(mask);
            int alpha_start = bufpos;
            int cps = 0;
            while (alpha_start > 0 && cps < mlen) {
                alpha_start--;
                while (alpha_start > 0 && ((unsigned char)buf[alpha_start] & 0xC0) == 0x80)
                    alpha_start--;
                cps++;
            }
            int alpha_bytelen = bufpos - alpha_start;
            /* A mask whose U falls on a character with no capital -- a
             * leet digit, an uncased letter -- writes the same string as the
             * mask with L there, so it is skipped rather than repeated. */
            if (!case_mask_fits(buf + alpha_start, alpha_bytelen, mask))
                continue;
            if (w->savetop + alpha_bytelen > SAVE_SIZE) continue;
            char *saved = w->saved + w->savetop;
            w->savetop += alpha_bytelen;
            memcpy(saved, buf + alpha_start, alpha_bytelen);
            int newlen = apply_case_mask(saved, alpha_bytelen, mask, buf + alpha_start);
            expand_item(ctx, nodes, nnodes, node_idx + 1, buf, alpha_start + newlen, w);
            memcpy(buf + alpha_start, saved, alpha_bytelen);
            w->savetop -= alpha_bytelen;
        }
    } else if (type_char == ST_LEET) {
        /* Leet mask: one symbol per alpha codepoint, '.' = keep the letter,
         * any other symbol = that literal leet char.  The mask applies only
         * when every marked position holds the letter it folds from. */
        for (int v = 0; v < ge->nvalues && !gen_done; v++) {
            char *lmask = ge->values[v];
            int mlen = strlen(lmask);
            int alpha_start = bufpos;
            int cps = 0;
            while (alpha_start > 0 && cps < mlen) {
                alpha_start--;
                while (alpha_start > 0 && ((unsigned char)buf[alpha_start] & 0xC0) == 0x80)
                    alpha_start--;
                cps++;
            }
            int alpha_bytelen = bufpos - alpha_start;
            if (w->savetop + alpha_bytelen > SAVE_SIZE) continue;
            char *saved = w->saved + w->savetop;
            w->savetop += alpha_bytelen;
            memcpy(saved, buf + alpha_start, alpha_bytelen);
            int ai = 0, mi = 0, fits = 1;
            while (ai < alpha_bytelen && mi < mlen) {
                uint32_t cp;
                int n = utf8_decode(saved + ai, alpha_bytelen - ai, &cp);
                if (n == 0) break;
                unsigned char lm = (unsigned char)lmask[mi];
                if (lm != '.') {
                    if (n != 1 || (uint32_t)leet_fold[lm] != utf8_to_lower(cp)) {
                        fits = 0;
                        break;
                    }
                    buf[alpha_start + ai] = (char)lm;
                }
                ai += n;
                mi++;
            }
            /* A mask that does not fit this word writes nothing.  Applying
             * the fitting positions and leaving the rest wrote the plain word
             * once per mask that missed it: 72% of a -b stream was repeats.
             * The all-'.' mask fits every word, so the word itself is still
             * written, once. */
            if (fits)
                expand_item(ctx, nodes, nnodes, node_idx + 1, buf, bufpos, w);
            memcpy(buf + alpha_start, saved, alpha_bytelen);
            w->savetop -= alpha_bytelen;
        }
    } else if (type_char == ST_MARKOV) {
        /* An M node at level L is every OMEN guess of level exactly L.  M is
         * always a whole structure, so each guess is emitted directly. */
        if (!ctx->omen) return;
        for (int v = 0; v < ge->nvalues && !gen_done; v++)
            omen_enumerate(ctx->omen, atoi(ge->values[v]), omen_emit, w);
    } else {
        for (int v = 0; v < ge->nvalues && !gen_done; v++) {
            int vlen = strlen(ge->values[v]);
            if (bufpos + vlen >= PCFG_MAXLINE) continue;
            memcpy(buf + bufpos, ge->values[v], vlen);
            expand_item(ctx, nodes, nnodes, node_idx + 1, buf, bufpos + vlen, w);
        }
    }
}

/* ---- Debug print ---- */
static void debug_print_pt(GenCtx *ctx, PTItem *item) {
    fprintf(stderr, "[%.6e] ", item->prob);
    for (int i = 0; i < item->nnodes; i++) {
        Word_t *pv;
        JSLG(pv, ctx->grammar, (uint8_t *)item->nodes[i].type);
        if (pv) {
            GrammarEntryList *gel = (GrammarEntryList *)*pv;
            if (item->nodes[i].index < gel->nentries) {
                GrammarEntry *ge = &gel->entries[item->nodes[i].index];
                fprintf(stderr, "%s[%d](p=%.4e,n=%d) ",
                        item->nodes[i].type, item->nodes[i].index,
                        ge->prob, ge->nvalues);
            }
        }
    }
    fprintf(stderr, "\n");
}

/* ---- Seed queue ---- */
static void seed_queue(GenCtx *ctx) {
    pq_init(&ctx->queue, ctx->nbases * 2);
    for (int i = 0; i < ctx->nbases; i++) {
        BaseStructure *bs = &ctx->bases[i];
        if (bs->nreplace <= 0) continue;
        int valid = 1;
        for (int j = 0; j < bs->nreplace; j++) {
            /* -b: skip structures containing Markov entries */
            if (ctx->skip_brute && bs->replacements[j][0] == 'M') {
                valid = 0; break;
            }
            Word_t *pv;
            JSLG(pv, ctx->grammar, (uint8_t *)bs->replacements[j]);
            if (!pv) { valid = 0; break; }
            GrammarEntryList *gel = (GrammarEntryList *)*pv;
            if (gel->nentries <= 0) { valid = 0; break; }
        }
        if (!valid) continue;
        PTNode *nodes = calloc(bs->nreplace, sizeof(PTNode));
        for (int j = 0; j < bs->nreplace; j++) {
            strncpy(nodes[j].type, bs->replacements[j], PCFG_MAXTYPE - 1);
            nodes[j].index = 0;
        }
        PTItem item;
        item.base_prob = bs->prob;
        item.nodes = nodes;
        item.nnodes = bs->nreplace;
        item.prob = find_prob(ctx, nodes, bs->nreplace, bs->prob);
        item.seq = 0;
        if (item.prob > 0.0)
            pq_push(&ctx->queue, &item);
        else
            free(nodes);
    }
    fprintf(stderr, "pcfg: queue seeded with %d items\n", ctx->queue.size);
}

/* ---- Add case mangling ----
 * Inserts a C{len} node after each alpha-class node (A or a semantic
 * category letter) whose Capitalization/{len}.txt exists in the grammar.
 * Structures whose lengths have no case data keep their node alone rather
 * than being invalidated at queue seeding. */
static int type_exists(GenCtx *ctx, const char *type) {
    Word_t *pv;
    JSLG(pv, ctx->grammar, (uint8_t *)type);
    return pv != NULL;
}

static int is_alpha_class(char c) {
    return c == ST_ALPHA || SemLetters[(unsigned char)c];
}

void add_case_mangling(GenCtx *ctx) {
    for (int i = 0; i < ctx->nbases; i++) {
        BaseStructure *bs = &ctx->bases[i];
        int n_alpha = 0;
        for (int j = 0; j < bs->nreplace; j++) {
            if (!is_alpha_class(bs->replacements[j][0])) continue;
            char cbuf[PCFG_MAXTYPE];
            cbuf[0] = 'C';
            strcpy(cbuf + 1, bs->replacements[j] + 1);
            if (type_exists(ctx, cbuf)) n_alpha++;
        }
        if (n_alpha == 0) continue;
        int new_count = bs->nreplace + n_alpha;
        if (new_count > MAX_PT_NODES) new_count = MAX_PT_NODES;
        char **new_repl = malloc(new_count * sizeof(char *));
        int k = 0;
        for (int j = 0; j < bs->nreplace && k < new_count; j++) {
            new_repl[k++] = bs->replacements[j];
            if (is_alpha_class(bs->replacements[j][0])) {
                char cbuf[PCFG_MAXTYPE];
                cbuf[0] = 'C';
                strcpy(cbuf + 1, bs->replacements[j] + 1);
                if (k < new_count && type_exists(ctx, cbuf))
                    new_repl[k++] = strdup(cbuf);
            }
        }
        free(bs->replacements);
        bs->replacements = new_repl;
        bs->nreplace = k;
    }
}

/* ---- Add leet mangling ----
 * Inserts an L{len} node right after each A{len} (so the tree reads
 * A,L,C), gated on Leet/{len}.txt existing in the grammar.  L and C are
 * independent reach-back masks over the same alpha value, so the order
 * between them does not matter. */
void add_leet_mangling(GenCtx *ctx) {
    for (int i = 0; i < ctx->nbases; i++) {
        BaseStructure *bs = &ctx->bases[i];
        int n_leet = 0;
        for (int j = 0; j < bs->nreplace; j++) {
            if (!is_alpha_class(bs->replacements[j][0])) continue;
            char lbuf[PCFG_MAXTYPE];
            lbuf[0] = 'L';
            strcpy(lbuf + 1, bs->replacements[j] + 1);
            if (type_exists(ctx, lbuf)) n_leet++;
        }
        if (n_leet == 0) continue;
        int new_count = bs->nreplace + n_leet;
        if (new_count > MAX_PT_NODES) new_count = MAX_PT_NODES;
        char **new_repl = malloc(new_count * sizeof(char *));
        int k = 0;
        for (int j = 0; j < bs->nreplace && k < new_count; j++) {
            new_repl[k++] = bs->replacements[j];
            if (is_alpha_class(bs->replacements[j][0])) {
                char lbuf[PCFG_MAXTYPE];
                lbuf[0] = 'L';
                strcpy(lbuf + 1, bs->replacements[j] + 1);
                if (k < new_count && type_exists(ctx, lbuf))
                    new_repl[k++] = strdup(lbuf);
            }
        }
        free(bs->replacements);
        bs->replacements = new_repl;
        bs->nreplace = k;
    }
}

/* ---- Worker thread ---- */
static void gen_worker(void *arg) {
    Worker *w = (Worker *)arg;

    while (1) {
        possess(pt_have);
        wait_for(pt_have, NOT_TO_BE, 0);
        int slot = pt_tail % PT_RING_SIZE;
        PTItem item = pt_ring[slot];
        pt_tail++;
        twist(pt_have, BY, -1);

        possess(pt_space);
        twist(pt_space, BY, +1);

        if (item.nnodes == -1)  /* sentinel */
            break;

        expand_item(Gen, item.nodes, item.nnodes, 0, w->guessbuf, 0, w);
        free(item.nodes);
    }

    worker_flush(w);
}

/* ---- Main generation ---- */
int pcfg_generate(const char *grammardir, GenCtx *ctx) {
    if (pcfg_load(grammardir, ctx) < 0)
        return 1;

    if (!ctx->skip_case)
        add_case_mangling(ctx);
    add_leet_mangling(ctx);
    seed_queue(ctx);

    Gen = ctx;
    gen_done = 0;
    guess_count = 0;
    guess_limit_val = ctx->guess_limit;
    write_lock = NULL;

    struct timespec t0, tlast;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    tlast = t0;

    Worker w;
    w.outbuf = malloc(OUTBUF_SIZE);
    w.outpos = 0;
    w.guessbuf = malloc(PCFG_MAXLINE);
    w.saved = malloc(SAVE_SIZE);
    w.savetop = 0;
    w.count = 0;

    int64_t pt_count = 0;
    PTItem item;
    while (pq_pop(&ctx->queue, &item)) {
        if (ctx->debug) debug_print_pt(ctx, &item);
        expand_item(ctx, item.nodes, item.nnodes, 0, w.guessbuf, 0, &w);

        PTItem children[MAX_PT_NODES];
        int nchildren = find_children(ctx, &item, children);
        for (int i = 0; i < nchildren; i++)
            pq_push(&ctx->queue, &children[i]);
        free(item.nodes);

        pt_count++;
        if (guess_limit_val > 0 && w.count >= guess_limit_val)
            break;

        /* Progress every ~16K PTs */
        if ((pt_count & 0x3FFF) == 0) {
            struct timespec tnow;
            clock_gettime(CLOCK_MONOTONIC, &tnow);
            double elapsed = (tnow.tv_sec - tlast.tv_sec) +
                             (tnow.tv_nsec - tlast.tv_nsec) / 1e9;
            if (elapsed >= 2.0) {
                double total_elapsed = (tnow.tv_sec - t0.tv_sec) +
                                       (tnow.tv_nsec - t0.tv_nsec) / 1e9;
                fprintf(stderr, "\rpcfg: %" PRId64 " guesses (%" PRId64 " PTs) "
                        "%.1fM/s prob=%.4e q=%d  ",
                        w.count, pt_count, w.count / total_elapsed / 1e6,
                        item.prob, ctx->queue.size);
                tlast = tnow;
            }
        }
    }
    worker_flush(&w);

    struct timespec tend;
    clock_gettime(CLOCK_MONOTONIC, &tend);
    double elapsed = (tend.tv_sec - t0.tv_sec) + (tend.tv_nsec - t0.tv_nsec) / 1e9;
    fprintf(stderr, "\rpcfg: done. %" PRId64 " guesses in %.2fs (%.1fM/s)\n",
            w.count, elapsed, elapsed > 0 ? w.count / elapsed / 1e6 : 0.0);
    free(w.outbuf); free(w.guessbuf); free(w.saved);
    pq_free(&ctx->queue);
    return 0;
}
