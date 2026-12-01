/*
 * pcfg_omen.c - OMEN Markov model: training, saving, loading, generation
 *
 * The model is pcfg_cracker's, file for file, so a grammar trained here is
 * read by pcfg_cracker, pcfg-go and hashcat -a 4, and theirs is read here:
 *
 *   Omen/config.txt            [training_settings] ngram, encoding
 *   Omen/alphabet.txt          one character per line
 *   Omen/IP.level              level<TAB>first n-1 characters
 *   Omen/EP.level              level<TAB>last n-1 characters
 *   Omen/CP.level              level<TAB>n characters (context + next)
 *   Omen/LN.level              one level per length, lengths 1..21
 *   Omen/omen_keyspace.txt     level<TAB>number of guesses at that level
 *   Omen/omen_pws_per_level.txt level<TAB>training passwords at that level
 *   Omen/pcfg_omen_prob.txt    level<TAB>probability of one guess there
 *
 * pcfg_omen_prob.txt is the terminal list of the grammar's "M" structure: a
 * parse-tree node M at level L expands to every OMEN guess of level exactly
 * L, and carries P(M) * prob(L), so OMEN guesses interleave with the PCFG
 * ones by probability.  Before this the M share (40% by default) was trained
 * and then never generated, and -b had nothing to skip.
 *
 * A character is a well-formed UTF-8 sequence, or a single byte where the
 * input is not UTF-8; pcfg_cracker and pcfg-go both work in characters, and
 * byte n-grams split every non-ASCII letter.  Grammars written by Cpcfg 1.21
 * and earlier used bytes, "ngram=N" in config.txt, a one-line alphabet and LN
 * indexed from length 0; omen_model_load() still reads them.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <math.h>
#include <sys/stat.h>

#include "pcfg.h"

#define OMEN_MAX_LEVEL   10     /* IP, CP, EP and LN levels are 0..10 */
#define OMEN_MAX_LEN     21     /* pcfg_cracker's max_length */
#define OMEN_MAX_GUESS   18     /* highest M level given a keyspace */
#define OMEN_MAX_KEYSPACE 1e10  /* pcfg_cracker stops counting here */
#define OMEN_MAX_NGRAM   6
#define OMEN_SAMPLE      1000000

/* Length in bytes of the character at s (always >= 1 for len >= 1). */
static int ch_len(const char *s, int len, int bytechars) {
    if (bytechars) return 1;
    uint32_t cp;
    int n = utf8_decode(s, len, &cp);
    return n > 0 ? n : 1;
}

static double rand01(uint64_t *s) {
    *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17;
    return (double)(*s >> 11) / 9007199254740992.0;
}

/* pcfg_cracker's smoothing: floor(-ln(p * adjust)), clamped to 0..10 */
static int calc_level(int64_t count, int64_t total, double adjust) {
    if (total <= 0) return OMEN_MAX_LEVEL;
    double p = (double)count / (double)total * adjust + 1e-11;
    int level = (int)floor(-log(p));
    if (level < 0) level = 0;
    if (level > OMEN_MAX_LEVEL) level = OMEN_MAX_LEVEL;
    return level;
}

/* ================================================================
 * Training
 * ================================================================ */

typedef struct {
    uint8_t key[OMEN_MAX_NGRAM];   /* alphabet index + 1 per character */
    int64_t ip, ep, cp;
    int ip_level, ep_level;
    int nn, cap;
    uint8_t *nx;                   /* next character, alphabet index */
    int64_t *nc;                   /* its count */
    uint8_t *nl;                   /* its level */
    int     *nctx;                 /* context it leads to, -1 if none */
} TCtx;

typedef struct { char *pw; int len; int64_t w; } Sample;

struct OmenTrainer {
    int ngram, alphabet_size;
    Counter char_freq;             /* character -> count, for the alphabet */
    char  **alpha;                 /* index -> character */
    int     nalpha;
    Pvoid_t alpha_map;             /* JudySL character -> index + 1 */
    Pvoid_t ctx_map;               /* JudySL key -> context id + 1 */
    TCtx   *ctx;
    int     nctx, ctxcap;
    int64_t ln_count[OMEN_MAX_LEN + 1], ln_total;
    int     ln_level[OMEN_MAX_LEN + 1];
    int64_t ip_total, ep_total;
    /* Reservoir of training lines for the per-level password counts.
     * ponytail: a 1M-line sample, not a third pass; the input may be stdin.
     * Exact counts need a re-read of a seekable file. */
    Sample *sample;
    int     nsample;
    int64_t seen;
    uint64_t rng;
};

OmenTrainer *omen_new(int ngram, int alphabet_size) {
    OmenTrainer *ot = calloc(1, sizeof(OmenTrainer));
    if (ngram < 2) ngram = 2;
    if (ngram > OMEN_MAX_NGRAM) ngram = OMEN_MAX_NGRAM;
    if (alphabet_size > 255) alphabet_size = 255;
    ot->ngram = ngram;
    ot->alphabet_size = alphabet_size;
    ot->sample = malloc(OMEN_SAMPLE * sizeof(Sample));
    ot->rng = 0x9E3779B97F4A7C15ull;
    return ot;
}

/* Split pw into characters; returns the count, or -1 above OMEN_MAX_LEN. */
static int split_chars(const char *pw, int pwlen, int *off, int *len) {
    int n = 0;
    for (int i = 0; i < pwlen; ) {
        if (n >= OMEN_MAX_LEN) return -1;
        int l = ch_len(pw + i, pwlen - i, 0);
        off[n] = i; len[n] = l; n++;
        i += l;
    }
    return n;
}

/* Alphabet: the most common characters of passwords at least ngram long,
 * as pcfg_cracker's AlphabetGenerator counts them (tab excluded). */
void omen_count_chars(OmenTrainer *ot, const char *pw, int pwlen, int64_t n) {
    int nch = 0;
    for (int i = 0; i < pwlen && nch < ot->ngram; nch++)
        i += ch_len(pw + i, pwlen - i, 0);
    if (nch < ot->ngram) return;
    char cs[8];
    for (int i = 0; i < pwlen; ) {
        int l = ch_len(pw + i, pwlen - i, 0);
        memcpy(cs, pw + i, l); cs[l] = '\0';
        if (pw[i] != '\t' && (int)strlen(cs) == l)
            counter_inc_n(&ot->char_freq, cs, n);
        i += l;
    }
}

typedef struct { char *ch; int64_t n; } CharCount;
static int cmp_cc(const void *a, const void *b) {
    const CharCount *x = a, *y = b;
    if (x->n != y->n) return x->n < y->n ? 1 : -1;
    return strcmp(x->ch, y->ch);
}

void omen_build_alphabet(OmenTrainer *ot) {
    int n = 0, cap = 256;
    CharCount *cc = malloc(cap * sizeof(CharCount));
    uint8_t idx[16];
    Word_t *pv;
    idx[0] = '\0';
    JSLF(pv, ot->char_freq, idx);
    while (pv) {
        if (n >= cap) { cap *= 2; cc = realloc(cc, cap * sizeof(CharCount)); }
        cc[n].ch = strdup((char *)idx);
        cc[n].n = (int64_t)*pv;
        n++;
        JSLN(pv, ot->char_freq, idx);
    }
    qsort(cc, n, sizeof(CharCount), cmp_cc);
    ot->nalpha = n < ot->alphabet_size ? n : ot->alphabet_size;
    ot->alpha = malloc((ot->nalpha + 1) * sizeof(char *));
    for (int i = 0; i < n; i++) {
        if (i < ot->nalpha) {
            ot->alpha[i] = cc[i].ch;
            JSLI(pv, ot->alpha_map, (uint8_t *)cc[i].ch);
            *pv = (Word_t)(i + 1);
        } else {
            free(cc[i].ch);
        }
    }
    free(cc);
    counter_free(&ot->char_freq);
}

static int alpha_index(OmenTrainer *ot, const char *s, int len) {
    char cs[8];
    if (len > 4) return -1;
    memcpy(cs, s, len); cs[len] = '\0';
    if ((int)strlen(cs) != len) return -1;
    Word_t *pv;
    JSLG(pv, ot->alpha_map, (uint8_t *)cs);
    return pv ? (int)*pv - 1 : -1;
}

static int get_ctx(OmenTrainer *ot, const int *ix, int create) {
    uint8_t key[OMEN_MAX_NGRAM + 1];
    int k = ot->ngram - 1;
    for (int i = 0; i < k; i++) key[i] = (uint8_t)(ix[i] + 1);
    key[k] = 0;
    Word_t *pv;
    if (!create) {
        JSLG(pv, ot->ctx_map, key);
        return pv ? (int)*pv - 1 : -1;
    }
    JSLI(pv, ot->ctx_map, key);
    if (*pv == 0) {
        if (ot->nctx >= ot->ctxcap) {
            ot->ctxcap = ot->ctxcap ? ot->ctxcap * 2 : 4096;
            ot->ctx = realloc(ot->ctx, ot->ctxcap * sizeof(TCtx));
        }
        TCtx *c = &ot->ctx[ot->nctx];
        memset(c, 0, sizeof(*c));
        memcpy(c->key, key, k);
        *pv = (Word_t)(++ot->nctx);
    }
    return (int)*pv - 1;
}

static void sample_add(OmenTrainer *ot, const char *pw, int pwlen, int64_t w) {
    ot->seen++;
    int slot;
    if (ot->nsample < OMEN_SAMPLE) {
        slot = ot->nsample++;
    } else {
        slot = (int)(rand01(&ot->rng) * (double)ot->seen);
        if (slot >= OMEN_SAMPLE) return;
        free(ot->sample[slot].pw);
    }
    ot->sample[slot].pw = malloc(pwlen);
    memcpy(ot->sample[slot].pw, pw, pwlen);
    ot->sample[slot].len = pwlen;
    ot->sample[slot].w = w;
}

/* Train one password: pcfg_cracker's AlphabetLookup.parse().  A password is
 * kept even when some of its characters are outside the alphabet; only the
 * n-grams that contain one are skipped. */
void omen_train_n(OmenTrainer *ot, const char *pw, int pwlen, int64_t n) {
    if (!ot->alpha) return;
    sample_add(ot, pw, pwlen, n);

    int off[OMEN_MAX_LEN], len[OMEN_MAX_LEN], ix[OMEN_MAX_LEN];
    int L = split_chars(pw, pwlen, off, len);
    if (L < ot->ngram) return;
    for (int i = 0; i < L; i++) ix[i] = alpha_index(ot, pw + off[i], len[i]);

    ot->ln_count[L] += n;
    ot->ln_total += n;

    int k = ot->ngram - 1;
    for (int i = 0; i <= L - k; i++) {
        int ok = 1;
        for (int j = 0; j < k; j++) if (ix[i + j] < 0) { ok = 0; break; }
        if (!ok) continue;
        int ci = get_ctx(ot, ix + i, 1);     /* may move ot->ctx */
        TCtx *c = &ot->ctx[ci];
        if (i == 0) { c->ip += n; ot->ip_total += n; }
        if (i != L - k) {
            int nx = ix[i + k];
            if (nx < 0) continue;
            int j;
            for (j = 0; j < c->nn; j++) if (c->nx[j] == nx) break;
            if (j == c->nn) {
                if (c->nn >= c->cap) {
                    c->cap = c->cap ? c->cap * 2 : 4;
                    c->nx = realloc(c->nx, c->cap);
                    c->nc = realloc(c->nc, c->cap * sizeof(int64_t));
                }
                c->nx[j] = (uint8_t)nx; c->nc[j] = 0; c->nn++;
            }
            c->nc[j] += n;
            c->cp += n;
        } else {
            c->ep += n; ot->ep_total += n;
        }
    }
}

void omen_train(OmenTrainer *ot, const char *pw, int pwlen) {
    omen_train_n(ot, pw, pwlen, 1);
}

void omen_smooth(OmenTrainer *ot) {
    int k = ot->ngram - 1;
    for (int c = 0; c < ot->nctx; c++) {
        TCtx *t = &ot->ctx[c];
        t->ip_level = calc_level(t->ip, ot->ip_total, 250.0);
        t->ep_level = calc_level(t->ep, ot->ep_total, 250.0);
        t->nl = malloc(t->nn ? t->nn : 1);
        t->nctx = malloc((t->nn ? t->nn : 1) * sizeof(int));
        for (int j = 0; j < t->nn; j++) {
            t->nl[j] = (uint8_t)calc_level(t->nc[j], t->cp, 2.0);
            int nk[OMEN_MAX_NGRAM];
            for (int i = 1; i < k; i++) nk[i - 1] = t->key[i] - 1;
            nk[k - 1] = t->nx[j];
            t->nctx[j] = get_ctx(ot, nk, 0);
        }
    }
    /* LN: each length costs one level more than the last, then the scale is
     * shifted so the cheapest length is level 0 (smooth_length) */
    int minl = OMEN_MAX_LEVEL;
    for (int L = 1; L <= OMEN_MAX_LEN; L++) {
        int lv = (ot->ln_total > 0)
            ? calc_level(ot->ln_count[L], ot->ln_total, 1.0) + (L - 1)
            : OMEN_MAX_LEVEL;
        ot->ln_level[L] = lv;
        if (lv < minl) minl = lv;
    }
    for (int L = 1; L <= OMEN_MAX_LEN; L++) {
        int lv = ot->ln_total > 0 ? ot->ln_level[L] - minl : OMEN_MAX_LEVEL;
        ot->ln_level[L] = lv > OMEN_MAX_LEVEL ? OMEN_MAX_LEVEL : lv;
    }
}

/* Level of one training password, or -1 (find_omen_level) */
static int password_level(OmenTrainer *ot, const char *pw, int pwlen) {
    int off[OMEN_MAX_LEN], len[OMEN_MAX_LEN], ix[OMEN_MAX_LEN];
    int L = split_chars(pw, pwlen, off, len);
    if (L < ot->ngram) return -1;
    for (int i = 0; i < L; i++) {
        ix[i] = alpha_index(ot, pw + off[i], len[i]);
        if (ix[i] < 0) return -1;
    }
    int c = get_ctx(ot, ix, 0);
    if (c < 0) return -1;
    int level = ot->ln_level[L] + ot->ctx[c].ip_level;
    int k = ot->ngram - 1;
    for (int i = k; i < L; i++) {
        TCtx *t = &ot->ctx[c];
        int j;
        for (j = 0; j < t->nn; j++) if (t->nx[j] == ix[i]) break;
        if (j == t->nn) return -1;
        level += t->nl[j];
        c = t->nctx[j];
        if (c < 0 && i + 1 < L) return -1;
    }
    return level;
}

/* Guesses at each level 0..OMEN_MAX_GUESS: every length L >= ngram, every
 * starting context, every chain of L-(n-1) transitions whose levels sum to
 * the level less LN and IP.  Counted a chain length at a time, two layers of
 * nctx x (OMEN_MAX_GUESS+1) doubles. */
static void omen_keyspace(OmenTrainer *ot, double *ks) {
    int S = OMEN_MAX_GUESS + 1, k = ot->ngram - 1, N = ot->nctx;
    double *prev = calloc((size_t)N * S, sizeof(double));
    double *cur  = calloc((size_t)N * S, sizeof(double));
    for (int s = 0; s < S; s++) ks[s] = 0;
    for (int r = 1; r <= OMEN_MAX_LEN - k; r++) {
        for (int c = 0; c < N; c++) {
            TCtx *t = &ot->ctx[c];
            double *row = cur + (size_t)c * S;
            memset(row, 0, S * sizeof(double));
            for (int j = 0; j < t->nn; j++) {
                int lv = t->nl[j];
                if (r == 1) { if (lv < S) row[lv] += 1; continue; }
                if (t->nctx[j] < 0) continue;
                double *nr = prev + (size_t)t->nctx[j] * S;
                for (int s = lv; s < S; s++) row[s] += nr[s - lv];
            }
        }
        int L = r + k;
        for (int c = 0; c < N; c++) {
            int base = ot->ln_level[L] + ot->ctx[c].ip_level;
            double *row = cur + (size_t)c * S;
            for (int s = 0; s + base < S; s++) ks[s + base] += row[s];
        }
        double *tmp = prev; prev = cur; cur = tmp;
    }
    free(prev); free(cur);
}

/* Write ctx key as characters */
static void put_key(FILE *fp, OmenTrainer *ot, const uint8_t *key, int k) {
    for (int i = 0; i < k; i++) fputs(ot->alpha[key[i] - 1], fp);
}

typedef struct { int level; double v; } LevelVal;
static int cmp_lv_desc(const void *a, const void *b) {
    const LevelVal *x = a, *y = b;
    if (x->v != y->v) return x->v < y->v ? 1 : -1;
    return x->level - y->level;
}

/* Smooth, count keyspace and per-level passwords, and write Omen/.
 * Returns the number of levels given a probability (0: no OMEN data). */
int omen_finish(OmenTrainer *ot, const char *omen_dir) {
    char path[PCFG_MAXPATH];
    FILE *fp;
    int k = ot->ngram - 1;

    if (!ot->alpha || ot->nctx == 0) {
        fprintf(stderr, "pcfg: OMEN: no n-grams trained, no Omen data written\n");
        return 0;
    }
    omen_smooth(ot);

#ifdef _WIN32
    mkdir(omen_dir);
#else
    mkdir(omen_dir, 0755);
#endif

    snprintf(path, sizeof(path), "%s/config.txt", omen_dir);
    if ((fp = fopen(path, "w"))) {
        fprintf(fp, "[training_settings]\nngram = %d\nencoding = utf-8\n\n", ot->ngram);
        fclose(fp);
    }
    snprintf(path, sizeof(path), "%s/alphabet.txt", omen_dir);
    if ((fp = fopen(path, "w"))) {
        for (int i = 0; i < ot->nalpha; i++) fprintf(fp, "%s\n", ot->alpha[i]);
        fclose(fp);
    }
    const char *names[3] = { "IP.level", "EP.level", "CP.level" };
    for (int f = 0; f < 3; f++) {
        snprintf(path, sizeof(path), "%s/%s", omen_dir, names[f]);
        if (!(fp = fopen(path, "w"))) continue;
        for (int c = 0; c < ot->nctx; c++) {
            TCtx *t = &ot->ctx[c];
            if (f < 2) {
                fprintf(fp, "%d\t", f == 0 ? t->ip_level : t->ep_level);
                put_key(fp, ot, t->key, k);
                fputc('\n', fp);
            } else {
                for (int j = 0; j < t->nn; j++) {
                    fprintf(fp, "%d\t", t->nl[j]);
                    put_key(fp, ot, t->key, k);
                    fprintf(fp, "%s\n", ot->alpha[t->nx[j]]);
                }
            }
        }
        fclose(fp);
    }
    snprintf(path, sizeof(path), "%s/LN.level", omen_dir);
    if ((fp = fopen(path, "w"))) {
        for (int L = 1; L <= OMEN_MAX_LEN; L++) fprintf(fp, "%d\n", ot->ln_level[L]);
        fclose(fp);
    }

    /* Keyspace, stopping as pcfg_cracker does once a level passes 1e10 */
    double ks[OMEN_MAX_GUESS + 1];
    omen_keyspace(ot, ks);
    int top = OMEN_MAX_GUESS;
    for (int s = 0; s <= OMEN_MAX_GUESS; s++)
        if (ks[s] > OMEN_MAX_KEYSPACE) { top = s; break; }

    /* Per-level training passwords, from the sample, scaled to the input */
    double cnt[OMEN_MAX_GUESS + 2] = {0}, wsum = 0, over = 0, none = 0;
    for (int i = 0; i < ot->nsample; i++) {
        int lv = password_level(ot, ot->sample[i].pw, ot->sample[i].len);
        double w = (double)ot->sample[i].w;
        wsum += w;
        if (lv < 0) none += w;
        else if (lv <= OMEN_MAX_GUESS) cnt[lv] += w;
        else over += w;
    }
    double scale = (wsum > 0 && ot->nsample > 0)
                 ? (double)ot->seen / (double)ot->nsample : 1.0;

    snprintf(path, sizeof(path), "%s/omen_keyspace.txt", omen_dir);
    if ((fp = fopen(path, "w"))) {
        for (int s = 0; s <= top; s++)
            if (ks[s] > 0) fprintf(fp, "%d\t%.0f\n", s, ks[s]);
        fclose(fp);
    }
    snprintf(path, sizeof(path), "%s/omen_pws_per_level.txt", omen_dir);
    if ((fp = fopen(path, "w"))) {
        LevelVal lv[OMEN_MAX_GUESS + 2];
        int n = 0;
        for (int s = 0; s <= OMEN_MAX_GUESS; s++)
            if (cnt[s] > 0) { lv[n].level = s; lv[n].v = cnt[s]; n++; }
        if (none > 0) { lv[n].level = -1; lv[n].v = none; n++; }
        qsort(lv, n, sizeof(LevelVal), cmp_lv_desc);
        for (int i = 0; i < n; i++)
            fprintf(fp, "%d\t%.0f\n", lv[i].level, lv[i].v * scale);
        fclose(fp);
    }

    /* P(one guess at level L) = share of training passwords at L / keyspace */
    LevelVal pr[OMEN_MAX_GUESS + 1];
    int npr = 0;
    for (int s = 0; s <= top; s++) {
        if (ks[s] <= 0 || cnt[s] <= 0 || wsum <= 0) continue;
        pr[npr].level = s;
        pr[npr].v = cnt[s] / wsum / ks[s];
        npr++;
    }
    qsort(pr, npr, sizeof(LevelVal), cmp_lv_desc);
    snprintf(path, sizeof(path), "%s/pcfg_omen_prob.txt", omen_dir);
    if ((fp = fopen(path, "w"))) {
        char pbuf[64];
        for (int i = 0; i < npr; i++) {
            format_prob(pr[i].v, pbuf, sizeof(pbuf));
            fprintf(fp, "%d\t%s\n", pr[i].level, pbuf);
        }
        fclose(fp);
    }
    double tot = 0;
    for (int s = 0; s <= top; s++) tot += ks[s];
    fprintf(stderr, "pcfg: OMEN: %d characters, %d contexts, %d levels, "
            "%.0f guesses; %.1f%% of training passwords reachable\n",
            ot->nalpha, ot->nctx, npr, tot,
            wsum > 0 ? 100.0 * (wsum - none - over) / wsum : 0.0);
    (void)over;
    return npr;
}

void omen_free(OmenTrainer *ot) {
    if (!ot) return;
    for (int c = 0; c < ot->nctx; c++) {
        free(ot->ctx[c].nx); free(ot->ctx[c].nc);
        free(ot->ctx[c].nl); free(ot->ctx[c].nctx);
    }
    free(ot->ctx);
    for (int i = 0; i < ot->nsample; i++) free(ot->sample[i].pw);
    free(ot->sample);
    for (int i = 0; i < ot->nalpha; i++) free(ot->alpha[i]);
    free(ot->alpha);
    Word_t bytes;
    JSLFA(bytes, ot->alpha_map);
    JSLFA(bytes, ot->ctx_map);
    (void)bytes;
    free(ot);
}

/* ================================================================
 * Loading and generation
 * ================================================================ */

typedef struct {
    const char *ch;     /* next character */
    int chlen;
    int level;
    int nctx;           /* context after it, -1 if none */
} MNext;

typedef struct {
    const char *key;    /* n-1 characters, raw bytes */
    int keylen;
    int ip_level;       /* 99 = not a starting context */
    int nn;
    MNext *next;        /* sorted by level */
    uint32_t *reach;    /* reach[r]: bit s set if r more characters can
                           cost exactly s levels */
} MCtx;

struct OmenModel {
    int ngram, bytechars;
    MCtx *ctx;
    int nctx, ctxcap;
    Pvoid_t map;                        /* JudySL key -> id + 1 */
    int ln_level[OMEN_MAX_LEN + 1];     /* by length in characters */
    int *ip_list[OMEN_MAX_LEVEL + 1];   /* contexts by IP level */
    int ip_n[OMEN_MAX_LEVEL + 1];
    char **alpha;
    int nalpha;
    double ip_temp, *ip_cum;            /* -P: cumulative IP weights */
};

static int m_ctx(OmenModel *m, const char *key, int keylen, int create) {
    char k[64];
    if (keylen <= 0 || keylen >= (int)sizeof(k)) return -1;
    memcpy(k, key, keylen); k[keylen] = '\0';
    if ((int)strlen(k) != keylen) return -1;
    Word_t *pv;
    if (!create) {
        JSLG(pv, m->map, (uint8_t *)k);
        return pv ? (int)*pv - 1 : -1;
    }
    JSLI(pv, m->map, (uint8_t *)k);
    if (*pv == 0) {
        if (m->nctx >= m->ctxcap) {
            m->ctxcap = m->ctxcap ? m->ctxcap * 2 : 4096;
            m->ctx = realloc(m->ctx, m->ctxcap * sizeof(MCtx));
        }
        MCtx *c = &m->ctx[m->nctx];
        memset(c, 0, sizeof(*c));
        c->key = strdup(k);
        c->keylen = keylen;
        c->ip_level = 99;
        *pv = (Word_t)(++m->nctx);
    }
    return (int)*pv - 1;
}

static int chomp(char *line) {
    int len = strlen(line);
    while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r')) len--;
    line[len] = '\0';
    return len;
}

static int cmp_next(const void *a, const void *b) {
    return ((const MNext *)a)->level - ((const MNext *)b)->level;
}

OmenModel *omen_model_load(const char *gramdir) {
    char path[PCFG_MAXPATH], line[1024];
    FILE *fp;
    OmenModel *m = calloc(1, sizeof(OmenModel));

    /* config.txt: "[training_settings]" + "ngram = N", or 1.21's "ngram=N" */
    snprintf(path, sizeof(path), "%s/Omen/config.txt", gramdir);
    if (!(fp = fopen(path, "r"))) { free(m); return NULL; }
    m->bytechars = 1;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "[training_settings]", 19) == 0) m->bytechars = 0;
        char *p = strstr(line, "ngram");
        if (p && (p = strchr(p, '='))) m->ngram = atoi(p + 1);
    }
    fclose(fp);
    if (m->ngram < 2 || m->ngram > OMEN_MAX_NGRAM) m->ngram = 4;

    snprintf(path, sizeof(path), "%s/Omen/alphabet.txt", gramdir);
    if ((fp = fopen(path, "r"))) {
        int cap = 0;
        while (fgets(line, sizeof(line), fp)) {
            int len = chomp(line);
            for (int i = 0; i < len; ) {
                int l = m->bytechars ? 1 : len;
                if (m->nalpha >= cap) {
                    cap = cap ? cap * 2 : 128;
                    m->alpha = realloc(m->alpha, cap * sizeof(char *));
                }
                m->alpha[m->nalpha] = malloc(l + 1);
                memcpy(m->alpha[m->nalpha], line + i, l);
                m->alpha[m->nalpha][l] = '\0';
                m->nalpha++;
                i += l;
            }
        }
        fclose(fp);
    }

    snprintf(path, sizeof(path), "%s/Omen/IP.level", gramdir);
    if ((fp = fopen(path, "r"))) {
        while (fgets(line, sizeof(line), fp)) {
            int len = chomp(line);
            char *tab = strchr(line, '\t');
            if (!tab) continue;
            int c = m_ctx(m, tab + 1, len - (int)(tab + 1 - line), 1);
            if (c >= 0) m->ctx[c].ip_level = atoi(line);
        }
        fclose(fp);
    }

    /* CP.level: the last character is the transition, the rest the context */
    snprintf(path, sizeof(path), "%s/Omen/CP.level", gramdir);
    if (!(fp = fopen(path, "r"))) { free(m); return NULL; }
    typedef struct { int ctx; char *ch; int chlen, level; } Raw;
    Raw *raw = NULL;
    int nraw = 0, rawcap = 0;
    while (fgets(line, sizeof(line), fp)) {
        int len = chomp(line);
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        char *s = tab + 1;
        int slen = len - (int)(s - line), last = 0;
        for (int i = 0; i < slen; ) {
            last = i;
            i += ch_len(s + i, slen - i, m->bytechars);
        }
        if (last <= 0) continue;
        int c = m_ctx(m, s, last, 1);
        if (c < 0) continue;
        if (nraw >= rawcap) {
            rawcap = rawcap ? rawcap * 2 : 65536;
            raw = realloc(raw, rawcap * sizeof(Raw));
        }
        raw[nraw].ctx = c;
        raw[nraw].chlen = slen - last;
        raw[nraw].ch = malloc(raw[nraw].chlen + 1);
        memcpy(raw[nraw].ch, s + last, raw[nraw].chlen + 1);
        raw[nraw].level = atoi(line);
        nraw++;
    }
    fclose(fp);

    int *fill = calloc(m->nctx + 1, sizeof(int));
    for (int i = 0; i < nraw; i++) m->ctx[raw[i].ctx].nn++;
    for (int c = 0; c < m->nctx; c++)
        m->ctx[c].next = malloc((m->ctx[c].nn ? m->ctx[c].nn : 1) * sizeof(MNext));
    for (int i = 0; i < nraw; i++) {
        MCtx *c = &m->ctx[raw[i].ctx];
        MNext *x = &c->next[fill[raw[i].ctx]++];
        x->ch = raw[i].ch;
        x->chlen = raw[i].chlen;
        x->level = raw[i].level;
        /* following context: drop the first character, append this one */
        char nk[64];
        int drop = ch_len(c->key, c->keylen, m->bytechars);
        int nl = c->keylen - drop + x->chlen;
        x->nctx = -1;
        if (nl < (int)sizeof(nk)) {
            memcpy(nk, c->key + drop, c->keylen - drop);
            memcpy(nk + c->keylen - drop, x->ch, x->chlen);
            x->nctx = m_ctx(m, nk, nl, 0);
        }
    }
    free(fill);
    free(raw);
    for (int c = 0; c < m->nctx; c++)
        qsort(m->ctx[c].next, m->ctx[c].nn, sizeof(MNext), cmp_next);

    /* LN.level: lengths 1..21; 1.21 wrote lengths 0..24 */
    for (int L = 0; L <= OMEN_MAX_LEN; L++) m->ln_level[L] = 99;
    snprintf(path, sizeof(path), "%s/Omen/LN.level", gramdir);
    if ((fp = fopen(path, "r"))) {
        int i = 0;
        while (fgets(line, sizeof(line), fp)) {
            int L = m->bytechars ? i : i + 1;
            if (L >= 1 && L <= OMEN_MAX_LEN) m->ln_level[L] = atoi(line);
            i++;
        }
        fclose(fp);
    }

    for (int c = 0; c < m->nctx; c++) {
        int lv = m->ctx[c].ip_level;
        if (lv < 0 || lv > OMEN_MAX_LEVEL) continue;
        m->ip_list[lv] = realloc(m->ip_list[lv], (m->ip_n[lv] + 1) * sizeof(int));
        m->ip_list[lv][m->ip_n[lv]++] = c;
    }

    /* Exact-sum reachability, so enumeration never enters a dead branch */
    int R = OMEN_MAX_LEN - (m->ngram - 1);
    for (int c = 0; c < m->nctx; c++) {
        m->ctx[c].reach = calloc(R + 1, sizeof(uint32_t));
        m->ctx[c].reach[0] = 1;
    }
    for (int r = 1; r <= R; r++)
        for (int c = 0; c < m->nctx; c++) {
            MCtx *t = &m->ctx[c];
            uint32_t b = 0;
            for (int j = 0; j < t->nn; j++) {
                MNext *x = &t->next[j];
                if (x->level > 31) continue;
                if (r == 1) b |= 1u << x->level;
                else if (x->nctx >= 0) b |= m->ctx[x->nctx].reach[r - 1] << x->level;
            }
            t->reach[r] = b;
        }
    return m;
}

int omen_model_ngram(OmenModel *m) { return m ? m->ngram : 0; }

typedef struct {
    OmenModel *m;
    omen_emit_fn fn;
    void *arg;
    char buf[PCFG_MAXLINE];
    int64_t n;
    int stop;
} Enum;

static void enum_dfs(Enum *e, int c, int r, int budget, int pos) {
    if (e->stop) return;
    MCtx *t = &e->m->ctx[c];
    for (int j = 0; j < t->nn && !e->stop; j++) {
        MNext *x = &t->next[j];
        if (x->level > budget) break;
        if (pos + x->chlen >= PCFG_MAXLINE) continue;
        if (r == 1) {
            if (x->level != budget) continue;
            memcpy(e->buf + pos, x->ch, x->chlen);
            e->n++;
            if (e->fn(e->buf, pos + x->chlen, e->arg)) e->stop = 1;
            continue;
        }
        if (x->nctx < 0) continue;
        if (!((e->m->ctx[x->nctx].reach[r - 1] >> (budget - x->level)) & 1)) continue;
        memcpy(e->buf + pos, x->ch, x->chlen);
        enum_dfs(e, x->nctx, r - 1, budget - x->level, pos + x->chlen);
    }
}

/* Every guess of OMEN level exactly `level`, in pcfg_cracker's order: by LN
 * level, then IP level, then the cheapest transitions first.  fn returns
 * non-zero to stop.  Returns the number of guesses emitted. */
int64_t omen_enumerate(OmenModel *m, int level, omen_emit_fn fn, void *arg) {
    Enum *e = malloc(sizeof(Enum));
    e->m = m; e->fn = fn; e->arg = arg; e->n = 0; e->stop = 0;
    int k = m->ngram - 1;
    for (int lnl = 0; lnl <= OMEN_MAX_LEVEL && lnl <= level && !e->stop; lnl++)
        for (int L = k + 1; L <= OMEN_MAX_LEN && !e->stop; L++) {
            if (m->ln_level[L] != lnl) continue;
            int r = L - k;
            for (int ipl = 0; ipl <= OMEN_MAX_LEVEL && lnl + ipl <= level && !e->stop; ipl++)
                for (int i = 0; i < m->ip_n[ipl] && !e->stop; i++) {
                    int c = m->ip_list[ipl][i];
                    int budget = level - lnl - ipl;
                    if (budget > 31 || !((m->ctx[c].reach[r] >> budget) & 1)) continue;
                    memcpy(e->buf, m->ctx[c].key, m->ctx[c].keylen);
                    enum_dfs(e, c, r, budget, m->ctx[c].keylen);
                }
        }
    int64_t n = e->n;
    free(e);
    return n;
}

/* One random word of nchars characters.
 *   temp > 0: each step weighted exp(-level/temp) (-P sampling);
 *   temp <= 0: start at IP level <= max_level and take a random one of the
 *   cheapest transitions, if it is within max_level (-A).
 * Returns the byte length, 0 if no word was found. */
int omen_walk(OmenModel *m, int nchars, double temp, int max_level,
              char *out, int outmax, uint64_t *rng) {
    if (!m || m->nctx == 0 || nchars < m->ngram || nchars > OMEN_MAX_LEN) return 0;
    int k = m->ngram - 1;

    if (temp > 0 && m->ip_temp != temp) {
        free(m->ip_cum);
        m->ip_cum = malloc((m->nctx + 1) * sizeof(double));
        double acc = 0;
        for (int c = 0; c < m->nctx; c++) {
            if (m->ctx[c].ip_level <= OMEN_MAX_LEVEL)
                acc += exp(-m->ctx[c].ip_level / temp);
            m->ip_cum[c] = acc;
        }
        m->ip_temp = temp;
    }

    for (int attempt = 0; attempt < 200; attempt++) {
        int c = -1;
        if (temp > 0) {
            double total = m->ip_cum[m->nctx - 1];
            if (total <= 0) return 0;
            double r = rand01(rng) * total;
            int lo = 0, hi = m->nctx - 1;
            while (lo < hi) {
                int mid = (lo + hi) / 2;
                if (m->ip_cum[mid] < r) lo = mid + 1; else hi = mid;
            }
            c = lo;
        } else {
            int n = 0;
            for (int l = 0; l <= max_level && l <= OMEN_MAX_LEVEL; l++) n += m->ip_n[l];
            if (n == 0) return 0;
            int pick = (int)(rand01(rng) * n);
            for (int l = 0; l <= max_level && l <= OMEN_MAX_LEVEL; l++) {
                if (pick < m->ip_n[l]) { c = m->ip_list[l][pick]; break; }
                pick -= m->ip_n[l];
            }
        }
        if (c < 0 || m->ctx[c].keylen >= outmax) continue;
        int pos = m->ctx[c].keylen;
        memcpy(out, m->ctx[c].key, pos);
        int ok = 1;
        for (int step = k; step < nchars && ok; step++) {
            MCtx *t = &m->ctx[c];
            int last = (step == nchars - 1), pick = -1;
            if (temp > 0) {
                double w[256], total = 0;
                for (int j = 0; j < t->nn && j < 256; j++) {
                    w[j] = (last || t->next[j].nctx >= 0)
                         ? exp(-t->next[j].level / temp) : 0;
                    total += w[j];
                }
                if (total > 0) {
                    double r = rand01(rng) * total;
                    for (int j = 0; j < t->nn && j < 256; j++) {
                        r -= w[j];
                        if (w[j] > 0 && r <= 0) { pick = j; break; }
                    }
                    if (pick < 0)
                        for (int j = t->nn - 1; j >= 0; j--)
                            if (w[j] > 0) { pick = j; break; }
                }
            } else {
                int best = 99, nb = 0;
                for (int j = 0; j < t->nn; j++) {
                    if (!last && t->next[j].nctx < 0) continue;
                    if (t->next[j].level < best) { best = t->next[j].level; nb = 0; }
                    if (t->next[j].level == best) nb++;
                }
                if (nb > 0 && best <= max_level) {
                    int want = (int)(rand01(rng) * nb);
                    for (int j = 0; j < t->nn; j++) {
                        if (!last && t->next[j].nctx < 0) continue;
                        if (t->next[j].level == best && want-- == 0) { pick = j; break; }
                    }
                }
            }
            if (pick < 0 || pos + t->next[pick].chlen >= outmax) { ok = 0; break; }
            memcpy(out + pos, t->next[pick].ch, t->next[pick].chlen);
            pos += t->next[pick].chlen;
            c = t->next[pick].nctx;
        }
        if (ok) { out[pos] = '\0'; return pos; }
    }
    return 0;
}

/* One whole OMEN word for -P: a length weighted e^(-LN level/temp) over
 * lengths ngram..21, then omen_walk() at the same temperature. */
int omen_sample(OmenModel *m, double temp, char *out, int outmax, uint64_t *rng) {
    if (!m || temp <= 0) return 0;
    double w[OMEN_MAX_LEN + 1], total = 0;
    for (int L = 0; L <= OMEN_MAX_LEN; L++) {
        w[L] = (L >= m->ngram && m->ln_level[L] <= OMEN_MAX_LEVEL)
             ? exp(-m->ln_level[L] / temp) : 0;
        total += w[L];
    }
    if (total <= 0) return 0;
    for (int attempt = 0; attempt < 20; attempt++) {
        double r = rand01(rng) * total;
        int L = OMEN_MAX_LEN;
        for (int i = 0; i <= OMEN_MAX_LEN; i++) {
            r -= w[i];
            if (w[i] > 0 && r <= 0) { L = i; break; }
        }
        int n = omen_walk(m, L, temp, 0, out, outmax, rng);
        if (n > 0) return n;
    }
    return 0;
}

/* OMEN level of one password under a loaded model: LN + IP + every
 * transition, as pcfg_cracker's find_omen_level scores it.  -1 when the
 * model cannot write it (a length outside ngram..21, a context or transition
 * it never saw).  Used by -D to count what the M structure reaches. */
int omen_password_level(OmenModel *m, const char *pw, int pwlen) {
    if (!m) return -1;
    int off[OMEN_MAX_LEN + 1], len[OMEN_MAX_LEN + 1], L = 0;
    for (int i = 0; i < pwlen; ) {
        if (L >= OMEN_MAX_LEN) return -1;
        int l = ch_len(pw + i, pwlen - i, m->bytechars);
        off[L] = i; len[L] = l; L++;
        i += l;
    }
    int k = m->ngram - 1;
    if (L < m->ngram || m->ln_level[L] > OMEN_MAX_LEVEL) return -1;
    int c = m_ctx(m, pw, off[k - 1] + len[k - 1], 0);
    if (c < 0 || m->ctx[c].ip_level > OMEN_MAX_LEVEL) return -1;
    int level = m->ln_level[L] + m->ctx[c].ip_level;
    for (int i = k; i < L; i++) {
        MCtx *t = &m->ctx[c];
        int j;
        for (j = 0; j < t->nn; j++)
            if (t->next[j].chlen == len[i] &&
                memcmp(t->next[j].ch, pw + off[i], len[i]) == 0) break;
        if (j == t->nn) return -1;
        level += t->next[j].level;
        c = t->next[j].nctx;
        if (c < 0 && i + 1 < L) return -1;
    }
    return level;
}
