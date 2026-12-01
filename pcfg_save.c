/*
 * pcfg_save.c - Save and load grammar files
 *
 * Output format is compatible with pcfg-go:
 *   Rules/{name}/config.ini
 *   Rules/{name}/Grammar/grammar.txt
 *   Rules/{name}/Alpha/1.txt, 2.txt, ...
 *   Rules/{name}/Capitalization/1.txt, 2.txt, ...
 *   Rules/{name}/Digits/1.txt, 2.txt, ...
 *   Rules/{name}/Other/1.txt, 2.txt, ...
 *   Rules/{name}/Years/1.txt
 *   Rules/{name}/Context/1.txt
 *   Rules/{name}/Keyboard/4.txt, 5.txt, ...
 *
 * TSV format: value\tprobability\n
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <time.h>
#include <math.h>
#include <unistd.h>

#include "pcfg.h"

/* Copy one file verbatim.  Returns 0 on success, -1 otherwise. */
static int copy_file(const char *src, const char *dst) {
    FILE *fin = fopen(src, "rb");
    if (!fin) return -1;
    FILE *fout = fopen(dst, "wb");
    if (!fout) { fclose(fin); return -1; }
    char buf[65536];
    size_t n;
    int rc = 0;
    while ((n = fread(buf, 1, sizeof(buf), fin)) > 0) {
        if (fwrite(buf, 1, n, fout) != n) { rc = -1; break; }
    }
    if (fclose(fout) != 0) rc = -1;
    fclose(fin);
    return rc;
}

/* ---- file_totals.txt ----
 * Terminal files carry a decimal probability, the one form pcfg_cracker,
 * pcfg-go and hashcat -a 4 all read: hashcat parses the field with strtod, so
 * the old "256/2954" read as 256, and pcfg-go splits at the first tab and
 * drops any line whose remainder is not a float, so a third column is not an
 * option either.  Merge and diagnose need the integer counts back, so each
 * file's total is kept in one sidecar at the grammar root, which the other
 * readers never open:  "Alpha/6.txt<TAB>2954".  A %.17g probability times
 * that total rounds to the exact count.  Grammars written before this carry
 * "count/total" in the file itself and are still read. */
static FILE  *Totals_fp;
static size_t Totals_rootlen;

static void totals_open(const char *root) {
    char path[PCFG_MAXPATH];
    snprintf(path, sizeof(path), "%s/file_totals.txt", root);
    Totals_fp = fopen(path, "w");
    if (!Totals_fp)
        fprintf(stderr, "pcfg: cannot create \"%s\": %s\n", path, strerror(errno));
    Totals_rootlen = strlen(root);
}

static void totals_close(void) {
    if (Totals_fp) fclose(Totals_fp);
    Totals_fp = NULL;
}

static Pvoid_t Totals_loaded;   /* JudySL: root dir -> 1 once read */
static Pvoid_t Totals_map;      /* JudySL: full file path -> total */

int64_t pcfg_file_total(const char *path) {
    /* Terminal files sit one level below the root: root/Sub/file.txt */
    char root[PCFG_MAXPATH];
    snprintf(root, sizeof(root), "%s", path);
    for (int up = 0; up < 2; up++) {
        char *sl = strrchr(root, '/');
        if (!sl) return 0;
        *sl = '\0';
    }
    Word_t *pv;
    JSLI(pv, Totals_loaded, (uint8_t *)root);
    if (*pv == 0) {
        *pv = 1;
        char tp[PCFG_MAXPATH], line[PCFG_MAXPATH], full[PCFG_MAXPATH * 2];
        snprintf(tp, sizeof(tp), "%s/file_totals.txt", root);
        FILE *fp = fopen(tp, "r");
        if (fp) {
            while (fgets(line, sizeof(line), fp)) {
                char *tab = strchr(line, '\t');
                if (!tab) continue;
                *tab = '\0';
                snprintf(full, sizeof(full), "%s/%s", root, line);
                Word_t *tv;
                JSLI(tv, Totals_map, (uint8_t *)full);
                *tv = (Word_t)strtoll(tab + 1, NULL, 10);
            }
            fclose(fp);
        }
    }
    JSLG(pv, Totals_map, (const uint8_t *)path);
    return pv ? (int64_t)*pv : 0;
}

/* Count for one line's probability field: exact from "count/total", or
 * from a decimal and the file's recorded total.  0 when the file has no
 * recorded total (a pcfg-go or pcfg_cracker grammar). */
int64_t pcfg_prob_count(const char *path, const char *probstr) {
    if (strchr(probstr, '/'))
        return strtoll(probstr, NULL, 10);
    int64_t total = pcfg_file_total(path);
    if (total <= 0) return 0;
    return llround(strtod(probstr, NULL) * (double)total);
}

/* ---- Sorting helper for counter entries ---- */
typedef struct {
    char *key;
    int64_t count;
} CountEntry;

static int cmp_count_desc(const void *a, const void *b) {
    const CountEntry *ca = (const CountEntry *)a;
    const CountEntry *cb = (const CountEntry *)b;
    if (ca->count != cb->count)
        return (cb->count > ca->count) ? 1 : -1;
    return strcmp(ca->key, cb->key);
}

/* ---- Collect counter entries into sorted array ----
 * admit_min: skip entries with count < admit_min (0 = keep all)
 */
static int collect_counter(Counter c, CountEntry **out, int64_t *total_out, int admit_min) {
    int count = 0, cap = 1024;
    CountEntry *entries = malloc(cap * sizeof(CountEntry));
    if (!entries) return 0;

    uint8_t idx[PCFG_MAXLINE];
    Word_t *pv;
    int64_t total = 0;

    idx[0] = '\0';
    JSLF(pv, c, idx);
    while (pv) {
        if (count >= cap) {
            cap *= 2;
            entries = realloc(entries, cap * sizeof(CountEntry));
            if (!entries) return 0;
        }
        int64_t val = (int64_t)*pv;
        if (admit_min > 0 && val < admit_min) {
            JSLN(pv, c, idx);
            continue;
        }
        entries[count].key = strdup((char *)idx);
        entries[count].count = val;
        total += val;
        count++;
        JSLN(pv, c, idx);
    }

    qsort(entries, count, sizeof(CountEntry), cmp_count_desc);
    *out = entries;
    if (total_out) *total_out = total;
    return count;
}

static void free_entries(CountEntry *entries, int count) {
    for (int i = 0; i < count; i++)
        free(entries[i].key);
    free(entries);
}

/* ---- Write a TSV probability file ---- */
#define WBUF_SIZE (1024*1024)
static int write_prob_file(const char *path, CountEntry *entries, int count, int64_t total) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fprintf(stderr, "pcfg: cannot create \"%s\": %s\n", path, strerror(errno));
        return -1;
    }

    char *wbuf = malloc(WBUF_SIZE);
    if (!wbuf) { close(fd); return -1; }
    int wpos = 0;

    char pbuf[64];
    for (int i = 0; i < count; i++) {
        int klen = strlen(entries[i].key);
        format_prob((double)entries[i].count / (double)total, pbuf, sizeof(pbuf));
        int plen = strlen(pbuf);
        int need = klen + 1 + plen + 1;

        if (wpos + need >= WBUF_SIZE) {
            write(fd, wbuf, wpos);
            wpos = 0;
        }

        memcpy(wbuf + wpos, entries[i].key, klen);
        wpos += klen;
        wbuf[wpos++] = '\t';
        memcpy(wbuf + wpos, pbuf, plen);
        wpos += plen;
        wbuf[wpos++] = '\n';
    }
    if (wpos > 0)
        write(fd, wbuf, wpos);

    close(fd);
    free(wbuf);
    if (Totals_fp && strlen(path) > Totals_rootlen)
        fprintf(Totals_fp, "%s\t%" PRId64 "\n", path + Totals_rootlen + 1, total);
    return 0;
}

/* ---- Helper: ensure directory exists ---- */
static void ensure_dir(const char *path) {
#ifdef _WIN32
    mkdir(path);
#else
    mkdir(path, 0755);
#endif
}

/* ---- Save length-indexed counters ----
 * For Alpha, Digits, Other, Keyboard, Capitalization.
 * Creates subdir/{length}.txt for each length.
 * Returns list of filenames written (for config.ini).
 */
static int save_len_counters(const char *subdir, LenCounters lc,
                             int *lens, int *nlens, int admit_min) {
    ensure_dir(subdir);

    Word_t idx = 0;
    Word_t *pv;
    int n = 0;

    JLF(pv, lc, idx);
    while (pv) {
        Counter c = *(Counter *)pv;
        int len = (int)idx;

        CountEntry *entries;
        int64_t total;
        int count = collect_counter(c, &entries, &total, admit_min);
        if (count > 0 && total > 0) {
            char path[PCFG_MAXPATH];
            snprintf(path, sizeof(path), "%s/%d.txt", subdir, len);
            write_prob_file(path, entries, count, total);
            if (lens && n < 256)
                lens[n] = len;
            n++;
        }
        free_entries(entries, count);
        JLN(pv, lc, idx);
    }

    if (nlens) *nlens = n;
    return 0;
}

/* ---- Save flat counter to single file ---- */
static int save_flat_counter(const char *subdir, const char *filename,
                             Counter c) {
    if (!c) return 0;

    ensure_dir(subdir);

    CountEntry *entries;
    int64_t total;
    int count = collect_counter(c, &entries, &total, 0);
    if (count <= 0 || total <= 0) {
        if (entries) free_entries(entries, count);
        return 0;
    }

    char path[PCFG_MAXPATH];
    snprintf(path, sizeof(path), "%s/%s", subdir, filename);
    int rc = write_prob_file(path, entries, count, total);
    free_entries(entries, count);
    return rc;
}

/* ---- Generate random hex UUID ---- */
static void gen_uuid(char *buf, int len) {
    static int seeded = 0;
    if (!seeded) {
        srand((unsigned)time(NULL) ^ (unsigned)getpid());
        seeded = 1;
    }
    const char hex[] = "0123456789abcdef";
    for (int i = 0; i < len - 1 && i < 32; i++)
        buf[i] = hex[rand() % 16];
    buf[len > 32 ? 32 : len - 1] = '\0';
}

/* What was actually written to disk, so config.ini can describe it.
 * Section-type letters that carry no entries get no stanza and no
 * transition, which is how a reader tells an absent type from an empty one. */
typedef struct {
    int *alpha,  nalpha;
    int *digit,  ndigits;
    int *other,  nother;
    int *kbd,    nkbd;
    int *mask,   nmask;
    int *leet,   nleet;
    int *date,   ndates;
    int *repeat, nrepeats;
    char  semletters[64];   /* distinct category letters, in load order */
    int   nsem;
    char (*semfiles)[PCFG_MAXTYPE];  /* type keys written under Sem/ */
    int   nsemfiles;
} SavedLens;

/* ---- Write config.ini ---- */
static int write_config(const char *outdir, TrainCtx *ctx, const SavedLens *sl) {
    char path[PCFG_MAXPATH];
    snprintf(path, sizeof(path), "%s/config.ini", outdir);

    FILE *fp = fopen(path, "w");
    if (!fp) {
        fprintf(stderr, "pcfg: cannot create \"%s\": %s\n", path, strerror(errno));
        return -1;
    }

    char uuid[64];
    gen_uuid(uuid, sizeof(uuid));

    /* Extract base filename */
    const char *basename = ctx->filename;
    const char *slash = strrchr(basename, '/');
    if (slash) basename = slash + 1;

    fprintf(fp, "[TRAINING_PROGRAM_DETAILS]\n");
    /* pcfg_cracker refuses a ruleset whose major version is below its own
     * (4), comparing the first dotted field as a string, so "0.1.0 (C)"
     * stopped its guesser outright.  The format is pcfg_cracker 4.7's. */
    fprintf(fp, "contact = https://github.com/Cynosureprime/Cpcfg\n");
    fprintf(fp, "author = Cpcfg\n");
    fprintf(fp, "program = PCFG Trainer\n");
    fprintf(fp, "version = 4.7\n");
    fprintf(fp, "\n");

    fprintf(fp, "[TRAINING_DATASET_DETAILS]\n");
    fprintf(fp, "comments = %s\n", ctx->comments ? ctx->comments : "");
    fprintf(fp, "filename = %s\n", basename);
    fprintf(fp, "encoding = utf-8\n");
    fprintf(fp, "uuid = %s\n", uuid);
    fprintf(fp, "number_of_passwords_in_set = %" PRId64 "\n", ctx->total_passwords);
    fprintf(fp, "number_of_encoding_errors = %" PRId64 "\n", ctx->encoding_errors);
    /* The parse options -D has to repeat; it reads them from here. */
    fprintf(fp, "cpcfg_dates = %d\n", DetectDates);
    fprintf(fp, "cpcfg_repeats = %d\n", DetectRepeats);
    fprintf(fp, "cpcfg_categories = %s\n", ctx->semdir ? ctx->semdir : "");
    fprintf(fp, "\n");

    /* START section - base structure */
    fprintf(fp, "[START]\n");
    fprintf(fp, "name = Base Structure\n");
    fprintf(fp, "function = Transparent\n");
    fprintf(fp, "directory = Grammar\n");
    fprintf(fp, "file_type = Flat\n");
    fprintf(fp, "inject_type = Wordlist\n");
    fprintf(fp, "is_terminal = False\n");
    fprintf(fp, "replacements = [");
    fprintf(fp, "{\"Config_id\": \"BASE_A\", \"Transition_id\": \"A\"}");
    fprintf(fp, ", {\"Config_id\": \"BASE_D\", \"Transition_id\": \"D\"}");
    fprintf(fp, ", {\"Config_id\": \"BASE_O\", \"Transition_id\": \"O\"}");
    fprintf(fp, ", {\"Config_id\": \"BASE_K\", \"Transition_id\": \"K\"}");
    fprintf(fp, ", {\"Config_id\": \"BASE_X\", \"Transition_id\": \"X\"}");
    fprintf(fp, ", {\"Config_id\": \"BASE_Y\", \"Transition_id\": \"Y\"}");
    /* Section types this build can also emit into a base structure.  They
     * were missing here: a grammar with dates in it named B in grammar.txt
     * and then said nothing about B, so any reader that works from
     * config.ini - pcfg-go and pcfg_cracker both do - saw an undefined
     * type.  Date detection is on by default, so this was the ordinary
     * case, not an opt-in one. */
    if (sl->ndates > 0)
        fprintf(fp, ", {\"Config_id\": \"BASE_B\", \"Transition_id\": \"B\"}");
    if (sl->nrepeats > 0)
        fprintf(fp, ", {\"Config_id\": \"BASE_R\", \"Transition_id\": \"R\"}");
    for (int i = 0; i < sl->nsem; i++)
        fprintf(fp, ", {\"Config_id\": \"BASE_%c\", \"Transition_id\": \"%c\"}",
                sl->semletters[i], sl->semletters[i]);
    fprintf(fp, "]\n");
    fprintf(fp, "filenames = [\"grammar.txt\"]\n");
    fprintf(fp, "\n");

    /* BASE_A */
    fprintf(fp, "[BASE_A]\n");
    fprintf(fp, "name = A\n");
    fprintf(fp, "function = Shadow\n");
    fprintf(fp, "directory = Alpha\n");
    fprintf(fp, "file_type = Length\n");
    fprintf(fp, "inject_type = Wordlist\n");
    fprintf(fp, "is_terminal = False\n");
    fprintf(fp, "replacements = [{\"Config_id\": \"CAPITALIZATION\", \"Transition_id\": \"Capitalization\"}");
    if (sl->nleet > 0)
        fprintf(fp, ", {\"Config_id\": \"LEET\", \"Transition_id\": \"Leet\"}");
    fprintf(fp, "]\n");
    fprintf(fp, "filenames = [");
    for (int i = 0; i < sl->nalpha; i++)
        fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->alpha[i]);
    fprintf(fp, "]\n\n");

    /* BASE_D */
    fprintf(fp, "[BASE_D]\n");
    fprintf(fp, "name = D\n");
    fprintf(fp, "function = Copy\n");
    fprintf(fp, "directory = Digits\n");
    fprintf(fp, "file_type = Length\n");
    fprintf(fp, "inject_type = Copy\n");
    fprintf(fp, "is_terminal = True\n");
    fprintf(fp, "filenames = [");
    for (int i = 0; i < sl->ndigits; i++)
        fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->digit[i]);
    fprintf(fp, "]\n\n");

    /* BASE_O */
    fprintf(fp, "[BASE_O]\n");
    fprintf(fp, "name = O\n");
    fprintf(fp, "function = Copy\n");
    fprintf(fp, "directory = Other\n");
    fprintf(fp, "file_type = Length\n");
    fprintf(fp, "inject_type = Copy\n");
    fprintf(fp, "is_terminal = True\n");
    fprintf(fp, "filenames = [");
    for (int i = 0; i < sl->nother; i++)
        fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->other[i]);
    fprintf(fp, "]\n\n");

    /* BASE_K */
    fprintf(fp, "[BASE_K]\n");
    fprintf(fp, "name = K\n");
    fprintf(fp, "function = Copy\n");
    fprintf(fp, "directory = Keyboard\n");
    fprintf(fp, "file_type = Length\n");
    fprintf(fp, "inject_type = Copy\n");
    fprintf(fp, "is_terminal = True\n");
    fprintf(fp, "filenames = [");
    for (int i = 0; i < sl->nkbd; i++)
        fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->kbd[i]);
    fprintf(fp, "]\n\n");

    /* BASE_X */
    fprintf(fp, "[BASE_X]\n");
    fprintf(fp, "name = X\n");
    fprintf(fp, "function = Copy\n");
    fprintf(fp, "directory = Context\n");
    fprintf(fp, "file_type = Flat\n");
    fprintf(fp, "inject_type = Copy\n");
    fprintf(fp, "is_terminal = True\n");
    fprintf(fp, "filenames = [\"1.txt\"]\n\n");

    /* BASE_Y */
    fprintf(fp, "[BASE_Y]\n");
    fprintf(fp, "name = Y\n");
    fprintf(fp, "function = Copy\n");
    fprintf(fp, "directory = Years\n");
    fprintf(fp, "file_type = Flat\n");
    fprintf(fp, "inject_type = Copy\n");
    fprintf(fp, "is_terminal = True\n");
    fprintf(fp, "filenames = [\"1.txt\"]\n\n");

    /* BASE_B - date-shaped digit runs */
    if (sl->ndates > 0) {
        fprintf(fp, "[BASE_B]\n");
        fprintf(fp, "name = B\n");
        fprintf(fp, "function = Copy\n");
        fprintf(fp, "directory = Dates\n");
        fprintf(fp, "file_type = Length\n");
        fprintf(fp, "inject_type = Copy\n");
        fprintf(fp, "is_terminal = True\n");
        fprintf(fp, "filenames = [");
        for (int i = 0; i < sl->ndates; i++)
            fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->date[i]);
        fprintf(fp, "]\n\n");
    }

    /* BASE_R - repeated strings */
    if (sl->nrepeats > 0) {
        fprintf(fp, "[BASE_R]\n");
        fprintf(fp, "name = R\n");
        fprintf(fp, "function = Copy\n");
        fprintf(fp, "directory = Repeats\n");
        fprintf(fp, "file_type = Length\n");
        fprintf(fp, "inject_type = Copy\n");
        fprintf(fp, "is_terminal = True\n");
        fprintf(fp, "filenames = [");
        for (int i = 0; i < sl->nrepeats; i++)
            fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->repeat[i]);
        fprintf(fp, "]\n\n");
    }

    /* BASE_<letter> - semantic categories.
     *
     * Sem/ names its files by the whole type key ("N4.txt"), not by length
     * ("4.txt") the way every other Length directory does, so filenames is
     * listed explicitly and a reader must open what is named rather than
     * derive it.  Making Sem/ a directory per letter would fit the existing
     * schema and is worth doing, but it changes the on-disk format and is
     * blazer's call, not something to slip into a merge. */
    for (int i = 0; i < sl->nsem; i++) {
        char L = sl->semletters[i];
        fprintf(fp, "[BASE_%c]\n", L);
        fprintf(fp, "name = %c\n", L);
        fprintf(fp, "function = Shadow\n");
        fprintf(fp, "directory = Sem\n");
        fprintf(fp, "file_type = Length\n");
        fprintf(fp, "inject_type = Wordlist\n");
        fprintf(fp, "is_terminal = False\n");
        fprintf(fp, "replacements = [{\"Config_id\": \"CAPITALIZATION\", \"Transition_id\": \"Capitalization\"}");
        if (sl->nleet > 0)
            fprintf(fp, ", {\"Config_id\": \"LEET\", \"Transition_id\": \"Leet\"}");
        fprintf(fp, "]\n");
        fprintf(fp, "filenames = [");
        int first = 1;
        for (int j = 0; j < sl->nsemfiles; j++) {
            if (sl->semfiles[j][0] != L) continue;
            fprintf(fp, "%s\"%s.txt\"", first ? "" : ", ", sl->semfiles[j]);
            first = 0;
        }
        fprintf(fp, "]\n\n");
    }

    /* LEET - substitution masks, applied over an alpha value like case */
    if (sl->nleet > 0) {
        fprintf(fp, "[LEET]\n");
        fprintf(fp, "name = L\n");
        fprintf(fp, "function = Leet\n");
        fprintf(fp, "directory = Leet\n");
        fprintf(fp, "file_type = Length\n");
        fprintf(fp, "is_terminal = True\n");
        fprintf(fp, "filenames = [");
        for (int i = 0; i < sl->nleet; i++)
            fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->leet[i]);
        fprintf(fp, "]\n\n");
    }

    /* CAPITALIZATION */
    fprintf(fp, "[CAPITALIZATION]\n");
    fprintf(fp, "name = C\n");
    fprintf(fp, "function = Capitalization\n");
    fprintf(fp, "directory = Capitalization\n");
    fprintf(fp, "file_type = Length\n");
    fprintf(fp, "is_terminal = True\n");
    fprintf(fp, "filenames = [");
    for (int i = 0; i < sl->nmask; i++)
        fprintf(fp, "%s\"%d.txt\"", i ? ", " : "", sl->mask[i]);
    fprintf(fp, "]\n\n");

    fclose(fp);
    return 0;
}

/* ---- Corpus smoothing (SE#PCFG-style, -s) ----
 * Reserves a fraction of each terminal distribution's mass for corpus words
 * not observed in training.  Injected as pseudo-counts into the counters
 * before saving, so probabilities written to disk come out consistent.
 * Corpus layout: JudySL letter ("N", or "_" for the fallback-A corpus) →
 * JudyL codepoint-length → JudySL word → 1. */
static void corpus_add_word(Pvoid_t *corpus, char letter, const char *word) {
    char lkey[2] = { letter ? letter : '_', '\0' };
    Word_t *lp;
    JSLI(lp, *corpus, (uint8_t *)lkey);
    /* lp is the slot holding the letter → length-map pointer */
    Word_t *lp2;
    JLI(lp2, *(Pvoid_t *)lp, (Word_t)utf8_cplen(word, (int)strlen(word)));
    /* lp2 is the slot holding the length → word-set pointer */
    Word_t *wp;
    JSLI(wp, *(Pvoid_t *)lp2, (uint8_t *)word);
    *wp = 1;
}

static void smooth_inject(Counter *c, Pvoid_t *words, double frac) {
    /* observed total */
    int64_t total = 0;
    uint8_t idx[PCFG_MAXLINE];
    Word_t *pv;
    idx[0] = '\0';
    JSLF(pv, *c, idx);
    while (pv) { total += (int64_t)*pv; JSLN(pv, *c, idx); }
    if (total <= 0) return;

    /* corpus words this type has never seen */
    char **unobs = NULL;
    int n = 0, cap = 0;
    idx[0] = '\0';
    JSLF(pv, *words, idx);
    while (pv) {
        Word_t *hit;
        JSLG(hit, *c, idx);
        if (!hit) {
            if (n >= cap) {
                cap = cap ? cap * 2 : 64;
                unobs = realloc(unobs, cap * sizeof(char *));
                if (!unobs) return;
            }
            unobs[n++] = strdup((char *)idx);
        }
        JSLN(pv, *words, idx);
    }
    if (n == 0) { free(unobs); return; }

    int64_t pseudo = (int64_t)ceil((frac / (1.0 - frac)) * (double)total / (double)n);
    if (pseudo < 1) pseudo = 1;
    for (int i = 0; i < n; i++) {
        counter_inc_n(c, unobs[i], pseudo);
        free(unobs[i]);
    }
    free(unobs);
}

static void apply_smoothing(TrainCtx *ctx) {
    if (!ctx->semdir || ctx->smoothing <= 0.0) return;

    Pvoid_t corpus = NULL;
    DIR *dp = opendir(ctx->semdir);
    if (!dp) {
        fprintf(stderr, "pcfg: smoothing: cannot open \"%s\"\n", ctx->semdir);
        return;
    }
    struct dirent *ent;
    int nwords = 0;
    while ((ent = readdir(dp)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char *dot = strrchr(ent->d_name, '.');
        if (!dot || strcmp(dot, ".txt") != 0) continue;
        char path[PCFG_MAXPATH];
        snprintf(path, sizeof(path), "%s/%s", ctx->semdir, ent->d_name);
        FILE *fp = fopen(path, "r");
        if (!fp) continue;
        char line[PCFG_MAXLINE];
        while (fgets(line, sizeof(line), fp)) {
            int len = strlen(line);
            while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r')) len--;
            line[len] = '\0';
            if (len <= 0) continue;
            /* Fold exactly as training folded the terminals this corpus is
             * about to be injected alongside.  This was a third private
             * copy of an ASCII-only lowering, so a smoothing corpus with
             * non-ASCII capitals in it injected words under keys the
             * grammar never uses - the same defect as sem_load()'s. */
            char key[PCFG_MAXLINE];
            if (pcfg_fold_word(line, len, key, sizeof(key)) <= 0) continue;
            corpus_add_word(&corpus, ent->d_name[0], key);
            nwords++;
        }
        fclose(fp);
    }
    closedir(dp);
    fprintf(stderr, "pcfg: smoothing: %d corpus words, mass fraction %.2f\n",
            nwords, ctx->smoothing);

    /* fallback corpus → plain A terminals, per length */
    if (SemHaveFallback) {
        Word_t *lp;
        JSLG(lp, corpus, (const uint8_t *)"_");
        if (lp) {
            Pvoid_t bylen = *(Pvoid_t *)lp;
            Word_t len = 0;
            Word_t *cl;
            JLF(cl, bylen, len);
            while (cl) {
                Word_t *ac;
                JLG(ac, ctx->cnt_alpha, len);
                if (ac) smooth_inject((Counter *)ac, (Pvoid_t *)cl, ctx->smoothing);
                JLN(cl, bylen, len);
            }
        }
    }

    /* category corpora → semantic terminals, per type key */
    for (int L = 0; L < 256; L++) {
        if (!SemLetters[L]) continue;
        char lkey[2] = { (char)L, '\0' };
        Word_t *lp;
        JSLG(lp, corpus, (uint8_t *)lkey);
        if (!lp) continue;
        Pvoid_t bylen = *(Pvoid_t *)lp;
        Word_t len = 0;
        Word_t *cl;
        JLF(cl, bylen, len);
        while (cl) {
            char tk[PCFG_MAXTYPE];
            snprintf(tk, sizeof(tk), "%c%d", (char)L, (int)len);
            Word_t *sp;
            JSLG(sp, ctx->cnt_sem, (uint8_t *)tk);
            if (sp) smooth_inject((Counter *)sp, (Pvoid_t *)cl, ctx->smoothing);
            JLN(cl, bylen, len);
        }
    }

    /* free corpus */
    uint8_t lidx[2];
    Word_t *lp;
    lidx[0] = '\0';
    JSLF(lp, corpus, lidx);
    while (lp) {
        Pvoid_t bylen = *(Pvoid_t *)lp;
        Word_t len = 0;
        Word_t *cl;
        JLF(cl, bylen, len);
        while (cl) {
            Counter w = *(Counter *)cl;
            counter_free(&w);
            JLN(cl, bylen, len);
        }
        Word_t bytes;
        JLFA(bytes, bylen);
        JSLN(lp, corpus, lidx);
    }
    {
        Word_t bytes;
        JSLFA(bytes, corpus);
    }
}

/* ---- Save complete grammar ---- */
int pcfg_save(const char *outdir, TrainCtx *ctx) {
    char subdir[PCFG_MAXPATH];
    int alpha_lens[256], nalpha = 0;
    int digit_lens[256], ndigits = 0;
    int other_lens[256], nother = 0;
    int kbd_lens[256], nkbd = 0;
    int mask_lens[256], nmask = 0;
    int leet_lens[256], nleet = 0;
    int date_lens[256], ndates = 0;
    int repeat_lens[256], nrepeats = 0;
    static char semfiles[256][PCFG_MAXTYPE];
    char semletters[64];
    int nsemfiles = 0, nsem = 0;

    int af = ctx->admit_threshold;
    if (af > 0)
        fprintf(stderr, "pcfg: saving grammar to \"%s\" (admission filter: min count %d)\n", outdir, af);
    else
        fprintf(stderr, "pcfg: saving grammar to \"%s\"\n", outdir);

    /* inject unobserved corpus vocabulary before anything is written */
    apply_smoothing(ctx);
    totals_open(outdir);

    /* Grammar (base structures — no admission filter) */
    snprintf(subdir, sizeof(subdir), "%s/Grammar", outdir);
    save_flat_counter(subdir, "grammar.txt", ctx->cnt_base);

    /* Also save raw grammar */
    save_flat_counter(subdir, "raw_grammar.txt", ctx->cnt_base);

    /* Alpha (apply admission filter) */
    snprintf(subdir, sizeof(subdir), "%s/Alpha", outdir);
    save_len_counters(subdir, ctx->cnt_alpha, alpha_lens, &nalpha, af);

    /* Capitalization masks */
    snprintf(subdir, sizeof(subdir), "%s/Capitalization", outdir);
    save_len_counters(subdir, ctx->cnt_masks, mask_lens, &nmask, 0);

    /* Digits (apply admission filter) */
    snprintf(subdir, sizeof(subdir), "%s/Digits", outdir);
    save_len_counters(subdir, ctx->cnt_digits, digit_lens, &ndigits, af);

    /* Other (apply admission filter) */
    snprintf(subdir, sizeof(subdir), "%s/Other", outdir);
    save_len_counters(subdir, ctx->cnt_other, other_lens, &nother, af);

    /* Keyboard */
    snprintf(subdir, sizeof(subdir), "%s/Keyboard", outdir);
    save_len_counters(subdir, ctx->cnt_keyboard, kbd_lens, &nkbd, 0);

    /* Leet substitution masks (no admission filter — compact) */
    snprintf(subdir, sizeof(subdir), "%s/Leet", outdir);
    save_len_counters(subdir, ctx->cnt_leet, leet_lens, &nleet, 0);

    /* Date-shaped digit runs */
    snprintf(subdir, sizeof(subdir), "%s/Dates", outdir);
    save_len_counters(subdir, ctx->cnt_dates, date_lens, &ndates, 0);

    /* Repeated strings */
    snprintf(subdir, sizeof(subdir), "%s/Repeats", outdir);
    save_len_counters(subdir, ctx->cnt_repeats, repeat_lens, &nrepeats, 0);

    /* Semantic terminals — one file per type key, filename IS the key */
    if (ctx->cnt_sem) {
        snprintf(subdir, sizeof(subdir), "%s/Sem", outdir);
        ensure_dir(subdir);
        uint8_t tk[PCFG_MAXTYPE];
        Word_t *pv;
        tk[0] = '\0';
        JSLF(pv, ctx->cnt_sem, tk);
        while (pv) {
            Counter c = (Counter)*pv;
            if (c) {
                CountEntry *entries = NULL;
                int64_t total = 0;
                int count = collect_counter(c, &entries, &total, 0);
                if (count > 0 && total > 0) {
                    char path[PCFG_MAXPATH];
                    snprintf(path, sizeof(path), "%s/%s.txt", subdir, tk);
                    write_prob_file(path, entries, count, total);
                    if (nsemfiles < 256) {
                        snprintf(semfiles[nsemfiles], PCFG_MAXTYPE, "%s", (char *)tk);
                        nsemfiles++;
                    }
                    int seen = 0;
                    for (int i = 0; i < nsem; i++)
                        if (semletters[i] == (char)tk[0]) { seen = 1; break; }
                    if (!seen && nsem < 64) semletters[nsem++] = (char)tk[0];
                }
                free_entries(entries, count);
            }
            JSLN(pv, ctx->cnt_sem, tk);
        }
    }

    /* Years */
    snprintf(subdir, sizeof(subdir), "%s/Years", outdir);
    save_flat_counter(subdir, "1.txt", ctx->cnt_years);

    /* Context */
    snprintf(subdir, sizeof(subdir), "%s/Context", outdir);
    save_flat_counter(subdir, "1.txt", ctx->cnt_context);

    /* Emails */
    if (ctx->save_sensitive) {
        snprintf(subdir, sizeof(subdir), "%s/Emails", outdir);
        save_flat_counter(subdir, "full_emails.txt", ctx->cnt_email_full);
    }
    if (ctx->cnt_email_prov) {
        snprintf(subdir, sizeof(subdir), "%s/Emails", outdir);
        save_flat_counter(subdir, "email_providers.txt", ctx->cnt_email_prov);
    }

    /* Websites */
    if (ctx->save_sensitive) {
        snprintf(subdir, sizeof(subdir), "%s/Websites", outdir);
        save_flat_counter(subdir, "website_urls.txt", ctx->cnt_web_url);
    }
    if (ctx->cnt_web_host) {
        snprintf(subdir, sizeof(subdir), "%s/Websites", outdir);
        save_flat_counter(subdir, "website_hosts.txt", ctx->cnt_web_host);
        save_flat_counter(subdir, "website_prefixes.txt", ctx->cnt_web_pfx);
    }

    /* pcfg_cracker opens these lists whether or not a structure uses them,
     * and stops at the first one missing ("Error opening file
     * .../Context/1.txt").  An empty file is an empty list to every reader. */
    {
        static const char *always[][2] = {
            { "Years", "1.txt" }, { "Context", "1.txt" },
            { "Emails", "email_providers.txt" },
            { "Websites", "website_hosts.txt" }, { "Websites", "website_prefixes.txt" },
        };
        for (size_t i = 0; i < sizeof(always) / sizeof(always[0]); i++) {
            char path[PCFG_MAXPATH];
            snprintf(subdir, sizeof(subdir), "%s/%s", outdir, always[i][0]);
            ensure_dir(subdir);
            snprintf(path, sizeof(path), "%s/%s", subdir, always[i][1]);
            FILE *ef = fopen(path, "a");
            if (ef) fclose(ef);
        }
    }

    /* Create empty placeholder dirs (matching Go) */
    snprintf(subdir, sizeof(subdir), "%s/Omen", outdir);
    ensure_dir(subdir);
    snprintf(subdir, sizeof(subdir), "%s/Prince", outdir);
    ensure_dir(subdir);
    snprintf(subdir, sizeof(subdir), "%s/Masks", outdir);
    ensure_dir(subdir);

    /* Config.ini */
    SavedLens sl;
    memset(&sl, 0, sizeof(sl));
    sl.alpha  = alpha_lens;  sl.nalpha    = nalpha;
    sl.digit  = digit_lens;  sl.ndigits   = ndigits;
    sl.other  = other_lens;  sl.nother    = nother;
    sl.kbd    = kbd_lens;    sl.nkbd      = nkbd;
    sl.mask   = mask_lens;   sl.nmask     = nmask;
    sl.leet   = leet_lens;   sl.nleet     = nleet;
    sl.date   = date_lens;   sl.ndates    = ndates;
    sl.repeat = repeat_lens; sl.nrepeats  = nrepeats;
    memcpy(sl.semletters, semletters, sizeof(sl.semletters));
    sl.nsem = nsem;
    sl.semfiles = semfiles;
    sl.nsemfiles = nsemfiles;
    write_config(outdir, ctx, &sl);
    totals_close();

    return 0;
}

/* ==================================================================
 * LOADING: Read grammar from disk for generation
 * ================================================================== */

/* ---- Parse a TSV file into GrammarEntryList ---- */
static GrammarEntryList *load_tsv_file(const char *path, Arena *arena) {
    FILE *fp = fopen(path, "r");
    if (!fp) return NULL;

    GrammarEntryList *gel = malloc(sizeof(GrammarEntryList));
    if (!gel) { fclose(fp); return NULL; }
    gel->entries = NULL;
    gel->nentries = 0;
    gel->cap = 0;

    char line[PCFG_MAXLINE];
    /* First pass: group values by probability */
    /* Simple approach: collect all entries, then group */

    typedef struct { char *val; double prob; } RawEntry;
    RawEntry *raw = NULL;
    int nraw = 0, rawcap = 0;

    while (fgets(line, sizeof(line), fp)) {
        int len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r'))
            len--;
        line[len] = '\0';
        if (len <= 0) continue;

        /* Find tab separator */
        char *tab = strchr(line, '\t');
        if (!tab) continue;

        *tab = '\0';
        /* Parse: "count/total" or plain float */
        char *probstr = tab + 1;
        double prob;
        char *slash = strchr(probstr, '/');
        if (slash) {
            int64_t num = strtoll(probstr, NULL, 10);
            int64_t den = strtoll(slash + 1, NULL, 10);
            prob = (den > 0) ? (double)num / (double)den : 0.0;
        } else {
            prob = strtod(probstr, NULL);
        }

        if (nraw >= rawcap) {
            rawcap = rawcap ? rawcap * 2 : 256;
            raw = realloc(raw, rawcap * sizeof(RawEntry));
        }
        raw[nraw].val = arena_strdup(arena, line);
        raw[nraw].prob = prob;
        nraw++;
    }
    fclose(fp);

    if (nraw == 0) {
        free(gel);
        free(raw);
        return NULL;
    }

    /* Group by probability: entries are already sorted by prob desc in file */
    gel->cap = 64;
    gel->entries = malloc(gel->cap * sizeof(GrammarEntry));

    double cur_prob = -1.0;
    for (int i = 0; i < nraw; i++) {
        if (raw[i].prob != cur_prob) {
            /* New probability group */
            if (gel->nentries >= gel->cap) {
                gel->cap *= 2;
                gel->entries = realloc(gel->entries, gel->cap * sizeof(GrammarEntry));
            }
            GrammarEntry *ge = &gel->entries[gel->nentries];
            ge->prob = raw[i].prob;
            ge->values = malloc(16 * sizeof(char *));
            ge->nvalues = 0;
            ge->cap = 16;
            gel->nentries++;
            cur_prob = raw[i].prob;
        }

        GrammarEntry *ge = &gel->entries[gel->nentries - 1];
        if (ge->nvalues >= ge->cap) {
            ge->cap *= 2;
            ge->values = realloc(ge->values, ge->cap * sizeof(char *));
        }
        ge->values[ge->nvalues++] = raw[i].val;
    }

    free(raw);
    return gel;
}

/* ---- Load base structures from grammar.txt ---- */
static int load_base_structures(const char *path, BaseStructure **bases_out, int *nbases_out) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;

    BaseStructure *bases = NULL;
    int nbases = 0, cap = 256;
    bases = malloc(cap * sizeof(BaseStructure));

    char line[PCFG_MAXLINE];
    while (fgets(line, sizeof(line), fp)) {
        int len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r'))
            len--;
        line[len] = '\0';
        if (len <= 0) continue;

        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = '\0';
        char *probstr = tab + 1;
        double prob;
        char *slash = strchr(probstr, '/');
        if (slash) {
            int64_t num = strtoll(probstr, NULL, 10);
            int64_t den = strtoll(slash + 1, NULL, 10);
            prob = (den > 0) ? (double)num / (double)den : 0.0;
        } else {
            prob = strtod(probstr, NULL);
        }

        /* Parse base structure string into replacement types */
        /* e.g., "A4C4D2O1" → {"A4","C4","D2","O1"} */
        char *p = line;
        char **repl = malloc(PCFG_MAXSECTIONS * sizeof(char *));
        int nrepl = 0;

        while (*p) {
            char type_buf[PCFG_MAXTYPE];
            int ti = 0;
            if (nrepl >= PCFG_MAXSECTIONS) break;

            /* First char is the type letter */
            type_buf[ti++] = *p++;
            /* Remaining chars are digits */
            while (*p >= '0' && *p <= '9' && ti < PCFG_MAXTYPE - 1)
                type_buf[ti++] = *p++;
            type_buf[ti] = '\0';

            repl[nrepl] = strdup(type_buf);
            nrepl++;
        }

        if (nbases >= cap) {
            cap *= 2;
            bases = realloc(bases, cap * sizeof(BaseStructure));
        }
        bases[nbases].prob = prob;
        bases[nbases].replacements = repl;
        bases[nbases].nreplace = nrepl;
        nbases++;
    }

    fclose(fp);
    *bases_out = bases;
    *nbases_out = nbases;
    return 0;
}

/* ---- Load full grammar for generation ---- */
int pcfg_load(const char *ruledir, GenCtx *ctx) {
    Arena arena;
    arena_init(&arena, 1024 * 1024);
    char path[PCFG_MAXPATH];

    /* Load base structures */
    snprintf(path, sizeof(path), "%s/Grammar/grammar.txt", ruledir);
    if (load_base_structures(path, &ctx->bases, &ctx->nbases) < 0) {
        fprintf(stderr, "pcfg: cannot load grammar from \"%s\"\n", path);
        return -1;
    }
    fprintf(stderr, "pcfg: loaded %d base structures\n", ctx->nbases);

    /* Scan for files and load each type
     * We need to discover which length files exist for each type directory */
    const char *dirs[] = { "Alpha", "Digits", "Other", "Keyboard",
                           "Capitalization", "Leet", "Dates", "Repeats",
                           "Years", "Context" };
    const char *prefixes[] = { "A", "D", "O", "K", "C", "L", "B", "R", "Y", "X" };
    int ndirs = sizeof(dirs) / sizeof(dirs[0]);

    for (int d = 0; d < ndirs; d++) {
        snprintf(path, sizeof(path), "%s/%s", ruledir, dirs[d]);
        DIR *dp = opendir(path);
        if (!dp) continue;

        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            char *dot = strrchr(ent->d_name, '.');
            if (!dot || strcmp(dot, ".txt") != 0) continue;

            /* Extract number from filename (e.g., "4.txt" → 4) */
            int num = atoi(ent->d_name);

            char filepath[PCFG_MAXPATH];
            snprintf(filepath, sizeof(filepath), "%s/%s/%s",
                     ruledir, dirs[d], ent->d_name);

            GrammarEntryList *gel = load_tsv_file(filepath, &arena);
            if (!gel) continue;

            /* Build type key (e.g., "A4", "D2", "Y1", "X1") */
            char typekey[PCFG_MAXTYPE];
            if (strcmp(dirs[d], "Years") == 0 || strcmp(dirs[d], "Context") == 0)
                snprintf(typekey, sizeof(typekey), "%s1", prefixes[d]);
            else
                snprintf(typekey, sizeof(typekey), "%s%d", prefixes[d], num);

            /* Store in grammar JudySL */
            Word_t *pv;
            JSLI(pv, ctx->grammar, (uint8_t *)typekey);
            *pv = (Word_t)gel;
        }
        closedir(dp);
    }

    /* Semantic type files: the filename IS the type key ("N4.txt" → "N4") */
    snprintf(path, sizeof(path), "%s/Sem", ruledir);
    DIR *sdp = opendir(path);
    if (sdp) {
        struct dirent *ent;
        while ((ent = readdir(sdp)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            char *dot = strrchr(ent->d_name, '.');
            if (!dot || strcmp(dot, ".txt") != 0) continue;

            char typekey[PCFG_MAXTYPE];
            snprintf(typekey, sizeof(typekey), "%.*s",
                     (int)(dot - ent->d_name), ent->d_name);

            char filepath[PCFG_MAXPATH];
            snprintf(filepath, sizeof(filepath), "%s/Sem/%s", ruledir, ent->d_name);

            GrammarEntryList *gel = load_tsv_file(filepath, &arena);
            if (!gel) continue;

            Word_t *pv;
            JSLI(pv, ctx->grammar, (uint8_t *)typekey);
            *pv = (Word_t)gel;
        }
        closedir(sdp);
    }

    /* OMEN: "M" takes its levels from Omen/pcfg_omen_prob.txt, as in
     * pcfg_cracker; each M node expands to every guess at its level. */
    int has_m = 0;
    for (int i = 0; i < ctx->nbases; i++)
        if (ctx->bases[i].nreplace == 1 && ctx->bases[i].replacements[0][0] == 'M')
            has_m = 1;
    if (has_m && !ctx->skip_brute) {
        snprintf(path, sizeof(path), "%s/Omen/pcfg_omen_prob.txt", ruledir);
        GrammarEntryList *gel = load_tsv_file(path, &arena);
        if (gel)
            ctx->omen = omen_model_load(ruledir);
        if (gel && ctx->omen) {
            Word_t *pv;
            JSLI(pv, ctx->grammar, (uint8_t *)"M");
            *pv = (Word_t)gel;
        } else {
            fprintf(stderr, "pcfg: grammar has an OMEN share but no usable "
                    "Omen/pcfg_omen_prob.txt; it was trained by pcfg 1.21 or "
                    "earlier.  Retrain to generate OMEN guesses.\n");
        }
    }

    return 0;
}

/* ==================================================================
 * MODEL MERGE: Combine two grammar directories
 * ================================================================== */

/* Load a TSV file into a JudySL counter (value → count) */
static void load_tsv_to_counter(const char *path, Counter *c) {
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char line[PCFG_MAXLINE];
    while (fgets(line, sizeof(line), fp)) {
        int len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r')) len--;
        line[len] = '\0';
        if (len <= 0) continue;
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = '\0';
        char *probstr = tab + 1;
        /* No recorded total (a pcfg-go or pcfg_cracker grammar): keep the
         * ratios within the file, as diagnose does. */
        int64_t count = pcfg_prob_count(path, probstr);
        if (count <= 0) {
            count = llround(strtod(probstr, NULL) * 1000000.0);
            if (count < 1) count = 1;
        }
        Word_t *pv;
        JSLI(pv, *c, (uint8_t *)line);
        *pv += (Word_t)count;
    }
    fclose(fp);
}

/* Merge one directory of TSV files (e.g., Alpha/1.txt, Alpha/2.txt...) */
static void merge_dir(const char *dir1, const char *dir2, const char *outdir,
                      const char *subname, int admit_min) {
    char path1[PCFG_MAXPATH], path2[PCFG_MAXPATH], pathout[PCFG_MAXPATH];
    char fulldir[PCFG_MAXPATH];
    snprintf(fulldir, sizeof(fulldir), "%s/%s", outdir, subname);
    ensure_dir(fulldir);

    /* Collect all .txt filenames from both dirs */
    char filenames[512][64];
    int nfiles = 0;

    for (int d = 0; d < 2; d++) {
        const char *base = (d == 0) ? dir1 : dir2;
        char dirpath[PCFG_MAXPATH];
        snprintf(dirpath, sizeof(dirpath), "%s/%s", base, subname);
        DIR *dp = opendir(dirpath);
        if (!dp) continue;
        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            char *dot = strrchr(ent->d_name, '.');
            if (!dot || strcmp(dot, ".txt") != 0) continue;
            /* Check if already in list */
            int found = 0;
            for (int i = 0; i < nfiles; i++)
                if (strcmp(filenames[i], ent->d_name) == 0) { found = 1; break; }
            if (!found && nfiles < 512) {
                strncpy(filenames[nfiles], ent->d_name, 63);
                filenames[nfiles][63] = '\0';
                nfiles++;
            }
        }
        closedir(dp);
    }

    /* For each file, merge counters */
    for (int i = 0; i < nfiles; i++) {
        Counter c = NULL;
        snprintf(path1, sizeof(path1), "%s/%s/%s", dir1, subname, filenames[i]);
        snprintf(path2, sizeof(path2), "%s/%s/%s", dir2, subname, filenames[i]);
        load_tsv_to_counter(path1, &c);
        load_tsv_to_counter(path2, &c);
        if (!c) continue;

        CountEntry *entries;
        int64_t total;
        int count = collect_counter(c, &entries, &total, admit_min);
        if (count > 0 && total > 0) {
            snprintf(pathout, sizeof(pathout), "%s/%s/%s", outdir, subname, filenames[i]);
            write_prob_file(pathout, entries, count, total);
        }
        free_entries(entries, count);
        Word_t bytes;
        JSLFA(bytes, c);
        (void)bytes;
    }
}

int pcfg_merge(const char *dir1, const char *dir2, const char *outdir) {
    fprintf(stderr, "pcfg: merging \"%s\" + \"%s\" → \"%s\"\n", dir1, dir2, outdir);

    const char *dirs[] = {
        "Grammar", "Alpha", "Capitalization", "Digits", "Other",
        "Keyboard", "Leet", "Dates", "Repeats", "Sem", "Years", "Context",
        "Emails", "Websites", NULL
    };

    ensure_dir(outdir);
    totals_open(outdir);
    for (int i = 0; dirs[i]; i++)
        merge_dir(dir1, dir2, outdir, dirs[i], 0);
    totals_close();

    /* Copy Omen from dir1 if it exists.  The n-gram tables are not
     * mergeable, so the first grammar's OMEN data is carried across
     * intact.  Creating the directory is not enough on its own: without
     * the files, omen_load() fails and -A reports "AHF requires OMEN
     * training data in grammar" on every merged grammar. */
    char src[PCFG_MAXPATH], dst[PCFG_MAXPATH];
    snprintf(dst, sizeof(dst), "%s/Omen", outdir);
    ensure_dir(dst);
    {
        char omensrc[PCFG_MAXPATH];
        snprintf(omensrc, sizeof(omensrc), "%s/Omen", dir1);
        DIR *od = opendir(omensrc);
        if (od) {
            struct dirent *de;
            int copied = 0;
            while ((de = readdir(od)) != NULL) {
                if (de->d_name[0] == '.') continue;
                snprintf(src, sizeof(src), "%s/Omen/%s", dir1, de->d_name);
                snprintf(dst, sizeof(dst), "%s/Omen/%s", outdir, de->d_name);
                if (copy_file(src, dst) == 0) copied++;
            }
            closedir(od);
            if (copied)
                fprintf(stderr, "pcfg: copied %d OMEN file%s from \"%s\"\n",
                        copied, copied == 1 ? "" : "s", dir1);
        }
    }

    /* Copy config.ini from dir1 */
    snprintf(src, sizeof(src), "%s/config.ini", dir1);
    snprintf(dst, sizeof(dst), "%s/config.ini", outdir);
    FILE *fin = fopen(src, "r");
    if (fin) {
        FILE *fout = fopen(dst, "w");
        if (fout) {
            char buf[4096];
            size_t n;
            while ((n = fread(buf, 1, sizeof(buf), fin)) > 0)
                fwrite(buf, 1, n, fout);
            fclose(fout);
        }
        fclose(fin);
    }

    fprintf(stderr, "pcfg: merge complete\n");
    return 0;
}
