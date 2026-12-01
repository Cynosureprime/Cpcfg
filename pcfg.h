/*
 * pcfg.h - Probabilistic Context-Free Grammar password generator
 *
 * C reimplementation of pcfg-go (cyclone-github/pcfg-go)
 * Trains on cracked passwords to learn structural patterns,
 * then generates guesses in probability-descending order.
 */

#ifndef PCFG_H
#define PCFG_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <math.h>
#include <Judy.h>

/* Limits */
#define PCFG_MAXLINE      65536   /* max password length */
#define PCFG_MAXSECTIONS  64      /* max sections per password */
#define PCFG_MAXTYPE      16      /* max type string length (e.g. "A12") */
#define PCFG_MAXCHUNK     (50*1024*1024)
#define PCFG_RINDEXSIZE   (PCFG_MAXCHUNK/2/8)
#define PCFG_MAXPATH      4096

/* Section types (first char) */
#define ST_ALPHA    'A'
#define ST_DIGIT    'D'
#define ST_OTHER    'O'
#define ST_YEAR     'Y'
#define ST_CONTEXT  'X'
#define ST_KEYBOARD 'K'
#define ST_EMAIL    'E'
#define ST_WEBSITE  'W'
#define ST_CASE     'C'
#define ST_MARKOV   'M'
#define ST_LEET     'L'     /* leet substitution mask, applied over A values */
#define ST_DATE     'B'     /* date-shaped digit run (6 or 8 digits) */
#define ST_REPEAT   'R'     /* repeated string ("123123", "hahaha") */
#define ST_UNTYPED  '\0'

/* Parsed password segment */
typedef struct {
    char *value;        /* pointer into password buffer (not owned) */
    int   vlen;         /* byte length */
    int   tnum;         /* numeric part of type (e.g., 4 for "A4") */
    char  type[PCFG_MAXTYPE]; /* "A4", "D2", "K5", "Y1", "X1", "O1", "C4", "" */
} Section;

/* Grammar entry: values sharing same probability */
typedef struct {
    char  **values;     /* array of string pointers */
    int     nvalues;
    int     cap;        /* capacity of values array */
    double  prob;
} GrammarEntry;

/* List of grammar entries for a type key */
typedef struct {
    GrammarEntry *entries;
    int nentries;
    int cap;
} GrammarEntryList;

/* Base structure pattern (e.g., A4C4D2O1) */
typedef struct {
    double  prob;
    char  **replacements;   /* {"A4","C4","D2","O1"} */
    int     nreplace;
} BaseStructure;

/* Parse tree node */
typedef struct {
    char type[PCFG_MAXTYPE];
    int  index;             /* index into GrammarEntryList for this type */
    void *gel_cache;        /* cached GrammarEntryList* to avoid repeated Judy lookups */
} PTNode;

/* Priority queue item */
typedef struct {
    double  prob;
    double  base_prob;
    PTNode *nodes;
    int     nnodes;
    int64_t seq;            /* insertion order for stable tie-breaking */
} PTItem;

/* Binary max-heap priority queue */
typedef struct {
    PTItem *items;
    int     size, cap;
    int64_t next_seq;
} PQueue;

/* Arena allocator */
typedef struct arena_block {
    char *base;
    size_t used, size;
    struct arena_block *next;
} ArenaBlock;

typedef struct {
    ArenaBlock *head;
    size_t block_size;
} Arena;

/* LineInfo for cacheline reader */
struct LineInfo {
    unsigned int offset;
    unsigned int len;
};

/* Counter: JudySL mapping string→count */
typedef Pvoid_t Counter;

/* Length-indexed counters: JudyL mapping int→Counter */
typedef Pvoid_t LenCounters;

/* Training context */
typedef struct {
    /* Counters for each type (length-indexed) */
    LenCounters cnt_alpha;      /* len → JudySL(lowered_value → count) */
    LenCounters cnt_masks;      /* len → JudySL(mask → count) */
    LenCounters cnt_digits;     /* len → JudySL(value → count) */
    LenCounters cnt_other;      /* len → JudySL(value → count) */
    LenCounters cnt_keyboard;   /* len → JudySL(value → count) */
    LenCounters cnt_leet;       /* len → JudySL(leet mask → count), '.' = literal */
    LenCounters cnt_dates;      /* len → JudySL(date digits → count) */
    /* Flat counters */
    Counter cnt_years;          /* JudySL(year → count) */
    Counter cnt_context;        /* JudySL(pattern → count) */
    Counter cnt_base;           /* JudySL(base_structure → count) */
    Counter cnt_email_prov;     /* JudySL(provider → count) */
    Counter cnt_email_full;     /* JudySL(email → count) */
    Counter cnt_web_host;       /* JudySL(host → count) */
    Counter cnt_web_pfx;        /* JudySL(prefix → count) */
    Counter cnt_web_url;        /* JudySL(url → count) */
    /* Stats */
    int64_t total_passwords;
    int64_t encoding_errors;
    /* Options */
    int save_sensitive;         /* -S flag: save emails/urls */
    double coverage;            /* PCFG vs OMEN split (0.0-1.0) */
    int ngram_size;             /* OMEN n-gram size */
    int alphabet_size;          /* OMEN alphabet size */
    char *comments;             /* user comments */
    char *filename;             /* training filename */
    int max_threads;            /* 0 = auto */
    int admit_threshold;        /* admission filter: min count (0=off, default 2) */
    int weighted;               /* -w: input is count:password format */
    int filter_junk;            /* -F: filter junk lines (base64, hex, JSON) */
    /* Semantic tagging (-E) and smoothing (-s) */
    Pvoid_t cnt_sem;            /* JudySL: type key ("N4") → Counter(folded word → count) */
    LenCounters cnt_repeats;    /* len → JudySL(repeated string → count) */
    char *semdir;               /* -E: category wordlist directory (NULL = off) */
    double smoothing;           /* -s: corpus mass fraction reserved for unobserved words */
} TrainCtx;

/* Grammar (for generation) - JudySL mapping type_string → GrammarEntryList* */
typedef Pvoid_t Grammar;

typedef struct OmenModel OmenModel;

/* Generation context */
typedef struct {
    Grammar grammar;            /* type → GrammarEntryList* */
    BaseStructure *bases;
    int nbases;
    PQueue queue;
    int64_t guess_count;
    int64_t guess_limit;        /* 0 = unlimited */
    int skip_brute;             /* -b flag */
    int skip_case;              /* -k flag */
    int debug;                  /* -d flag */
    int nthreads;
    OmenModel *omen;            /* NULL: grammar has no usable Omen data */
} GenCtx;

/* ---- Function declarations ---- */

/* pcfg.c - main + I/O */
int get_nprocs(void);
#ifdef INTEL
char *findeol(char *s, int64_t l);
#else
#define findeol(a,b) memchr(a,10,b)
#endif

/* Per-thread workspace for parse + train (heap allocated, no stack arrays) */
typedef struct {
    unsigned char *tag;         /* PCFG_MAXLINE bytes: byte tags for parse */
    char *lower;                /* PCFG_MAXLINE bytes: lowercase scratch */
    char *val;                  /* PCFG_MAXLINE bytes: section value copy */
    char *base_str;             /* PCFG_MAXLINE bytes: base structure string */
    char *mask;                 /* PCFG_MAXLINE bytes: case mask */
    char *lowered;              /* PCFG_MAXLINE bytes: lowered alpha */
    char *leetmask;             /* PCFG_MAXLINE bytes: leet mask */
    char *decoded;              /* PCFG_MAXLINE bytes: $HEX decode */
    Section *sects;             /* PCFG_MAXSECTIONS: parsed sections */
} WorkSpace;

WorkSpace *ws_alloc(void);
void ws_free(WorkSpace *ws);

/* pcfg_parse.c - password decomposition */
typedef struct MultiWordTrie MultiWordTrie;
extern MultiWordTrie *GlobalMultiTrie;

/* Leet folding: ASCII char → base letter (0 = not a leet char).
 * Shared by parsing, multiword training and generation. */
extern const unsigned char leet_fold[256];

/*
 * Semantic tagging (-E) and repeated-string detection (-R) — opt-in parse
 * extensions.  Category wordlists are plain files, one word per line,
 * named {Letter}*.txt (first character = the grammar type letter;
 * reserved letters: A D O Y X K E W C M L B R).  A file named _*.txt is
 * the fallback corpus used for smoothing plain-A terminals.
 */
extern Pvoid_t SemMap;                /* JudySL: folded word → category letter */
extern unsigned char SemLetters[256]; /* loaded category letters */
extern int SemHaveFallback;           /* a _*.txt corpus was loaded */
extern int DetectRepeats;             /* -R: repeated-string detector */
extern int DetectDates;               /* -B: dates as B sections (default off) */
int  sem_load(const char *dir);       /* load categories; returns count, -1 on error */
/* One fold for both sides of the semantic map: leet chars to their base
 * letter, everything else lowercased, each in its arrival byte width. */
int  pcfg_fold_word(const char *s, int len, char *out, int outmax);
int  pcfg_fold_leet(const char *s, int len, char *out, int outmax, char *mask);
void sem_free(void);
int  pcfg_parse(char *pw, int pwlen, Section *sects, int maxsects,
                unsigned char *tag, char *lower);
void detect_years(Section *sects, int *nsects);
void detect_context(Section *sects, int *nsects);
void detect_alpha(Section *sects, int *nsects);
void detect_digits(Section *sects, int *nsects);
void detect_other(Section *sects, int *nsects);
void build_base_structure(Section *sects, int nsects, char *out, int outlen);
void build_case_mask(const char *alpha, int len, char *mask);

/* pcfg_train.c - training */
int  pcfg_train(const char *infile, const char *outdir, TrainCtx *ctx);
int64_t parse_weight(char **pw, int *pwlen);
void counter_inc(Counter *c, const char *key);
void counter_inc_n(Counter *c, const char *key, int64_t n);
void lencounter_inc(LenCounters *lc, int len, const char *key);
void lencounter_inc_n(LenCounters *lc, int len, const char *key, int64_t n);
void counter_free(Counter *c);
void lencounter_free(LenCounters *lc);

/* pcfg_save.c - save/load grammar */
int  pcfg_save(const char *outdir, TrainCtx *ctx);
int  pcfg_load(const char *ruledir, GenCtx *ctx);
int  pcfg_merge(const char *dir1, const char *dir2, const char *outdir);

/* pcfg_queue.c - priority queue */
void    pq_init(PQueue *pq, int initial_cap);
void    pq_push(PQueue *pq, PTItem *item);
int     pq_pop(PQueue *pq, PTItem *out);
int     pq_empty(PQueue *pq);
void    pq_free(PQueue *pq);
#define MAX_PT_NODES (PCFG_MAXSECTIONS * 3)   /* A sections may gain C and L nodes */
int     find_children(GenCtx *ctx, PTItem *parent, PTItem *children);
double  find_prob(GenCtx *ctx, PTNode *nodes, int nnodes, double base_prob);

/* pcfg_gen.c - guess generation */
int  pcfg_generate(const char *ruledir, GenCtx *ctx);
void add_case_mangling(GenCtx *ctx);
void add_leet_mangling(GenCtx *ctx);

/* pcfg_sample.c - temperature-controlled sampling */
int  pcfg_sample_generate(const char *gramdir, GenCtx *ctx,
                          int64_t count, double temp);

/* pcfg_diff.c - coverage gap diagnosis */
int  pcfg_diagnose(const char *gramdir, const char *infile,
                   int weighted, int skip_masks, const char *outfile);

/* pcfg_ahf.c - adaptive hybrid-fuzzing generation */
int  pcfg_ahf_generate(const char *gramdir, GenCtx *ctx, int64_t count);

/* Arena */
void  arena_init(Arena *a, size_t block_size);
char *arena_alloc(Arena *a, size_t nbytes);
char *arena_strdup(Arena *a, const char *s);
char *arena_strndup(Arena *a, const char *s, size_t n);
void  arena_free(Arena *a);

/* Signal handling */
extern volatile int Interrupted;

/* UTF-8 */
int      utf8_decode(const char *s, int len, uint32_t *cp);
int      utf8_encode(char *buf, uint32_t cp);
int      utf8_encode_width(char *buf, uint32_t cp, int srcwidth);
int      utf8_cplen(const char *s, int bytelen);
int      utf8_is_alpha(uint32_t cp);
int      utf8_is_upper(uint32_t cp);
int      utf8_is_digit(uint32_t cp);
uint32_t utf8_to_lower(uint32_t cp);
uint32_t utf8_to_upper(uint32_t cp);

/* $HEX[] output encoding.
 *
 * Every generator has to make the same decision about which guesses may go
 * out as raw bytes, so the decision lives here rather than in one of them.
 * pcfg_gen.c used to own it privately, and pcfg_sample.c -- written later --
 * simply did not wrap anything: -P emitted non-printable bytes unquoted
 * while -G $HEX[]-encoded the same terminal.  Inline rather than extern
 * because this sits in the per-guess loop of both.
 */
static inline int pcfg_needs_hex(const char *pass, int passlen) {
    for (int i = 0; i < passlen; i++) {
        if ((signed char)(pass[i] + 1) < '!')   /* control, space, high byte */
            return 1;
        if (pass[i] == ':')                     /* would split hash:pass */
            return 1;
    }
    if (passlen >= 5 && strncmp(pass, "$HEX[", 5) == 0)
        return 1;                               /* literal, must not round-trip */
    return 0;
}

/* Write one guess and its newline into out, wrapped in $HEX[] if it needs to
 * be.  out must have room for PCFG_HEXLINE_MAX(passlen) bytes.  Returns the
 * number written. */
#define PCFG_HEXLINE_MAX(len) (5 + (len) * 2 + 2)

static inline int pcfg_emit_line(char *out, const char *pass, int passlen) {
    static const char hextab_lc[16] = "0123456789abcdef";
    int o = 0;
    if (pcfg_needs_hex(pass, passlen)) {
        memcpy(out, "$HEX[", 5);
        o = 5;
        for (int i = 0; i < passlen; i++) {
            unsigned char c = (unsigned char)pass[i];
            out[o++] = hextab_lc[(c >> 4) & 0xf];
            out[o++] = hextab_lc[c & 0xf];
        }
        out[o++] = ']';
    } else {
        memcpy(out, pass, passlen);
        o = passlen;
    }
    out[o++] = '\n';
    return o;
}

/* Utility */
int  decode_hex(const char *hex, char *out, int hexlen);
void format_prob(double prob, char *buf, int buflen);
void format_prob_ratio(int64_t count, int64_t total, char *buf, int buflen);
int64_t pcfg_file_total(const char *path);
int64_t pcfg_prob_count(const char *path, const char *probstr);
void print_mem(const char *label);

/* Multiword trie */
MultiWordTrie *multiword_new(int threshold, int min_len, int max_len);
void  multiword_free(MultiWordTrie *mw);
void  multiword_train(MultiWordTrie *mw, const char *pw, int pwlen);
void  multiword_train_n(MultiWordTrie *mw, const char *pw, int pwlen, int64_t n);
int   multiword_parse(MultiWordTrie *mw, const char *alpha, int alen,
                      int *parts, int max_parts);

/* OMEN Markov model (pcfg_omen.c) */
typedef struct OmenTrainer OmenTrainer;
OmenTrainer *omen_new(int ngram, int alphabet_size);
void omen_count_chars(OmenTrainer *ot, const char *pw, int pwlen, int64_t n);
void omen_build_alphabet(OmenTrainer *ot);
void omen_train(OmenTrainer *ot, const char *pw, int pwlen);
void omen_train_n(OmenTrainer *ot, const char *pw, int pwlen, int64_t n);
void omen_smooth(OmenTrainer *ot);
int  omen_finish(OmenTrainer *ot, const char *omen_dir);
void omen_free(OmenTrainer *ot);

typedef int (*omen_emit_fn)(const char *guess, int len, void *arg);
OmenModel *omen_model_load(const char *gramdir);
int     omen_model_ngram(OmenModel *m);
int64_t omen_enumerate(OmenModel *m, int level, omen_emit_fn fn, void *arg);
int     omen_walk(OmenModel *m, int nchars, double temp, int max_level,
                  char *out, int outmax, uint64_t *rng);
int     omen_sample(OmenModel *m, double temp, char *out, int outmax, uint64_t *rng);
int     omen_password_level(OmenModel *m, const char *pw, int pwlen);

/* Context-sensitive patterns */
extern const char *context_patterns[];
extern int n_context_patterns;

/* TLD list */
extern const char *tld_list[];
extern int n_tlds;

#endif /* PCFG_H */
