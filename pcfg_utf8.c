/*
 * pcfg_utf8.c - UTF-8 decoding and Unicode character classification
 *
 * Provides codepoint-level is_alpha, is_upper, to_lower for Unicode.
 * Case mapping covers every simple same-length mapping in UnicodeData.
 * Unknown high codepoints default to alpha (conservative for passwords).
 */

#include "pcfg.h"

/* ---- UTF-8 decode ----
 * Decodes one codepoint from s, stores in *cp, returns bytes consumed.
 * Returns 0 on invalid/truncated sequence.
 */
int utf8_decode(const char *s, int len, uint32_t *cp) {
    if (len <= 0) return 0;
    unsigned char c = (unsigned char)s[0];

    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    /* A lead byte is only a lead byte if the continuations follow it.  Without
     * this check a single-byte corpus is destroyed rather than merely
     * misread: CP1252 "k\xf6ln1964" has 0xF6 for o-umlaut, (0xF6 & 0xF8) ==
     * 0xF0 selects the four-byte branch, and 'l', 'n' and '1' are swallowed as
     * continuations to yield U+1ACBB1.  56 of the 128 high bytes take a
     * multi-byte branch this way -- the whole accented Latin-1 range, so every
     * German, Spanish, French, Portuguese, Italian and Nordic word in a
     * single-byte corpus is corrupted.  That matters because our corpora are
     * split: pass.len256 (24 G) is 98.8% single-byte, and a trainer that
     * mangles it is blind to every hash built from those bytes.
     *
     * On a genuine invalid sequence the byte is returned as a codepoint of its
     * own value, which is exactly right for Latin-1 and CP1252 in the
     * 0xA0-0xFF range, where byte == codepoint. */
#define UTF8_CONT(x) (((unsigned char)(x) & 0xC0) == 0x80)
    if ((c & 0xE0) == 0xC0 && len >= 2 && UTF8_CONT(s[1])) {
        *cp = ((c & 0x1F) << 6) | (s[1] & 0x3F);
        if (*cp >= 0x80) return 2;              /* reject overlong */
    }
    if ((c & 0xF0) == 0xE0 && len >= 3 && UTF8_CONT(s[1]) && UTF8_CONT(s[2])) {
        *cp = ((c & 0x0F) << 12) | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F);
        if (*cp >= 0x800) return 3;             /* reject overlong */
    }
    if ((c & 0xF8) == 0xF0 && len >= 4 && UTF8_CONT(s[1]) && UTF8_CONT(s[2])
                                       && UTF8_CONT(s[3])) {
        *cp = ((c & 0x07) << 18) | ((s[1] & 0x3F) << 12) |
              ((s[2] & 0x3F) << 6) | (s[3] & 0x3F);
        if (*cp >= 0x10000 && *cp <= 0x10FFFF) return 4;
    }
#undef UTF8_CONT
    /* Not well-formed UTF-8: one byte, value preserved. */
    *cp = c;
    return 1;
}

/* ---- UTF-8 encode ----
 * Encodes codepoint cp into buf, returns bytes written.
 */
int utf8_encode(char *buf, uint32_t cp) {
    if (cp < 0x80) {
        buf[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        buf[0] = 0xC0 | (cp >> 6);
        buf[1] = 0x80 | (cp & 0x3F);
        return 2;
    }
    if (cp < 0x10000) {
        buf[0] = 0xE0 | (cp >> 12);
        buf[1] = 0x80 | ((cp >> 6) & 0x3F);
        buf[2] = 0x80 | (cp & 0x3F);
        return 3;
    }
    buf[0] = 0xF0 | (cp >> 18);
    buf[1] = 0x80 | ((cp >> 12) & 0x3F);
    buf[2] = 0x80 | ((cp >> 6) & 0x3F);
    buf[3] = 0x80 | (cp & 0x3F);
    return 4;
}

/* ---- Count codepoints in UTF-8 string ---- */
int utf8_cplen(const char *s, int bytelen) {
    int count = 0;
    int i = 0;
    while (i < bytelen) {
        uint32_t cp;
        int n = utf8_decode(s + i, bytelen - i, &cp);
        if (n == 0) break;
        i += n;
        count++;
    }
    return count;
}

/* ---- Unicode character classification ----
 *
 * Covers: ASCII, Latin-1 Supplement (U+00C0-00FF),
 * Latin Extended-A (U+0100-017F), Latin Extended-B (U+0180-024F),
 * Greek (U+0370-03FF), Cyrillic (U+0400-04FF).
 * Codepoints above 0x80 not in known non-alpha ranges default to alpha.
 */

int utf8_is_alpha(uint32_t cp) {
    /* ASCII */
    if (cp < 0x80)
        return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');

    /* Latin-1 Supplement: U+00C0-00D6, U+00D8-00F6, U+00F8-00FF */
    if (cp >= 0xC0 && cp <= 0xFF) {
        if (cp == 0xD7 || cp == 0xF7) return 0;  /* multiply/divide signs */
        return 1;
    }

    /* Latin Extended-A/B: U+0100-024F — all letters */
    if (cp >= 0x100 && cp <= 0x24F) return 1;

    /* Greek: U+0370-03FF (most are letters, skip few punctuation) */
    if (cp >= 0x0391 && cp <= 0x03C9) return 1;
    if (cp >= 0x0370 && cp <= 0x03FF) return 1; /* broader Greek block */

    /* Cyrillic: U+0400-04FF */
    if (cp >= 0x0400 && cp <= 0x04FF) return 1;

    /* Cyrillic Supplement: U+0500-052F */
    if (cp >= 0x0500 && cp <= 0x052F) return 1;

    /* Common non-alpha Unicode ranges */
    if (cp >= 0x2000 && cp <= 0x206F) return 0;  /* General Punctuation */
    if (cp >= 0x2070 && cp <= 0x209F) return 0;  /* Superscripts/Subscripts */
    if (cp >= 0x20A0 && cp <= 0x20CF) return 0;  /* Currency Symbols */
    if (cp >= 0x2100 && cp <= 0x214F) return 0;  /* Letterlike Symbols */
    if (cp >= 0x2190 && cp <= 0x21FF) return 0;  /* Arrows */
    if (cp >= 0x2200 && cp <= 0x22FF) return 0;  /* Math Operators */
    if (cp >= 0x2300 && cp <= 0x23FF) return 0;  /* Misc Technical */
    if (cp >= 0x2500 && cp <= 0x257F) return 0;  /* Box Drawing */
    if (cp >= 0x2580 && cp <= 0x259F) return 0;  /* Block Elements */
    if (cp >= 0x25A0 && cp <= 0x25FF) return 0;  /* Geometric Shapes */
    if (cp >= 0xFE00 && cp <= 0xFE0F) return 0;  /* Variation Selectors */
    if (cp >= 0xFFF0 && cp <= 0xFFFF) return 0;  /* Specials */

    /* Arabic: U+0600-06FF — letters */
    if (cp >= 0x0620 && cp <= 0x06FF) return 1;

    /* Hebrew: U+0590-05FF — letters */
    if (cp >= 0x05D0 && cp <= 0x05EA) return 1;

    /* Thai: U+0E01-0E3A — consonants/vowels */
    if (cp >= 0x0E01 && cp <= 0x0E3A) return 1;

    /* CJK Unified Ideographs: U+4E00-9FFF — treat as alpha for passwords */
    if (cp >= 0x4E00 && cp <= 0x9FFF) return 1;

    /* Hangul: U+AC00-D7AF */
    if (cp >= 0xAC00 && cp <= 0xD7AF) return 1;

    /* Hiragana: U+3040-309F, Katakana: U+30A0-30FF */
    if (cp >= 0x3040 && cp <= 0x30FF) return 1;

    /* Default: treat high codepoints as alpha (conservative for passwords) */
    if (cp > 0x80) return 1;

    return 0;
}

/* ---- Case mapping ----
 * Every simple case mapping in UnicodeData 18.0.0 whose two sides have the
 * same UTF-8 length, so a case mask never changes a candidate's length.  The
 * hand-written parity runs this replaces were wrong twice: Latin Extended-A
 * inverts its parity at U+0139 and again at U+0178, and they also left out
 * Latin Extended-B (Romanian S- and T-comma), the Greek capitals with tonos,
 * final sigma, and Cyrillic U+0460-052F (Ukrainian ghe with upturn, the
 * Kazakh, Tatar and Bashkir letters).  216 of 376 capitals in those blocks
 * were neither recognised as capitals nor lowered.
 *
 * Generated by pcfg_casegen.py from hx-support/data/UnicodeData-18.0.0.txt;
 * regenerate rather than edit.  Left out on purpose: U+0130 and U+0131, the
 * Turkish dotted capital and dotless small i, whose mapping depends on the
 * locale and would carry a Turkish reading into German text; and U+1E9E
 * capital sharp s.
 *
 * Single-byte input stays a decision, not an accident: a byte that is not
 * well-formed UTF-8 is read as its Latin-1 codepoint, so the CP1252 capitals
 * at 0x8A, 0x8C, 0x8E and 0x9F are C1 controls here and are not lowered. */
typedef struct { uint32_t first, last; int step, delta; } CaseRun;

/* CASEGEN BEGIN */
/* 1479 codepoints in 167 runs */
static const CaseRun CaseLower[] = {
    {0x0041,0x005A,1,32}, {0x00C0,0x00D6,1,32}, {0x00D8,0x00DE,1,32},
    {0x0100,0x012E,2,1}, {0x0132,0x0136,2,1}, {0x0139,0x0147,2,1},
    {0x014A,0x0176,2,1}, {0x0178,0x0178,1,-121}, {0x0179,0x017D,2,1},
    {0x0181,0x0181,1,210}, {0x0182,0x0184,2,1}, {0x0186,0x0186,1,206},
    {0x0187,0x0187,1,1}, {0x0189,0x018A,1,205}, {0x018B,0x018B,1,1},
    {0x018E,0x018E,1,79}, {0x018F,0x018F,1,202}, {0x0190,0x0190,1,203},
    {0x0191,0x0191,1,1}, {0x0193,0x0193,1,205}, {0x0194,0x0194,1,207},
    {0x0196,0x0196,1,211}, {0x0197,0x0197,1,209}, {0x0198,0x0198,1,1},
    {0x019C,0x019C,1,211}, {0x019D,0x019D,1,213}, {0x019F,0x019F,1,214},
    {0x01A0,0x01A4,2,1}, {0x01A6,0x01A6,1,218}, {0x01A7,0x01A7,1,1},
    {0x01A9,0x01A9,1,218}, {0x01AC,0x01AC,1,1}, {0x01AE,0x01AE,1,218},
    {0x01AF,0x01AF,1,1}, {0x01B1,0x01B2,1,217}, {0x01B3,0x01B5,2,1},
    {0x01B7,0x01B7,1,219}, {0x01B8,0x01B8,1,1}, {0x01BC,0x01BC,1,1},
    {0x01C4,0x01C4,1,2}, {0x01C5,0x01C5,1,1}, {0x01C7,0x01C7,1,2},
    {0x01C8,0x01C8,1,1}, {0x01CA,0x01CA,1,2}, {0x01CB,0x01DB,2,1},
    {0x01DE,0x01EE,2,1}, {0x01F1,0x01F1,1,2}, {0x01F2,0x01F4,2,1},
    {0x01F6,0x01F6,1,-97}, {0x01F7,0x01F7,1,-56}, {0x01F8,0x021E,2,1},
    {0x0220,0x0220,1,-130}, {0x0222,0x0232,2,1}, {0x023B,0x023B,1,1},
    {0x023D,0x023D,1,-163}, {0x0241,0x0241,1,1}, {0x0243,0x0243,1,-195},
    {0x0244,0x0244,1,69}, {0x0245,0x0245,1,71}, {0x0246,0x024E,2,1},
    {0x0370,0x0372,2,1}, {0x0376,0x0376,1,1}, {0x037F,0x037F,1,116},
    {0x0386,0x0386,1,38}, {0x0388,0x038A,1,37}, {0x038C,0x038C,1,64},
    {0x038E,0x038F,1,63}, {0x0391,0x03A1,1,32}, {0x03A3,0x03AB,1,32},
    {0x03CF,0x03CF,1,8}, {0x03D8,0x03EE,2,1}, {0x03F4,0x03F4,1,-60},
    {0x03F7,0x03F7,1,1}, {0x03F9,0x03F9,1,-7}, {0x03FA,0x03FA,1,1},
    {0x03FD,0x03FF,1,-130}, {0x0400,0x040F,1,80}, {0x0410,0x042F,1,32},
    {0x0460,0x0480,2,1}, {0x048A,0x04BE,2,1}, {0x04C0,0x04C0,1,15},
    {0x04C1,0x04CD,2,1}, {0x04D0,0x052E,2,1}, {0x0531,0x0556,1,48},
    {0x10A0,0x10C5,1,7264}, {0x10C7,0x10C7,1,7264}, {0x10CD,0x10CD,1,7264},
    {0x13A0,0x13EF,1,38864}, {0x13F0,0x13F5,1,8}, {0x1C89,0x1C89,1,1},
    {0x1C90,0x1CBA,1,-3008}, {0x1CBD,0x1CBF,1,-3008}, {0x1E00,0x1E94,2,1},
    {0x1EA0,0x1EFE,2,1}, {0x1F08,0x1F0F,1,-8}, {0x1F18,0x1F1D,1,-8},
    {0x1F28,0x1F2F,1,-8}, {0x1F38,0x1F3F,1,-8}, {0x1F48,0x1F4D,1,-8},
    {0x1F59,0x1F5F,2,-8}, {0x1F68,0x1F6F,1,-8}, {0x1F88,0x1F8F,1,-8},
    {0x1F98,0x1F9F,1,-8}, {0x1FA8,0x1FAF,1,-8}, {0x1FB8,0x1FB9,1,-8},
    {0x1FBA,0x1FBB,1,-74}, {0x1FBC,0x1FBC,1,-9}, {0x1FC8,0x1FCB,1,-86},
    {0x1FCC,0x1FCC,1,-9}, {0x1FD8,0x1FD9,1,-8}, {0x1FDA,0x1FDB,1,-100},
    {0x1FE8,0x1FE9,1,-8}, {0x1FEA,0x1FEB,1,-112}, {0x1FEC,0x1FEC,1,-7},
    {0x1FF8,0x1FF9,1,-128}, {0x1FFA,0x1FFB,1,-126}, {0x1FFC,0x1FFC,1,-9},
    {0x2132,0x2132,1,28}, {0x2160,0x216F,1,16}, {0x2183,0x2183,1,1},
    {0x24B6,0x24CF,1,26}, {0x2C00,0x2C2F,1,48}, {0x2C60,0x2C60,1,1},
    {0x2C63,0x2C63,1,-3814}, {0x2C67,0x2C6B,2,1}, {0x2C72,0x2C72,1,1},
    {0x2C75,0x2C75,1,1}, {0x2C80,0x2CE2,2,1}, {0x2CEB,0x2CED,2,1},
    {0x2CF2,0x2CF2,1,1}, {0xA640,0xA66C,2,1}, {0xA680,0xA69A,2,1},
    {0xA722,0xA72E,2,1}, {0xA732,0xA76E,2,1}, {0xA779,0xA77B,2,1},
    {0xA77D,0xA77D,1,-35332}, {0xA77E,0xA786,2,1}, {0xA78B,0xA78B,1,1},
    {0xA790,0xA792,2,1}, {0xA796,0xA7A8,2,1}, {0xA7B3,0xA7B3,1,928},
    {0xA7B4,0xA7C2,2,1}, {0xA7C4,0xA7C4,1,-48}, {0xA7C6,0xA7C6,1,-35384},
    {0xA7C7,0xA7C9,2,1}, {0xA7CC,0xA7DA,2,1}, {0xA7F5,0xA7F5,1,1},
    {0xAB6C,0xAB6D,1,-33}, {0xFF21,0xFF3A,1,32}, {0x10400,0x10427,1,40},
    {0x104B0,0x104D3,1,40}, {0x10570,0x1057A,1,39}, {0x1057C,0x1058A,1,39},
    {0x1058C,0x10592,1,39}, {0x10594,0x10595,1,39}, {0x10C80,0x10CB2,1,64},
    {0x10D50,0x10D65,1,32}, {0x118A0,0x118BF,1,32}, {0x16E40,0x16E5F,1,32},
    {0x16EA0,0x16EB8,1,27}, {0x1DF40,0x1DF40,1,1}, {0x1DF48,0x1DF4A,2,1},
    {0x1DF4D,0x1DF4D,1,1}, {0x1DF51,0x1DF51,1,1}, {0x1DF68,0x1DF6E,2,1},
    {0x1DF72,0x1DF7E,2,1}, {0x1E900,0x1E921,1,34},
};
/* 1490 codepoints in 180 runs */
static const CaseRun CaseUpper[] = {
    {0x0061,0x007A,1,-32}, {0x00B5,0x00B5,1,743}, {0x00E0,0x00F6,1,-32},
    {0x00F8,0x00FE,1,-32}, {0x00FF,0x00FF,1,121}, {0x0101,0x012F,2,-1},
    {0x0133,0x0137,2,-1}, {0x013A,0x0148,2,-1}, {0x014B,0x0177,2,-1},
    {0x017A,0x017E,2,-1}, {0x0180,0x0180,1,195}, {0x0183,0x0185,2,-1},
    {0x0188,0x0188,1,-1}, {0x018C,0x018C,1,-1}, {0x0192,0x0192,1,-1},
    {0x0195,0x0195,1,97}, {0x0199,0x0199,1,-1}, {0x019A,0x019A,1,163},
    {0x019E,0x019E,1,130}, {0x01A1,0x01A5,2,-1}, {0x01A8,0x01A8,1,-1},
    {0x01AD,0x01AD,1,-1}, {0x01B0,0x01B0,1,-1}, {0x01B4,0x01B6,2,-1},
    {0x01B9,0x01B9,1,-1}, {0x01BD,0x01BD,1,-1}, {0x01BF,0x01BF,1,56},
    {0x01C5,0x01C5,1,-1}, {0x01C6,0x01C6,1,-2}, {0x01C8,0x01C8,1,-1},
    {0x01C9,0x01C9,1,-2}, {0x01CB,0x01CB,1,-1}, {0x01CC,0x01CC,1,-2},
    {0x01CE,0x01DC,2,-1}, {0x01DD,0x01DD,1,-79}, {0x01DF,0x01EF,2,-1},
    {0x01F2,0x01F2,1,-1}, {0x01F3,0x01F3,1,-2}, {0x01F5,0x01F5,1,-1},
    {0x01F9,0x021F,2,-1}, {0x0223,0x0233,2,-1}, {0x023C,0x023C,1,-1},
    {0x0242,0x0242,1,-1}, {0x0247,0x024F,2,-1}, {0x0253,0x0253,1,-210},
    {0x0254,0x0254,1,-206}, {0x0256,0x0257,1,-205}, {0x0259,0x0259,1,-202},
    {0x025B,0x025B,1,-203}, {0x0260,0x0260,1,-205}, {0x0263,0x0263,1,-207},
    {0x0268,0x0268,1,-209}, {0x0269,0x0269,1,-211}, {0x026F,0x026F,1,-211},
    {0x0272,0x0272,1,-213}, {0x0275,0x0275,1,-214}, {0x0280,0x0280,1,-218},
    {0x0283,0x0283,1,-218}, {0x0288,0x0288,1,-218}, {0x0289,0x0289,1,-69},
    {0x028A,0x028B,1,-217}, {0x028C,0x028C,1,-71}, {0x0292,0x0292,1,-219},
    {0x0345,0x0345,1,84}, {0x0371,0x0373,2,-1}, {0x0377,0x0377,1,-1},
    {0x037B,0x037D,1,130}, {0x03AC,0x03AC,1,-38}, {0x03AD,0x03AF,1,-37},
    {0x03B1,0x03C1,1,-32}, {0x03C2,0x03C2,1,-31}, {0x03C3,0x03CB,1,-32},
    {0x03CC,0x03CC,1,-64}, {0x03CD,0x03CE,1,-63}, {0x03D0,0x03D0,1,-62},
    {0x03D1,0x03D1,1,-57}, {0x03D5,0x03D5,1,-47}, {0x03D6,0x03D6,1,-54},
    {0x03D7,0x03D7,1,-8}, {0x03D9,0x03EF,2,-1}, {0x03F0,0x03F0,1,-86},
    {0x03F1,0x03F1,1,-80}, {0x03F2,0x03F2,1,7}, {0x03F3,0x03F3,1,-116},
    {0x03F5,0x03F5,1,-96}, {0x03F8,0x03F8,1,-1}, {0x03FB,0x03FB,1,-1},
    {0x0430,0x044F,1,-32}, {0x0450,0x045F,1,-80}, {0x0461,0x0481,2,-1},
    {0x048B,0x04BF,2,-1}, {0x04C2,0x04CE,2,-1}, {0x04CF,0x04CF,1,-15},
    {0x04D1,0x052F,2,-1}, {0x0561,0x0586,1,-48}, {0x10D0,0x10FA,1,3008},
    {0x10FD,0x10FF,1,3008}, {0x13F8,0x13FD,1,-8}, {0x1C88,0x1C88,1,35266},
    {0x1C8A,0x1C8A,1,-1}, {0x1D79,0x1D79,1,35332}, {0x1D7D,0x1D7D,1,3814},
    {0x1D8E,0x1D8E,1,35384}, {0x1E01,0x1E95,2,-1}, {0x1E9B,0x1E9B,1,-59},
    {0x1EA1,0x1EFF,2,-1}, {0x1F00,0x1F07,1,8}, {0x1F10,0x1F15,1,8},
    {0x1F20,0x1F27,1,8}, {0x1F30,0x1F37,1,8}, {0x1F40,0x1F45,1,8},
    {0x1F51,0x1F57,2,8}, {0x1F60,0x1F67,1,8}, {0x1F70,0x1F71,1,74},
    {0x1F72,0x1F75,1,86}, {0x1F76,0x1F77,1,100}, {0x1F78,0x1F79,1,128},
    {0x1F7A,0x1F7B,1,112}, {0x1F7C,0x1F7D,1,126}, {0x1F80,0x1F87,1,8},
    {0x1F90,0x1F97,1,8}, {0x1FA0,0x1FA7,1,8}, {0x1FB0,0x1FB1,1,8},
    {0x1FB3,0x1FB3,1,9}, {0x1FC3,0x1FC3,1,9}, {0x1FD0,0x1FD1,1,8},
    {0x1FE0,0x1FE1,1,8}, {0x1FE5,0x1FE5,1,7}, {0x1FF3,0x1FF3,1,9},
    {0x214E,0x214E,1,-28}, {0x2170,0x217F,1,-16}, {0x2184,0x2184,1,-1},
    {0x24D0,0x24E9,1,-26}, {0x2C30,0x2C5F,1,-48}, {0x2C61,0x2C61,1,-1},
    {0x2C68,0x2C6C,2,-1}, {0x2C73,0x2C73,1,-1}, {0x2C76,0x2C76,1,-1},
    {0x2C81,0x2CE3,2,-1}, {0x2CEC,0x2CEE,2,-1}, {0x2CF3,0x2CF3,1,-1},
    {0x2D00,0x2D25,1,-7264}, {0x2D27,0x2D27,1,-7264}, {0x2D2D,0x2D2D,1,-7264},
    {0xA641,0xA66D,2,-1}, {0xA681,0xA69B,2,-1}, {0xA723,0xA72F,2,-1},
    {0xA733,0xA76F,2,-1}, {0xA77A,0xA77C,2,-1}, {0xA77F,0xA787,2,-1},
    {0xA78C,0xA78C,1,-1}, {0xA791,0xA793,2,-1}, {0xA794,0xA794,1,48},
    {0xA797,0xA7A9,2,-1}, {0xA7B5,0xA7C3,2,-1}, {0xA7C8,0xA7CA,2,-1},
    {0xA7CD,0xA7DB,2,-1}, {0xA7F6,0xA7F6,1,-1}, {0xAB4B,0xAB4C,1,33},
    {0xAB53,0xAB53,1,-928}, {0xAB70,0xABBF,1,-38864}, {0xFF41,0xFF5A,1,-32},
    {0x10428,0x1044F,1,-40}, {0x104D8,0x104FB,1,-40}, {0x10597,0x105A1,1,-39},
    {0x105A3,0x105B1,1,-39}, {0x105B3,0x105B9,1,-39}, {0x105BB,0x105BC,1,-39},
    {0x10CC0,0x10CF2,1,-64}, {0x10D70,0x10D85,1,-32}, {0x118C0,0x118DF,1,-32},
    {0x16E60,0x16E7F,1,-32}, {0x16EBB,0x16ED3,1,-27}, {0x1DF41,0x1DF41,1,-1},
    {0x1DF49,0x1DF4B,2,-1}, {0x1DF4E,0x1DF4E,1,-1}, {0x1DF52,0x1DF52,1,-1},
    {0x1DF69,0x1DF6F,2,-1}, {0x1DF73,0x1DF7F,2,-1}, {0x1E922,0x1E943,1,-34},
};
/* CASEGEN END */

static uint32_t case_map(const CaseRun *t, int n, uint32_t cp) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (cp < t[mid].first)      hi = mid - 1;
        else if (cp > t[mid].last)  lo = mid + 1;
        else return ((cp - t[mid].first) % t[mid].step == 0)
                    ? (uint32_t)((int32_t)cp + t[mid].delta) : cp;
    }
    return cp;
}

#define NRUNS(t) ((int)(sizeof(t) / sizeof((t)[0])))

uint32_t utf8_to_lower(uint32_t cp) {
    if (cp < 0x80) return (cp >= 'A' && cp <= 'Z') ? cp + 32 : cp;
    return case_map(CaseLower, NRUNS(CaseLower), cp);
}

uint32_t utf8_to_upper(uint32_t cp) {
    if (cp < 0x80) return (cp >= 'a' && cp <= 'z') ? cp - 32 : cp;
    return case_map(CaseUpper, NRUNS(CaseUpper), cp);
}

/* A capital is a letter with a lowercase form. */
int utf8_is_upper(uint32_t cp) {
    return utf8_to_lower(cp) != cp;
}

int utf8_is_digit(uint32_t cp) {
    return (cp >= '0' && cp <= '9');
}

/* Re-encode a codepoint, preserving the width it arrived in.
 *
 * The hash covers BYTES.  A byte that was not part of a well-formed UTF-8
 * sequence is a byte in whatever single-byte encoding the generating system
 * used, and writing it back as a two-byte UTF-8 sequence changes the string
 * and therefore the digest.  A terminal trained that way can never match the
 * hash it came from: CP1252 "k\xf6ln1964" trains to UTF-8 "k\xc3\xb6ln1964",
 * which is a different password as far as MD5 is concerned.
 *
 * In the 0xA0-0xFF range byte value == Latin-1 codepoint, so the case map
 * still applies and the result still fits in one byte.  Two uppercase
 * mappings leave that range (U+00FF and U+00B5); the case-mask callers keep
 * the original codepoint for those before calling here. */
int utf8_encode_width(char *buf, uint32_t cp, int srcwidth) {
    if (srcwidth == 1 && cp >= 0x80) {
        buf[0] = (char)((cp < 0x100) ? cp : (cp & 0xFF));
        return 1;
    }
    return utf8_encode(buf, cp);
}
