//***************************************************************
// File: pwcheck.c
// Description:
//   Implements password analysis and scoring logic for the
//   Password Strength Checker project.
//
//   Checks:
//   - Length
//   - Character variety (lower/upper/digit/symbol)
//   - Unique character count
//   - Weak patterns (repeats, sequences)
//   - Common password blacklist (small built-in list)
//
// Notes:
//   - Score is 0..100 (heuristic, educational)
//   - Entropy estimate uses a pool-size model (rough estimate)
//***************************************************************

#include "pwcheck.h"

#include <string.h>
#include <ctype.h>
#include <math.h>

/* ---------------- Internal Helpers ---------------- */

// Function: has_lower
// Parameters:
// const char* s - input string
// Output:
// Returns 1 if string contains a lowercase letter, else 0
// Notes:
// - Treats ASCII letters using ctype
static int has_lower(const char *s) {
    if (!s) return 0;
    for (; *s; s++) {
        if (islower((unsigned char)*s)) return 1;
    }
    return 0;
}

// Function: has_upper
// Parameters:
// const char* s - input string
// Output:
// Returns 1 if string contains an uppercase letter, else 0
// Notes:
// - Treats ASCII letters using ctype
static int has_upper(const char *s) {
    if (!s) return 0;
    for (; *s; s++) {
        if (isupper((unsigned char)*s)) return 1;
    }
    return 0;
}

// Function: has_digit
// Parameters:
// const char* s - input string
// Output:
// Returns 1 if string contains a digit, else 0
// Notes:
// - Uses isdigit from ctype
static int has_digit(const char *s) {
    if (!s) return 0;
    for (; *s; s++) {
        if (isdigit((unsigned char)*s)) return 1;
    }
    return 0;
}

// Function: has_symbol
// Parameters:
// const char* s - input string
// Output:
// Returns 1 if string contains a non-alnum, non-space symbol, else 0
// Notes:
// - Symbols include punctuation like !@#$ etc.
static int has_symbol(const char *s) {
    if (!s) return 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (!isalnum(c) && !isspace(c)) return 1;
    }
    return 0;
}

// Function: count_unique_chars
// Parameters:
// const char* s - input string
// Output:
// Returns the number of distinct byte values in the string
// Notes:
// - Counts based on unsigned char range 0..255
static int count_unique_chars(const char *s) {
    if (!s) return 0;
    int seen[256] = {0};
    int count = 0;

    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (!seen[c]) {
            seen[c] = 1;
            count++;
        }
    }
    return count;
}

// Function: has_long_repeat_run
// Parameters:
// const char* s - input string
// int run_len - length threshold for repeated consecutive chars
// Output:
// Returns 1 if there exists a run of >= run_len repeated chars, else 0
// Notes:
// - Example: "aaab" with run_len=3 triggers
static int has_long_repeat_run(const char *s, int run_len) {
    if (!s || run_len <= 1) return 0;

    int run = 1;
    for (size_t i = 1; s[i]; i++) {
        if (s[i] == s[i - 1]) {
            run++;
            if (run >= run_len) return 1;
        } else {
            run = 1;
        }
    }
    return 0;
}

// Function: to_lower_copy
// Parameters:
// const char* src - input string
// char* dst - output buffer
// size_t dst_sz - destination capacity
// Output:
// Writes lowercase copy into dst (null-terminated)
// Notes:
// - Truncates safely if dst_sz is too small
static void to_lower_copy(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }

    size_t i = 0;
    for (; src[i] && i + 1 < dst_sz; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

// Function: is_common_password
// Parameters:
// const char* lower - lowercased password string
// Output:
// Returns 1 if password matches a known weak password, else 0
// Notes:
// - Small built-in list; extend as needed
static int is_common_password(const char *lower) {
    const char *common[] = {
        "password", "123456", "123456789", "qwerty", "abc123",
        "letmein", "admin", "welcome", "iloveyou", "monkey",
        "dragon", "football", "login", "princess", "sunshine",
        NULL
    };

    if (!lower) return 0;
    for (int i = 0; common[i]; i++) {
        if (strcmp(lower, common[i]) == 0) return 1;
    }
    return 0;
}

// Function: has_keyboard_like_sequence
// Parameters:
// const char* lower - lowercased password string
// Output:
// Returns 1 if password contains common sequences like "12345" or "qwerty"
// Notes:
// - Simple substring detection, not exhaustive
static int has_keyboard_like_sequence(const char *lower) {
    const char *seqs[] = {
        "qwerty", "asdfgh", "zxcvbn",
        "12345", "23456", "34567", "45678", "56789",
        "abcdef", "bcdefg", "cdefgh", "defghi",
        NULL
    };

    if (!lower) return 0;
    for (int i = 0; seqs[i]; i++) {
        if (strstr(lower, seqs[i]) != NULL) return 1;
    }
    return 0;
}

// Function: estimate_entropy_bits
// Parameters:
// const char* pw - password string
// Output:
// Returns an estimated entropy in bits (double)
// Notes:
// - Uses pool size based on observed character classes and length
// - Educational estimate, not a cryptographic guarantee
static double estimate_entropy_bits(const char *pw) {
    if (!pw) return 0.0;

    int pool = 0;
    if (has_lower(pw)) pool += 26;
    if (has_upper(pw)) pool += 26;
    if (has_digit(pw)) pool += 10;
    if (has_symbol(pw)) pool += 33; // rough printable symbols
    if (pool == 0) return 0.0;

    double L = (double)strlen(pw);
    return L * log2((double)pool);
}

// Function: clamp_int
// Parameters:
// int x - value to clamp
// int lo - minimum allowed
// int hi - maximum allowed
// Output:
// Returns x clamped to [lo, hi]
// Notes:
// - Assumes lo <= hi
static int clamp_int(int x, int lo, int hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

// Function: label_for_score
// Parameters:
// int score - score in range 0..100
// Output:
// Returns a label string for the score
// Notes:
// - Score thresholds are heuristic
static const char* label_for_score(int score) {
    if (score >= 85) return "Very Strong";
    if (score >= 70) return "Strong";
    if (score >= 50) return "Medium";
    if (score >= 30) return "Weak";
    return "Very Weak";
}

/* ---------------- Public API ---------------- */

// Function: pwcheck_analyze
// Parameters:
// const char* password - password string to analyze (null-terminated)
// Output:
// Returns a PwReport containing stats and final score/label
// Notes:
// - Returns score 0 and "Very Weak" for NULL or empty input
PwReport pwcheck_analyze(const char *password) {
    PwReport r;
    memset(&r, 0, sizeof(r));
    r.label = "Very Weak";

    if (!password || password[0] == '\0') {
        r.score = 0;
        r.entropy_bits = 0.0;
        return r;
    }

    r.length = strlen(password);
    r.has_lower  = has_lower(password);
    r.has_upper  = has_upper(password);
    r.has_digit  = has_digit(password);
    r.has_symbol = has_symbol(password);
    r.unique_chars = count_unique_chars(password);
    r.entropy_bits = estimate_entropy_bits(password);

    int classes = r.has_lower + r.has_upper + r.has_digit + r.has_symbol;

    int score = 0;

    // Length score (0..40)
    if (r.length < 6) score += 5;
    else if (r.length < 8) score += 15;
    else if (r.length < 12) score += 28;
    else if (r.length < 16) score += 35;
    else score += 40;

    // Variety score (0..25)
    score += (classes * 6);    // up to 24
    if (classes == 4) score += 1;

    // Uniqueness score (0..15)
    if (r.unique_chars <= 3) score += 0;
    else if (r.unique_chars <= 5) score += 5;
    else if (r.unique_chars <= 8) score += 10;
    else score += 15;

    // Penalties
    char lower[256];
    to_lower_copy(password, lower, sizeof(lower));

    int penalty = 0;
    if (is_common_password(lower)) penalty += 25;
    if (has_long_repeat_run(password, 3)) penalty += 8;
    if (has_keyboard_like_sequence(lower)) penalty += 10;
    if (strstr(lower, "password") != NULL) penalty += 10;

    // Only digits or only letters checks
    int only_digits = 1;
    int only_letters = 1;
    for (size_t i = 0; i < r.length; i++) {
        unsigned char c = (unsigned char)password[i];
        if (!isdigit(c)) only_digits = 0;
        if (!isalpha(c)) only_letters = 0;
    }
    if (only_digits) penalty += 15;
    if (only_letters && r.length < 10) penalty += 8;

    score -= penalty;

    score = clamp_int(score, 0, 100);
    r.score = score;
    r.label = label_for_score(score);

    return r;
}
