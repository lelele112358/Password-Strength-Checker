//***************************************************************
// File: pwcheck.h
// Description:
//   Public interface for the Password Strength Checker module.
//
//   Exposes a single analysis function that returns a report
//   containing password properties (length, character classes,
//   entropy estimate) and an overall score (0..100) with a label.
//
// Notes:
//   - Designed for CLI usage, but reusable in other C programs
//   - Does not store passwords; only analyzes provided strings
//***************************************************************

#ifndef PWCHECK_H
#define PWCHECK_H

#include <stddef.h>

typedef struct {
    size_t length;
    int has_lower;
    int has_upper;
    int has_digit;
    int has_symbol;
    int unique_chars;
    double entropy_bits;
    int score;             // 0..100
    const char *label;     // "Very Weak"..."Very Strong"
} PwReport;

// Function: pwcheck_analyze
// Parameters:
// const char* password - the password string to analyze (null-terminated)
// Output:
// Returns a PwReport containing computed stats and final score/label
// Notes:
// - If password is NULL, returns a report with score 0 and "Very Weak"
PwReport pwcheck_analyze(const char *password);

#endif
