//***************************************************************
// File: main.c
// Description:
//   Entry point and CLI user interface for the Password Strength
//   Checker project.
//
//   Responsibilities:
//   - Read password input from the user (single line)
//   - Call pwcheck_analyze() to compute report
//   - Print results and improvement suggestions
//
// Notes:
//   - This program analyzes input only; it does not store passwords
//   - For simplicity, password input is not hidden/masked
//***************************************************************

#include <stdio.h>
#include <string.h>

#include "pwcheck.h"

// Function: trim_newline
// Parameters:
// char* s - mutable string buffer
// Output:
// Removes trailing newline if present
// Notes:
// - Useful for fgets input cleanup
static void trim_newline(char *s) {
    size_t n = strlen(s);
    if (n > 0 && s[n - 1] == '\n') s[n - 1] = '\0';
}

// Function: print_suggestions
// Parameters:
// const char* password - original password string (for pattern notes)
// const PwReport* r - computed report
// Output:
// Prints improvement tips to standard output
// Notes:
// - Uses report fields to generate actionable suggestions
static void print_suggestions(const char *password, const PwReport *r) {
    (void)password; // reserved for future suggestions based on password content
    int any = 0;

    if (r->length < 12) {
        printf("- Use at least 12 characters (16+ is better).\n");
        any = 1;
    }
    if (!r->has_lower) {
        printf("- Add lowercase letters.\n");
        any = 1;
    }
    if (!r->has_upper) {
        printf("- Add uppercase letters.\n");
        any = 1;
    }
    if (!r->has_digit) {
        printf("- Add digits.\n");
        any = 1;
    }
    if (!r->has_symbol) {
        printf("- Add symbols (e.g., !@#$%%^&*).\n");
        any = 1;
    }

    if (!any) {
        printf("- Looks good. Consider using a password manager for best security.\n");
    }
}

// Function: print_report
// Parameters:
// const PwReport* r - computed report
// Output:
// Prints the analysis report to standard output
// Notes:
// - Displays score, label, and password property breakdown
static void print_report(const PwReport *r) {
    printf("\n--- Result ---\n");
    printf("Length: %zu\n", r->length);
    printf("Has lowercase: %s\n", r->has_lower ? "Yes" : "No");
    printf("Has uppercase: %s\n", r->has_upper ? "Yes" : "No");
    printf("Has digits   : %s\n", r->has_digit ? "Yes" : "No");
    printf("Has symbols  : %s\n", r->has_symbol ? "Yes" : "No");
    printf("Unique chars : %d\n", r->unique_chars);
    printf("Estimated entropy: %.1f bits\n", r->entropy_bits);
    printf("Score: %d/100 (%s)\n", r->score, r->label);
}

// Function: main
// Parameters:
// None
// Output:
// Returns 0 on success, non-zero on input failure
// Notes:
// - Reads a single-line password and prints analysis results
int main(void) {
    char pw[256];

    printf("Password Strength Checker (C)\n");
    printf("Enter a password: ");

    if (!fgets(pw, sizeof(pw), stdin)) {
        printf("Input error.\n");
        return 1;
    }
    trim_newline(pw);

    if (pw[0] == '\0') {
        printf("Empty password is invalid.\n");
        return 1;
    }

    PwReport r = pwcheck_analyze(pw);

    print_report(&r);

    printf("\n--- Suggestions ---\n");
    print_suggestions(pw, &r);

    return 0;
}
