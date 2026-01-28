#***************************************************************
# File: Makefile
# Description:
#   Build system for the Password Strength Checker (C) project.
#
#   Provides targets for:
#   - Normal optimized build
#   - Debug build with symbols (for GDB)
#   - Valgrind memory checking
#
# Notes:
#   - Links math library (-lm) for entropy calculations
#***************************************************************

# Compiler and tools
CC        = gcc
VALGRIND  = valgrind

# Target name
TARGET    = pwcheck

# Directories
SRC_DIR   = src
INC_DIR   = include

# Source files
SRC       = $(SRC_DIR)/main.c $(SRC_DIR)/pwcheck.c

# Compiler flags
CFLAGS    = -std=c11 -Wall -Wextra -Werror -I$(INC_DIR)
OPTFLAGS  = -O2
DBGFLAGS  = -g -O0
LDFLAGS   = -lm

# -------------------------------------------------------------
# Default target (optimized build)
# -------------------------------------------------------------
all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(OPTFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)

# -------------------------------------------------------------
# Debug build (for GDB)
# -------------------------------------------------------------
debug: $(SRC)
	$(CC) $(CFLAGS) $(DBGFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)
	@echo "Debug build complete. Run with: gdb ./$(TARGET)"

# -------------------------------------------------------------
# Run the program normally
# -------------------------------------------------------------
run: $(TARGET)
	./$(TARGET)

# -------------------------------------------------------------
# Run with Valgrind (memory leak and error checking)
# -------------------------------------------------------------
valgrind: debug
	$(VALGRIND) \
		--leak-check=full \
		--show-leak-kinds=all \
		--track-origins=yes \
		./$(TARGET)

# -------------------------------------------------------------
# Clean build artifacts
# -------------------------------------------------------------
clean:
	rm -f $(TARGET)

# -------------------------------------------------------------
# Phony targets
# -------------------------------------------------------------
.PHONY: all debug run valgrind clean
