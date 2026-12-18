#!/usr/bin/env bash
# Unsafe Code Usage Checker
# Tracks and limits unsafe code usage in the codebase

set -euo pipefail

# Configuration
# MAX_UNSAFE_BLOCKS is the current count of lines in src/ that contain
# "unsafe {". A new unsafe block makes the check fail. To add one, raise
# this value and the value in developer_docs/UNSAFE_CODE_POLICY.md in the
# same commit, and give the reason in the commit message.
MAX_UNSAFE_BLOCKS=145       # Maximum allowed unsafe blocks in src/
MAX_UNSAFE_PERCENTAGE=0.5   # Maximum percentage of codebase with unsafe

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}🔒 Checking unsafe code usage...${NC}"

# Count unsafe blocks in src/
UNSAFE_BLOCKS=$( (grep -r "unsafe {" src/ --include="*.rs" || true) | wc -l)
UNSAFE_LINES=$( (grep -r "unsafe" src/ --include="*.rs" || true) | wc -l)
TOTAL_LINES=$(find src -name "*.rs" -exec cat {} + | wc -l)

# Calculate percentage
UNSAFE_PERCENTAGE=$(awk -v u="$UNSAFE_LINES" -v t="$TOTAL_LINES" 'BEGIN { printf "%.4f", u * 100 / t }')

# Display current statistics
echo -e "\n${BLUE}Current Unsafe Usage:${NC}"
echo "  Unsafe blocks:     $UNSAFE_BLOCKS"
echo "  Unsafe lines:      $UNSAFE_LINES"
echo "  Total lines:       $TOTAL_LINES"
echo "  Unsafe percentage: ${UNSAFE_PERCENTAGE}%"

# Check against limits
FAIL=0

if [ "$UNSAFE_BLOCKS" -gt "$MAX_UNSAFE_BLOCKS" ]; then
    echo -e "\n${RED}❌ FAIL: Too many unsafe blocks!${NC}"
    echo "  Found: $UNSAFE_BLOCKS, Maximum allowed: $MAX_UNSAFE_BLOCKS"
    FAIL=1
fi

if awk -v p="$UNSAFE_PERCENTAGE" -v m="$MAX_UNSAFE_PERCENTAGE" 'BEGIN { exit !(p > m) }'; then
    echo -e "\n${RED}❌ FAIL: Unsafe code percentage too high!${NC}"
    echo "  Found: ${UNSAFE_PERCENTAGE}%, Maximum allowed: ${MAX_UNSAFE_PERCENTAGE}%"
    FAIL=1
fi

# Check for unsafe functions without safety documentation
echo -e "\n${BLUE}Checking for undocumented unsafe functions...${NC}"
UNDOCUMENTED=$(grep -B 3 "pub unsafe fn\|pub(crate) unsafe fn\|unsafe fn" src/ -r --include="*.rs" | \
    grep -v "# Safety" | \
    grep "unsafe fn" || true)

if [ -n "$UNDOCUMENTED" ]; then
    echo -e "${YELLOW}⚠️  WARNING: Found unsafe functions without '# Safety' documentation:${NC}"
    echo "$UNDOCUMENTED" | grep "unsafe fn"
    echo -e "\n${YELLOW}Consider adding safety documentation to these functions.${NC}"
fi

if [ "$UNSAFE_BLOCKS" -lt "$MAX_UNSAFE_BLOCKS" ]; then
    echo -e "\n${GREEN}Unsafe blocks decreased to $UNSAFE_BLOCKS (limit $MAX_UNSAFE_BLOCKS).${NC}"
    echo "  Lower MAX_UNSAFE_BLOCKS in scripts/check_unsafe.sh and the limit in"
    echo "  developer_docs/UNSAFE_CODE_POLICY.md to $UNSAFE_BLOCKS."
fi

# Check for specific unsafe patterns that should be avoided
echo -e "\n${BLUE}Checking for dangerous unsafe patterns...${NC}"

# Check for transmute
TRANSMUTE_COUNT=$( (grep -r "transmute" src/ --include="*.rs" || true) | wc -l)
if [ "$TRANSMUTE_COUNT" -gt "0" ]; then
    echo -e "${YELLOW}⚠️  Found $TRANSMUTE_COUNT use(s) of std::mem::transmute${NC}"
    grep -n "transmute" src/ --include="*.rs" 2>/dev/null || true
fi

# Check for raw pointer dereference
RAW_DEREF_COUNT=$( (grep -r "\*const\|\*mut" src/ --include="*.rs" || true) | (grep -v "//" || true) | wc -l)
if [ "$RAW_DEREF_COUNT" -gt "5" ]; then
    echo -e "${YELLOW}⚠️  Found $RAW_DEREF_COUNT raw pointer type declarations${NC}"
fi

# Summary
echo -e "\n${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
if [ "$FAIL" -eq "0" ]; then
    echo -e "${GREEN}✅ Unsafe code check PASSED${NC}"
    echo -e "${GREEN}   All unsafe usage is within acceptable limits${NC}"
    exit 0
else
    echo -e "${RED}❌ Unsafe code check FAILED${NC}"
    echo -e "${RED}   Review and reduce unsafe code usage${NC}"
    exit 1
fi
