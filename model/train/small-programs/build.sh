#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds small programs with MinGW, for 32 and 64 bits, and packs some of them. build.ps1 does the
# same with the compilers on GitHub's Windows machine.
#
#     sudo apt-get install g++-mingw-w64 upx-ucl
#     model/train/small-programs/build.sh small-programs
set -eu
here=$(dirname "$(realpath "$0")")
mkdir -p "$1"
out=$(realpath "$1")
cd "$(mktemp -d)"

# Two collections of small programs that many people learn from. These are exact versions, so
# nobody can slip something else in.
get() {
    git init --quiet "$2"
    git -C "$2" fetch --quiet --depth 1 "https://github.com/TheAlgorithms/$2" "$1"
    git -C "$2" checkout --quiet FETCH_HEAD
}
get e5dad3fa8def3726ec850ca66a7f51521f8ad393 C
get d60c9974d30efb0cfad0175487227e03be8c403e C-Plus-Plus

ways=("" "-g" "-O2" "-O2 -s" "-static" "-static -Os -s")
libraries=(-lwinhttp -lws2_32 -lbcrypt -lcomctl32 -lcomdlg32 -lopengl32 -lgdi32 -luser32 -ladvapi32)

compile() {
    local processor=$1 way=$2 source=$3 compiler=g++ ending=exe
    local options=(-std=c++20)
    if [[ $source == *.c ]]; then compiler=gcc options=(); fi
    if grep -q wWinMain "$source"; then options+=(-municode); fi
    if grep -q WinMain "$source"; then options+=(-mwindows); fi
    if grep -q dllexport "$source"; then options+=(-shared) ending=dll; fi
    local name
    name=$(basename "$source")
    # Some of the programs in the collections aren't for Windows.
    # shellcheck disable=SC2086 # there can be more than one word in this
    if ! "$processor-w64-mingw32-$compiler" "$source" "${options[@]}" ${ways[$way]} \
        "${libraries[@]}" -o "$out/mingw-$processor-$way-${name%.*}.$ending" 2>/dev/null; then
        return 0
    fi
    # Whoever wants a small program often packs it too.
    if [[ ${ways[$way]} == *-s ]]; then
        upx --quiet -o "$out/upx-$processor-$way-${name%.*}.$ending" \
            "$out/mingw-$processor-$way-${name%.*}.$ending" >/dev/null || true
    fi
}

# As many at the same time as there are processors
start() {
    while (($(jobs -rp | wc -l) >= $(nproc))); do wait -n; done
    "$@" &
}

for source in "$here"/*.cpp "$here"/*.c; do
    for processor in i686 x86_64; do
        for way in "${!ways[@]}"; do start compile "$processor" "$way" "$source"; done
    done
done
number=0
while read -r source; do
    processor=x86_64
    if ((number / ${#ways[@]} % 3 == 0)); then processor=i686; fi
    start compile "$processor" $((number % ${#ways[@]})) "$source"
    number=$((number + 1))
done < <(find C C-Plus-Plus -name '*.c' -o -name '*.cpp' | sort)
wait
echo "Built $(find "$out" -type f | wc -l) programs"
