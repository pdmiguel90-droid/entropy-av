#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Nautilus script — place in ~/.local/share/nautilus/scripts/
for arg in "$@"; do
    entropy-av --scan-file "$arg"
done
