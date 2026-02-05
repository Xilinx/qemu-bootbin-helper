#!/usr/bin/env python3
#
# Stripe a flash image across multiple files.
#
# Based on the flash_stripe utility from:
# https://raw.githubusercontent.com/Xilinx/qemu-ug-examples/refs/heads/master/flash_stripe_utilities/flash_stripe.c
#
# Original Copyright (c) 2013 Xilinx Inc
# Written by Peter Crosthwaite <peter.crosthwaite@xilinx.com>
#
# Python port Copyright (C) 2026, Advanced Micro Devices, Inc.
#
# SPDX-License-Identifier: GPL-2.0

"""
Command-line utility for striping/unstriping flash images.

Based on the flash_stripe utility from Xilinx/QEMU.
"""

import sys
import argparse
from flash_stripe import stripe, unstripe


def main():
    parser = argparse.ArgumentParser(
        description='Stripe or unstripe flash images across multiple files',
        epilog='Based on flash_stripe utility from Xilinx/QEMU'
    )
    parser.add_argument('--unstripe', action='store_true',
                        help='Unstripe mode (combine multiple files into one)')
    parser.add_argument('--be', action='store_true',
                        help='Use big-endian bit ordering')
    parser.add_argument('--byte-wise', action='store_true',
                        help='Byte-wise mode (no bit-level transformation)')
    parser.add_argument('files', nargs='+',
                        help='Files to process (first is input/output, rest are output/input)')
    
    args = parser.parse_args()
    
    if len(args.files) < 2:
        parser.error('At least 2 files are required')
    
    if args.unstripe:
        # First N-1 files are inputs, last is output
        result = unstripe(args.files[:-1], args.files[-1], args.be, args.byte_wise)
    else:
        # First file is input, rest are outputs
        result = stripe(args.files[0], args.files[1:], args.be, args.byte_wise)
    
    sys.exit(0 if result else 1)


if __name__ == '__main__':
    main()
