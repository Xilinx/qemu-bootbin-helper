# SPDX-License-Identifier: GPL-2.0
"""
Stripe a flash image across multiple files.

Based on the flash_stripe utility from:
https://raw.githubusercontent.com/Xilinx/qemu-ug-examples/refs/heads/master/flash_stripe_utilities/flash_stripe.c

Original Copyright (c) 2013 Xilinx Inc
Written by Peter Crosthwaite <peter.crosthwaite@xilinx.com>

Python port Copyright (C) 2026, Advanced Micro Devices, Inc.

stripe8 function copied from QEMU source. GPL-2.0 License:

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
"""

import sys
import os
from typing import List


def stripe8(x: bytearray, num: int, dir: bool, be: bool) -> None:
    """
    N way (num) in place bit striper. Lay out row wise bits column wise
    (from element 0 to N-1). num is the length of x, and dir reverses the
    direction of the transform. be determines the bit endianess scheme.
    false to lay out bits LSB to MSB (little endian) and true for big endian.
    
    Best illustrated by examples:
    Each digit in the below array is a single bit (num == 3, be == false):
    
    {{ 76543210, }  ----- stripe (dir == false) -----> {{ FCheb630, }
     { hgfedcba, }                                      { GDAfc741, }
     { HGFEDCBA, }} <---- upstripe (dir == true) -----  { HEBgda52, }}
    
    Same but with be == true:
    
    {{ 76543210, }  ----- stripe (dir == false) -----> {{ 741gdaFC, }
     { hgfedcba, }                                      { 630fcHEB, }
     { HGFEDCBA, }} <---- upstripe (dir == true) -----  { 52hebGDA, }}
    
    Args:
        x: bytearray to stripe/unstripe (modified in place)
        num: length of x array
        dir: False for stripe, True for unstripe
        be: bit endianness - False for LSB to MSB (little endian), True for big endian
    """
    r = bytearray(num)
    idx = [0, 0]
    bit = [0, 7 if be else 0]
    d = 1 if dir else 0
    
    for idx[0] in range(num):
        bit[0] = 7 if be else 0
        while bit[0] != (-1 if be else 8):
            # Check if bit is set in source
            if x[idx[d]] & (1 << bit[d]):
                r[idx[1 - d]] |= (1 << bit[1 - d])
            
            idx[1] = (idx[1] + 1) % num
            if idx[1] == 0:
                bit[1] += -1 if be else 1
            
            bit[0] += -1 if be else 1
    
    # Copy result back to x
    x[:] = r


def stripe(input_file: str, output_files: List[str], be: bool = False, byte_wise: bool = False) -> bool:
    """
    Stripe a single flash image file across multiple output files.
    
    Takes one input file and distributes its data across N output files using
    bit-level striping (or byte-wise if byte_wise=True). This matches how
    parallel flash devices are accessed in hardware.
    
    Args:
        input_file: Path to input file to be striped
        output_files: List of output file paths (N-way stripe)
        be: Bit endianness - False for little endian (default), True for big endian
        byte_wise: If True, perform byte-wise striping only (no bit transformation)
        
    Returns:
        bool: True if successful, False otherwise
    """
    num = len(output_files)
    
    if num < 2:
        print(f"Error: stripe requires at least 2 output files", file=sys.stderr)
        return False
    
    # Check if input file exists
    if not os.path.exists(input_file):
        print(f"Error: Input file '{input_file}' not found", file=sys.stderr)
        return False
    
    try:
        with open(input_file, 'rb') as in_f:
            # Open all output files
            out_files = [open(out_path, 'wb') for out_path in output_files]
            
            try:
                while True:
                    # Read num bytes from input
                    buf = bytearray(in_f.read(num))
                    
                    if len(buf) == 0:
                        # End of file
                        break
                    
                    # Pad if necessary
                    if len(buf) < num:
                        print(f"Warning: input file '{input_file}' is not multiple of "
                              f"{num} bytes, padding with zeros", file=sys.stderr)
                        buf.extend(b'\x00' * (num - len(buf)))
                    
                    # Apply striping transformation unless byte-wise mode
                    if not byte_wise:
                        stripe8(buf, num, False, be)  # dir=False for stripe
                    
                    # Write one byte to each output file
                    for i, out_f in enumerate(out_files):
                        # Handle byte-wise big-endian reversal
                        if byte_wise and be:
                            idx = num - 1 - i
                        else:
                            idx = i
                        out_f.write(bytes([buf[idx]]))
                
                return True
                
            finally:
                # Close all output files
                for out_f in out_files:
                    out_f.close()
        
    except Exception as e:
        print(f"Error striping file: {e}", file=sys.stderr)
        return False


def unstripe(input_files: List[str], output_file: str, be: bool = False, byte_wise: bool = False) -> bool:
    """
    Unstripe (recombine) multiple striped flash files into a single file.
    
    Takes N striped flash files and recombines them into a single output file
    by applying bit-level unstriping (or byte-wise if byte_wise=True). This is
    the inverse operation of striping.
    
    Args:
        input_files: List of input striped file paths (N-way stripe)
        output_file: Path to output combined file
        be: Bit endianness - False for little endian (default), True for big endian
        byte_wise: If True, perform byte-wise unstriping only (no bit transformation)
        
    Returns:
        bool: True if successful, False otherwise
    """
    num = len(input_files)
    
    if num < 2:
        print(f"Error: unstripe requires at least 2 input files", file=sys.stderr)
        return False
    
    # Check if all input files exist
    for in_path in input_files:
        if not os.path.exists(in_path):
            print(f"Error: Input file '{in_path}' not found", file=sys.stderr)
            return False
    
    try:
        # Open all input files
        in_files = [open(in_path, 'rb') for in_path in input_files]
        
        try:
            with open(output_file, 'wb') as out_f:
                while True:
                    buf = bytearray(num)
                    eof_count = 0
                    
                    # Read one byte from each input file
                    for i, in_f in enumerate(in_files):
                        # Handle byte-wise big-endian reversal
                        if byte_wise and be:
                            idx = num - 1 - i
                        else:
                            idx = i
                        
                        byte_data = in_f.read(1)
                        
                        if len(byte_data) == 0:
                            eof_count += 1
                            if i == 0:
                                # First file ended, we're done
                                break
                            else:
                                # Later file ended, warn and pad
                                print(f"Warning: input file '{input_files[i]}' ended early, "
                                      f"padding with zeros", file=sys.stderr)
                                buf[idx] = 0
                        else:
                            buf[idx] = byte_data[0]
                    
                    # Check if all files ended
                    if eof_count == num or (eof_count > 0 and in_files[0].tell() == os.path.getsize(input_files[0])):
                        break
                    
                    # Apply unstriping transformation unless byte-wise mode
                    if not byte_wise:
                        stripe8(buf, num, True, be)  # dir=True for unstripe
                    
                    # Write unstriped bytes to output
                    out_f.write(buf)
                
                return True
                
        finally:
            # Close all input files
            for in_f in in_files:
                in_f.close()
        
    except Exception as e:
        print(f"Error unstriping files: {e}", file=sys.stderr)
        return False

