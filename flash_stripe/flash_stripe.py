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
from typing import List, Optional, Callable

# Define SEEK_HOLE and SEEK_DATA constants (Linux/Unix sparse file support)
try:
    SEEK_HOLE = os.SEEK_HOLE  # type: ignore
    SEEK_DATA = os.SEEK_DATA  # type: ignore
except AttributeError:
    # Fallback for systems without SEEK_HOLE/SEEK_DATA support
    SEEK_HOLE = 4
    SEEK_DATA = 3


def is_hole(data: bytes) -> bool:
    """Check if data is all zeros (a hole in a sparse file)."""
    return all(b == 0 for b in data)


def find_next_data_or_hole(fd: int, offset: int, whence: int) -> Optional[int]:
    """Find next data or hole using lseek. Returns None on error or EOF."""
    try:
        result = os.lseek(fd, offset, whence)
        return result
    except (OSError, ValueError):
        return None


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


def stripe(input_file: str, output_files: List[str], be: bool = False, byte_wise: bool = False,
           status_callback: Optional[Callable[[int], None]] = None, sparse: bool = True) -> bool:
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
        status_callback: Optional callback function called with current offset
        sparse: If True, create sparse output files (skip writing zero-filled regions)
        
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
        # Calculate chunk size as multiple of num (4KB or nearest multiple)
        chunk_size = ((4096 + num - 1) // num) * num
        
        with open(input_file, 'rb') as in_f:
            # Open all output files
            out_files = [open(out_path, 'wb') for out_path in output_files]
            
            try:
                offset = 0
                padded_warning = False
                file_size = os.path.getsize(input_file)
                in_fd = in_f.fileno()
                
                # Use SEEK_HOLE/SEEK_DATA for efficient sparse file handling if enabled
                if sparse:
                    try:
                        while offset < file_size:
                            # Find next data region
                            data_start = find_next_data_or_hole(in_fd, offset, SEEK_DATA)
                            if data_start is None or data_start >= file_size:
                                # Rest of file is a hole
                                hole_size = file_size - offset
                                bytes_per_output = hole_size // num  # Floor division - each N bytes -> 1 byte per output
                                for out_f in out_files:
                                    out_f.seek(bytes_per_output, 1)
                                offset = file_size
                                if status_callback:
                                    status_callback(offset)
                                break
                            
                            # Skip to data start if there's a hole
                            if data_start > offset:
                                hole_size = data_start - offset
                                bytes_per_output = hole_size // num  # Floor division - each N bytes -> 1 byte per output
                                for out_f in out_files:
                                    out_f.seek(bytes_per_output, 1)
                                offset = data_start
                                in_f.seek(offset)
                            
                            # Find end of data region (start of next hole)
                            data_end = find_next_data_or_hole(in_fd, offset, SEEK_HOLE)
                            if data_end is None:
                                data_end = file_size
                            
                            # Process the data region
                            in_f.seek(offset)
                            while offset < data_end:
                                bytes_to_read = min(chunk_size, data_end - offset)
                                chunk_data = in_f.read(bytes_to_read)
                                
                                if len(chunk_data) == 0:
                                    break
                                
                                # Process chunk in num-byte segments
                                for segment_start in range(0, len(chunk_data), num):
                                    buf = bytearray(chunk_data[segment_start:segment_start + num])
                                    
                                    if len(buf) == 0:
                                        break
                                    
                                    # Pad if necessary
                                    if len(buf) < num:
                                        if not padded_warning:
                                            print(f"Warning: input file '{input_file}' is not multiple of "
                                                  f"{num} bytes, padding with zeros", file=sys.stderr)
                                            padded_warning = True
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
                                
                                offset += len(chunk_data)
                                
                                # Call status callback if provided
                                if status_callback:
                                    status_callback(offset)
                    except (OSError, AttributeError):
                        # SEEK_HOLE/SEEK_DATA not supported, fall back to regular processing
                        in_f.seek(0)
                        offset = 0
                        sparse = False
                
                # Fallback: regular processing without SEEK_HOLE/SEEK_DATA
                if not sparse or offset == 0:
                    while True:
                        # Read chunk from input
                        chunk_data = in_f.read(chunk_size)
                        
                        if len(chunk_data) == 0:
                            # End of file
                            break
                        
                        # Fast path for sparse files: check if entire chunk is zeros
                        if sparse and is_hole(chunk_data):
                            # Skip processing - seek forward in all output files
                            bytes_per_output = len(chunk_data) // num  # Floor division - each N bytes -> 1 byte per output
                            for out_f in out_files:
                                out_f.seek(bytes_per_output, 1)
                            offset += len(chunk_data)
                            if status_callback:
                                status_callback(offset)
                            continue
                        
                        # Process chunk in num-byte segments
                        for segment_start in range(0, len(chunk_data), num):
                            buf = bytearray(chunk_data[segment_start:segment_start + num])
                            
                            if len(buf) == 0:
                                break
                            
                            # Pad if necessary
                            if len(buf) < num:
                                if not padded_warning:
                                    print(f"Warning: input file '{input_file}' is not multiple of "
                                          f"{num} bytes, padding with zeros", file=sys.stderr)
                                    padded_warning = True
                                buf.extend(b'\x00' * (num - len(buf)))
                            
                            # Apply striping transformation unless byte-wise mode
                            if not byte_wise:
                                stripe8(buf, num, False, be)  # dir=False for stripe
                            
                            # Check if this segment is a hole (all zeros) for sparse file support
                            if sparse and is_hole(buf):
                                # Seek forward instead of writing zeros
                                for out_f in out_files:
                                    out_f.seek(1, 1)  # Seek 1 byte forward from current position
                            else:
                                # Write one byte to each output file
                                for i, out_f in enumerate(out_files):
                                    # Handle byte-wise big-endian reversal
                                    if byte_wise and be:
                                        idx = num - 1 - i
                                    else:
                                        idx = i
                                    out_f.write(bytes([buf[idx]]))
                        
                        offset += len(chunk_data)
                        
                        # Call status callback if provided
                        if status_callback:
                            status_callback(offset)
                
                return True
                
            finally:
                # Ensure output files have correct size even if they end in a sparse hole
                # Calculate expected size for each output file (ceiling division for padding)
                expected_size = (file_size + num - 1) // num
                for i, out_f in enumerate(out_files):
                    out_f.flush()
                    # Always truncate to ensure file is extended to correct size
                    # (seeking past EOF doesn't extend the file on Unix)
                    out_f.truncate(expected_size)
                    out_f.close()
        
    except Exception as e:
        print(f"Error striping file: {e}", file=sys.stderr)
        return False


def unstripe(input_files: List[str], output_file: str, be: bool = False, byte_wise: bool = False,
             status_callback: Optional[Callable[[int], None]] = None, sparse: bool = True) -> bool:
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
        status_callback: Optional callback function called with current offset
        sparse: If True, create sparse output file (skip writing zero-filled regions)
        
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
        # Calculate chunk size (4KB)
        chunk_size = 4096
        
        # Get file sizes upfront (needed for truncate at the end)
        file_sizes = [os.path.getsize(in_path) for in_path in input_files]
        max_size = max(file_sizes)
        
        # Open all input files
        in_files = [open(in_path, 'rb') for in_path in input_files]
        
        try:
            with open(output_file, 'wb') as out_f:
                offset = 0
                in_fds = [f.fileno() for f in in_files]
                
                # Use SEEK_HOLE/SEEK_DATA for efficient sparse file handling if enabled
                if sparse:
                    try:
                        while offset < max_size:
                            # Find next data region across all input files
                            data_starts = []
                            for i, fd in enumerate(in_fds):
                                if offset < file_sizes[i]:
                                    data_start = find_next_data_or_hole(fd, offset, SEEK_DATA)
                                    if data_start is not None and data_start < file_sizes[i]:
                                        data_starts.append(data_start)
                                    else:
                                        data_starts.append(file_sizes[i])
                                else:
                                    data_starts.append(file_sizes[i])
                            
                            # Use the minimum data start (earliest data across all files)
                            next_data = min(data_starts) if data_starts else max_size
                            
                            if next_data >= max_size:
                                # Rest is all holes
                                hole_size = max_size - offset
                                out_f.seek(hole_size * num, 1)
                                offset = max_size
                                if status_callback:
                                    status_callback(offset)
                                break
                            
                            # Skip hole region if present
                            if next_data > offset:
                                hole_size = next_data - offset
                                out_f.seek(hole_size * num, 1)
                                offset = next_data
                                for f in in_files:
                                    f.seek(offset)
                            
                            # Find end of data region (start of next hole across all files)
                            data_ends = []
                            for i, fd in enumerate(in_fds):
                                if offset < file_sizes[i]:
                                    data_end = find_next_data_or_hole(fd, offset, SEEK_HOLE)
                                    if data_end is not None:
                                        data_ends.append(data_end)
                                    else:
                                        data_ends.append(file_sizes[i])
                                else:
                                    data_ends.append(offset)
                            
                            # Use the minimum data end (earliest hole across all files)
                            next_hole = min(data_ends) if data_ends else max_size
                            
                            # Process the data region
                            for f in in_files:
                                f.seek(offset)
                            
                            while offset < next_hole:
                                bytes_to_read = min(chunk_size, next_hole - offset)
                                
                                # Read from all input files
                                chunks = []
                                for f in in_files:
                                    chunk = f.read(bytes_to_read)
                                    chunks.append(chunk)
                                
                                min_chunk_len = min(len(chunk) for chunk in chunks)
                                if min_chunk_len == 0:
                                    break
                                
                                # Process each num-byte segment
                                for byte_idx in range(min_chunk_len):
                                    buf = bytearray(num)
                                    
                                    for i in range(num):
                                        if byte_wise and be:
                                            idx = num - 1 - i
                                        else:
                                            idx = i
                                        
                                        if byte_idx < len(chunks[i]):
                                            buf[idx] = chunks[i][byte_idx]
                                        else:
                                            buf[idx] = 0
                                    
                                    # Apply unstriping transformation unless byte-wise mode
                                    if not byte_wise:
                                        stripe8(buf, num, True, be)
                                    
                                    out_f.write(buf)
                                
                                offset += min_chunk_len
                                
                                if status_callback:
                                    status_callback(offset)
                    except (OSError, AttributeError):
                        # SEEK_HOLE/SEEK_DATA not supported, fall back
                        for f in in_files:
                            f.seek(0)
                        offset = 0
                        sparse = False
                
                # Fallback: regular processing without SEEK_HOLE/SEEK_DATA
                if not sparse or offset == 0:
                    while True:
                        # Read chunk_size bytes from each input file
                        chunks = []
                        eof_flags = []
                        
                        for i, in_f in enumerate(in_files):
                            chunk = in_f.read(chunk_size)
                            chunks.append(chunk)
                            eof_flags.append(len(chunk) == 0)
                        
                        # Check if first file ended
                        if eof_flags[0]:
                            break
                        
                        # Determine the minimum chunk size read
                        min_chunk_len = min(len(chunk) for chunk in chunks)
                        
                        if min_chunk_len == 0:
                            break
                        
                        # Fast path for sparse files: check if all chunks are entirely zeros
                        if sparse and all(is_hole(chunk[:min_chunk_len]) for chunk in chunks):
                            # Skip processing - seek forward in output file
                            bytes_to_skip = min_chunk_len * num
                            out_f.seek(bytes_to_skip, 1)
                            offset += min_chunk_len
                            if status_callback:
                                status_callback(offset)
                            continue
                        
                        # Process each num-byte segment within the chunks
                        for byte_idx in range(min_chunk_len):
                            buf = bytearray(num)
                            
                            # Read one byte from each chunk
                            for i in range(num):
                                # Handle byte-wise big-endian reversal
                                if byte_wise and be:
                                    idx = num - 1 - i
                                else:
                                    idx = i
                                
                                if byte_idx < len(chunks[i]):
                                    buf[idx] = chunks[i][byte_idx]
                                else:
                                    # File ended early, warn and pad
                                    if byte_idx == 0:  # Only warn once per chunk
                                        print(f"Warning: input file '{input_files[i]}' ended early, "
                                              f"padding with zeros", file=sys.stderr)
                                    buf[idx] = 0
                            
                            # Apply unstriping transformation unless byte-wise mode
                            if not byte_wise:
                                stripe8(buf, num, True, be)  # dir=True for unstripe
                            
                            # Check if this is a hole (all zeros) for sparse file support
                            if sparse and is_hole(buf):
                                # Seek forward instead of writing zeros
                                out_f.seek(num, 1)  # Seek num bytes forward from current position
                            else:
                                # Write unstriped bytes to output
                                out_f.write(buf)
                        
                        offset += min_chunk_len
                        
                        # Call status callback if provided
                        if status_callback:
                            status_callback(offset)
                
                return True
                
        finally:
            # Close all input files
            for in_f in in_files:
                in_f.close()
            
            # Ensure output file has correct size even if it ends in a sparse hole
            try:
                with open(output_file, 'r+b') as out_f:
                    expected_size = max_size * num
                    # Always truncate to ensure file is extended to correct size
                    # (seeking past EOF doesn't extend the file on Unix)
                    out_f.truncate(expected_size)
            except Exception:
                pass  # If we can't truncate, file size may be wrong but data is correct
        
    except Exception as e:
        print(f"Error unstriping files: {e}", file=sys.stderr)
        return False

