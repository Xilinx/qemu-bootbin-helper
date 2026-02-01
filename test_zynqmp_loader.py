#!/usr/bin/env python3
# Copyright (C) 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT

"""Test program for ZynqmpBootImageLoader."""

import sys
import argparse
from pathlib import Path
from amd_boot_image_loader.zynqmp import ZynqmpBootImageLoader


def main():
    """Main test program entry point."""
    parser = argparse.ArgumentParser(
        description='Test program for ZynqmpBootImageLoader',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s boot.bin
  %(prog)s boot.bin 0x1000
  %(prog)s boot.bin --offset 4096
        """
    )
    
    parser.add_argument(
        'filename',
        type=str,
        help='Path to the boot image file'
    )
    
    parser.add_argument(
        'offset',
        nargs='?',
        default='0',
        help='Optional offset within the file (decimal or hex with 0x prefix). Default: 0'
    )
    
    args = parser.parse_args()
    
    # Parse offset (support both decimal and hex)
    try:
        offset = int(args.offset, 0)  # 0 base allows both decimal and hex
    except ValueError:
        print(f"Error: Invalid offset value '{args.offset}'", file=sys.stderr)
        return 1
    
    # Check if file exists
    file_path = Path(args.filename)
    if not file_path.exists():
        print(f"Error: File not found: {args.filename}", file=sys.stderr)
        return 1
    
    print(f"Loading boot image from: {args.filename}")
    if offset > 0:
        print(f"Using offset: {hex(offset)} ({offset} bytes)")
    
    try:
        # Create loader instance
        loader = ZynqmpBootImageLoader(file_path, offset)
        
        # Open and parse the image
        loader.open()
        loader.parse()
        
        # Call debug function
        loader.debug()

        # Extract each partition to the local directory
        print(f"\nExtracting {len(loader.image)} partition(s)...")
        for idx in range(len(loader.image)):
            image_header, partition_header = loader.image[idx]
            print(f"  Extracting partition {idx}: {image_header.image_name}")
            loader.extract(idx)
            # Combine 64-bit load address
            load_addr = (partition_header.destination_load_address_hi << 32) | partition_header.destination_load_address_lo
            print(f"qemu load argument: -device loader,file={image_header.image_name},addr=0x{load_addr:016X},force-raw=on")
        
        # Close the file
        loader.close()
        
        return 0
        
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
