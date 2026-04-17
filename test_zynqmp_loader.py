#!/usr/bin/env python3
# Copyright (C) 2026, Advanced Micro Devices, Inc.  All rights reserved.
# Portions of this file consist of AI-generated content.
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
    
    parser.add_argument(
        '-o', '--output-dir',
        type=str,
        default='.',
        help='Output directory for extracted files. Default: current directory'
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
    
    # Create output directory if it doesn't exist
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"Loading boot image from: {args.filename}")
    if offset > 0:
        print(f"Using offset: {hex(offset)} ({offset} bytes)")
    
    try:
        # Create loader instance and use context manager
        with ZynqmpBootImageLoader(file_path, offset) as loader:
            # Parse the image
            loader.parse()
            
            # Call debug function
            loader.debug()

            # Count total partitions across all images
            total_partitions = sum(len(partition_headers) for _, partition_headers in loader.image)
            print(f"\nExtracting {total_partitions} partition(s) from {len(loader.image)} image(s)...")
            
            for img_idx in range(len(loader.image)):
                image_header, partition_headers = loader.image[img_idx]
                for part_idx, partition_header in enumerate(partition_headers):
                    # Generate filename for this partition
                    if part_idx == 0:
                        filename = image_header.image_name
                    else:
                        # Insert partition index before file extension if present
                        if '.' in image_header.image_name:
                            name, ext = image_header.image_name.rsplit('.', 1)
                            filename = f"{name}.{part_idx}.{ext}"
                        else:
                            filename = f"{image_header.image_name}.{part_idx}"
                    
                    output_path = output_dir / filename
                    print(f"  Extracting partition {img_idx}.{part_idx}: {output_path}")
                    loader.extract(img_idx, part_idx, str(output_path))
                    # Combine 64-bit load address
                    load_addr = (partition_header.destination_load_address_hi << 32) | partition_header.destination_load_address_lo
                    print(f"qemu load argument: -device loader,file={output_path},addr=0x{load_addr:016x},force-raw=on")
        
        return 0
        
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
