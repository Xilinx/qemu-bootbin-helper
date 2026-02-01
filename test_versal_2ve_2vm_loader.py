#!/usr/bin/env python3
# Copyright (C) 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT

"""Test program for Versal2VE2VMBootImageLoader."""

import sys
import argparse
from pathlib import Path
from amd_boot_image_loader.versal_2ve_2vm import Versal2VE2VMBootImageLoader


def main():
    """Main test program entry point."""
    parser = argparse.ArgumentParser(
        description='Test program for Versal2VE2VMBootImageLoader',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s boot.pdi
  %(prog)s boot.pdi 0x1000
  %(prog)s boot.pdi --offset 4096
        """
    )
    
    parser.add_argument(
        'filename',
        type=str,
        help='Path to the boot image file (PDI)'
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
    
    print(f"Loading Versal Gen 2 (VE/VM) boot image (PDI) from: {args.filename}")
    if offset > 0:
        print(f"Using offset: {hex(offset)} ({offset} bytes)")
    
    try:
        # Create loader instance and use context manager
        with Versal2VE2VMBootImageLoader(file_path, offset) as loader:
            # Parse the image
            loader.parse()
            
            # Call debug function
            loader.debug()

            # Extract boot header
            bh_filename = file_path.stem + "_bh.bin"
            loader.dump_boot_header(bh_filename)
            print(f"\nExtracted boot header: {bh_filename}")
            print(f"qemu load argument: -device loader,file={bh_filename},addr=0xf201e000,force-raw=on")

            # Extract Hash Block 0 if present
            hb0_filename = "HashBlock0.bin"
            if loader.dump_hash_block_0(hb0_filename):
                print(f"Extracted hash block 0: {hb0_filename}")
                print(f"qemu load argument: -device loader,file={hb0_filename},addr=0xf201ecc0,force-raw=on")

            # Count total partitions across all images
            total_partitions = sum(len(partition_headers) for _, partition_headers in loader.image)
            print(f"\nExtracting {total_partitions} partition(s) from {len(loader.image)} image(s)...")
            
            for img_idx in range(len(loader.image)):
                image_header, partition_headers = loader.image[img_idx]
                for part_idx, partition_header in enumerate(partition_headers):
                    # Generate filename for this partition
                    if image_header.image_name == 'pmc_subsys' and part_idx == 0:
                        # Use plm.bin for the PLM partition
                        filename = "plm.bin"
                    elif part_idx == 0:
                        filename = image_header.image_name
                    else:
                        # Insert partition index before file extension if present
                        if '.' in image_header.image_name:
                            name, ext = image_header.image_name.rsplit('.', 1)
                            filename = f"{name}.{part_idx}.{ext}"
                        else:
                            filename = f"{image_header.image_name}.{part_idx}"
                    
                    # Get partition type for informational purposes
                    partition_type = partition_header.get_partition_type().name
                    
                    print(f"  Extracting partition {img_idx}.{part_idx}: {filename} (Type: {partition_type})")
                    loader.extract(img_idx, part_idx, filename)
                    
                    # If this is the pmc_subsys (PLM) partition, also extract the PMC CDO
                    # The PMC CDO is embedded after the PLM data in the boot image
                    if image_header.image_name == 'pmc_subsys' and part_idx == 0:
                        try:
                            loader.dump_pmc_cdo("pmc_cdo.bin")
                            print(f"  Extracted PMC CDO: pmc_cdo.bin")
                            pmc_cdo_load_addr = loader.boot_header.pmc_data_load_address
                            print(f"qemu load argument: -device loader,file=pmc_cdo.bin,addr=0x{pmc_cdo_load_addr:08x},force-raw=on")
                        except ValueError as e:
                            print(f"  (No PMC CDO data available: {e})")
                    
                    # Combine 64-bit load address
                    load_addr = partition_header.get_destination_load_address()
                    
                    # Only print QEMU load argument for partitions with valid load addresses
                    # CFI and CDO partitions typically have 0xFFFFFFFF as load address
                    if load_addr != 0xFFFFFFFFFFFFFFFF and load_addr != 0xFFFFFFFF:
                        print(f"qemu load argument: -device loader,file={filename},addr=0x{load_addr:016x},force-raw=on")
                    else:
                        print(f"  (Configuration data - no QEMU load address)")
        
        return 0
        
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
