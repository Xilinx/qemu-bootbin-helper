# Copyright (C) 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT

"""Boot image loader module.

This module is intended to enable basic level of read-only boot image handling.

Reference: https://docs.amd.com/r/en-US/ug1283-bootgen-user-guide
"""

from typing import Optional, BinaryIO
from pathlib import Path
from abc import ABC, abstractmethod
import struct


class BootHeader(ABC):
    """Abstract base class for boot image headers."""
    
    # Magic and identification values
    WIDTH_DETECTION = 0xAA995566
    HEADER_ID_WORD = 0x584C4E58  # "XLNX" in little-endian
    
    def __init__(self) -> None:
        """Initialize the boot header."""
        self.width_detection_word: Optional[bytes] = None
        self.header_signature: Optional[bytes] = None


class ImageHeaderTable(ABC):
    """Abstract base class for image header tables."""
    
    def __init__(self) -> None:
        """Initialize the image header table."""
        pass


class ImageHeader(ABC):
    """Abstract base class for image headers."""
    
    def __init__(self) -> None:
        """Initialize the image header."""
        pass


class PartitionHeader(ABC):
    """Abstract base class for partition headers."""
    
    def __init__(self) -> None:
        """Initialize the partition header."""
        pass


class Partition(ABC):
    """Abstract base class for partitions."""
    
    def __init__(self) -> None:
        """Initialize the partition."""
        pass


class BootImageLoader(ABC):
    """Abstract base class for loading and processing AMD boot images."""

    def __init__(self, image_path: Optional[Path] = None, image_path_offset: int = 0) -> None:
        """Initialize the boot image loader.
        
        Args:
            image_path: Path to the boot image file.
            image_path_offset: Offset within the image file to start reading from.  
        """
        self.image_fd = None
        self.image_path = image_path
        self.image_path_offset = image_path_offset

    def open(self, image_path: Optional[Path] = None, image_path_offset: int = 0) -> None:
        """Open a boot image from file for processing.
        
        Args:
            image_path: Path to the boot image file. If not provided,
                       uses the path from initialization.
            image_path_offset: Offset within the image file to start reading from. If not provided,
                               uses the offset from initialization.
        
        Raises:
            FileNotFoundError: If the image file doesn't exist.
            ValueError: If no image path is provided.
        """
        path = image_path or self.image_path
        if path is None:
            raise ValueError("No image path provided")
        
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Boot image not found: {path}")
        
        self.image_fd = open(path, 'rb')
        self.image_path = path
        self.image_path_offset = image_path_offset

        if not self.verify_magic():
            raise ValueError("Invalid boot image: magic bytes do not match %s" % self.boot_header.header_signature.hex())
        
    @abstractmethod
    def parse(self) -> None:
        """Parse the boot image."""
        pass

    def close(self) -> None:
        """Close the opened boot image file."""
        if self.image_fd:
            self.image_fd.close()
            self.image_fd = None
            self.boot_header.header_signature = None
            self.boot_header.width_detection_word = None

    def __enter__(self):
        """Enter the context manager, opening the boot image.
        
        Returns:
            self: The loader instance with the image opened.
        """
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Exit the context manager, closing the boot image.
        
        Args:
            exc_type: Exception type if an exception was raised.
            exc_val: Exception value if an exception was raised.
            exc_tb: Exception traceback if an exception was raised.
        
        Returns:
            False: Always propagate exceptions.
        """
        self.close()
        return False

    def _safe_seek(self, offset: int, bytes_to_read: int = 0) -> bool:
        """Safely seek to an offset, checking bounds.
        
        Args:
            offset: Absolute offset to seek to.
            bytes_to_read: Number of bytes that will be read after seeking.
        
        Returns:
            True if seek is safe, False otherwise.
        
        Raises:
            IOError: If seek would go past end of file.
        """
        # Get file size
        current_pos = self.image_fd.tell()
        self.image_fd.seek(0, 2)  # Seek to end
        file_size = self.image_fd.tell()
        self.image_fd.seek(current_pos)  # Restore position
        
        # Check bounds
        if offset < 0:
            raise IOError(f"Invalid seek offset: {offset} (negative)")
        if offset > file_size:
            raise IOError(f"Seek offset {offset} exceeds file size {file_size}")
        if bytes_to_read > 0 and (offset + bytes_to_read) > file_size:
            raise IOError(f"Read at offset {offset} for {bytes_to_read} bytes would exceed file size {file_size}")
        
        self.image_fd.seek(offset)
        return True

    @abstractmethod
    def verify_magic(self) -> bool:
        """Verify the magic bytes at the specified offset.
        
        Checks for "XLNX" (0x584c4e58 in little endian) at the given offset.
        
        Returns:
            True if the magic bytes are correct, False otherwise.
        """
        pass

    def _verify_magic_at_offset(self, offset: int) -> bool:
        """Verify the magic bytes at the specified offset.
        
        Helper method for subclasses to use in their verify_magic() implementation.
        Checks for "XLNX" (0x584c4e58 in little endian) at the given offset.
        
        Args:
            offset: Byte offset to read the magic bytes from.
        
        Returns:
            True if the magic bytes are correct, False otherwise.
        
        Raises:
            RuntimeError: If no image data is loaded.
            ValueError: If image data is too small.
        """
        if not self.image_fd:
            raise RuntimeError("No image data loaded. Call open() first.")
        
        self.image_fd.seek(self.image_path_offset + offset)
        raw_data = self.image_fd.read(4)
        
        if len(raw_data) < 4:
            raise ValueError("Image data too small to contain magic bytes.")
        
        self.boot_header.header_signature = struct.unpack('>I', raw_data)[0].to_bytes(4, 'little')
        
        # Verify it matches "XLNX" (0x58, 0x4C, 0x4E, 0x58) in little-endian
        expected_magic = b'XLNX'
        
        return self.boot_header.header_signature == expected_magic
    
    @abstractmethod
    def detect_width(self) -> bool:
        """Detect the bus width of the boot image.
        
        Returns:
            True if the width detection is successful, False otherwise.
        """
        pass

    def _detect_width_at_offset(self, offset: int) -> bool:
        """Detect single or double stacked flash.
        
        Helper method for subclasses to use in their detect_width() implementation.
        
        Args:
            offset: Byte offset to read the width information from.
        
        Returns:
            True if the width is single (the bytes match), False otherwise.
        
        Raises:
            RuntimeError: If no image data is loaded.
            ValueError: If image data is too small.
        """
        if not self.image_fd:
            raise RuntimeError("No image data loaded. Call open() first.")
        
        self.image_fd.seek(self.image_path_offset + offset)
        raw_data = self.image_fd.read(4)
        
        if len(raw_data) < 4:
            raise ValueError("Image data too small to contain width information.")
        
        self.boot_header.width_detection_word = struct.unpack('>I', raw_data)[0].to_bytes(4, 'little')
        
        # Unpack as little-endian 32-bit integer
        width_value = bytes.fromhex('aa995566')
        
        return self.boot_header.width_detection_word == width_value 
    
    @abstractmethod
    def debug(self) -> None:
        """Output debug information about the loaded boot image."""
        pass

    @abstractmethod
    def extract(self, partition: int, filename: Optional[str] = None) -> bool:
        """Extract a partition from the boot image and write it to a file.
        
        Args:
            partition: The partition index to extract.
            filename: Optional filename to write the extracted partition to.
                     If not provided, uses the partition's filename.
        
        Returns:
            True if the extraction was successful, False otherwise.
        
        Raises:
            RuntimeError: If no image data is loaded.
            IndexError: If the partition index is out of range.
        """
        pass
