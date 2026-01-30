# Copyright (C) 2026 Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT

"""Custom exceptions for the AMD boot image loader."""


class BootImageError(Exception):
    """Base exception for boot image related errors."""
    pass


class InvalidBootImageError(BootImageError):
    """Raised when a boot image is invalid or corrupted."""
    pass


class UnsupportedFormatError(BootImageError):
    """Raised when a boot image format is not supported."""
    pass
