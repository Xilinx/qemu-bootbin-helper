# Copyright (C) 2026, Advanced Micro Devices, Inc.  All rights reserved.
# Portions of this file consist of AI-generated content.
# SPDX-License-Identifier: MIT

"""AMD (XLNX) Boot Image Loader package.

This package provides functionality for loading and processing AMD FPGA boot images.
"""

__version__ = "0.1.0"
__author__ = "Advanced Micro Devices, Inc."

from .loader import BootImageLoader
from .zynq import ZynqBootImageLoader
from .zynqmp import ZynqmpBootImageLoader
from .versal import VersalBootImageLoader
from .versalnet import VersalNetBootImageLoader
from .versal_2ve_2vm import Versal2VE2VMBootImageLoader

__all__ = [
    "BootImageLoader",
    "ZynqBootImageLoader",
    "ZynqmpBootImageLoader",
    "VersalBootImageLoader",
    "VersalNetBootImageLoader",
    "Versal2VE2VMBootImageLoader",
]
