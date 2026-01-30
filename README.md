# AMD Boot Image Loader

A Python package for loading and processing AMD boot images.

## Installation

```bash
pip install amd-boot-image-loader
```

Or install in development mode:

```bash
pip install -e .
```

## Usage

```python
from amd_boot_image_loader import BootImageLoader

# Create a loader instance
loader = BootImageLoader("path/to/boot/image.bin")

# Load the boot image
image_data = loader.load()

# Parse the boot image
info = loader.parse()
print(f"Image size: {info['size']} bytes")
```

## Development

Install development dependencies:

```bash
pip install -e ".[dev]"
```

Run tests:

```bash
pytest
```

## License

MIT License
