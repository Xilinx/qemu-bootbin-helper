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
from pathlib import Path
from amd_boot_image_loader import ZynqBootImageLoader

# Create a loader instance and parse the image
boot_image = Path("path/to/boot.bin")
with ZynqBootImageLoader(boot_image, image_path_offset=0) as loader:
	loader.parse()
	loader.debug()

	# Extract the first partition of the first image
	loader.extract(image_index=0, partition_index=0, filename="partition0.bin")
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
