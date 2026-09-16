# Scanner Engine Documentation

## Overview
All scanners implement the `BaseScanner` abstract class (`backend/scanners/base.py`) and return normalized `ScannerOutput` objects.

## Registering Custom Scanners
```python
from backend.scanners.base import BaseScanner, ScannerOutput
from backend.scanners.registry import scanner_registry

class MyCustomScanner(BaseScanner):
    name = "my_scanner"
    description = "Custom security scanner"

    async def scan(self, target: str, options: dict = None) -> ScannerOutput:
        # Implementation logic
        pass

scanner_registry.register(MyCustomScanner)
```
