"""Write the OpenAPI document: `python -m dectovar.openapi_dump > openapi.json`."""

import json
import sys

from dectovar.main import app

if __name__ == "__main__":
    json.dump(app.openapi(), sys.stdout, indent=2, sort_keys=False)
    sys.stdout.write("\n")
