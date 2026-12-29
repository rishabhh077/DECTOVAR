"""Start the API with one worker: `python -m dectovar.serve` (HOST and PORT from the environment)."""

import uvicorn

from dectovar.core.config import get_settings

if __name__ == "__main__":
    s = get_settings()
    # One worker by design: engine windows and the WebSocket hub live in this process.
    uvicorn.run("dectovar.main:app", host=s.host, port=s.port, workers=1, proxy_headers=False, log_level="info")
