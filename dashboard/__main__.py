"""python -m dashboard  ->  http://127.0.0.1:8765  (read-only situation room)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from contracts.config import load_config  # noqa: E402
from dashboard.server import HOST, PORT, make_server  # noqa: E402


def main() -> None:
    cfg = load_config()
    server = make_server(Path(cfg["db_path"]), cfg, PORT)
    print(f"Situation room: http://{HOST}:{PORT}  (read-only, reads {cfg['db_path']}; Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
