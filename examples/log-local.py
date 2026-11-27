from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
from qtrace_logger import QTraceLogger

logger = QTraceLogger("local-example", service="demo")
logger.info("Local request completed", {"duration_ms": 42})
logger.warning("Example review event", {"component": "declared-service"})
print(logger.to_ndjson(), end="")
