import signal
import sys

from .cli import main


def _terminate(signum, _frame):
    """End like Ctrl-C does: running tools are stopped and scratch folders removed. The default action leaves both."""
    sys.exit(128 + signum)


signal.signal(signal.SIGTERM, _terminate)
raise SystemExit(main())
