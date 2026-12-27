"""Research Console account service. Load in its own restricted process."""
from contextlib import closing
import os

from . import create_app, manager_cleanup, manager_directory
from .apps import CONSOLE, ROUTES, check_pair
from .store import Problem, Store


def application(store=None, *, origin=None):
    """Preserve existing encrypted storage, grants, challenge and session formats."""
    store = store or Store.configured()
    app = create_app(store, origin)
    ports = app.config["APP_PORTS"]
    if not ports or ROUTES[CONSOLE] not in ports or CONSOLE not in app.config["RECHECK_HASHES"]:
        raise Problem("Configure the Console origin, scoped ports and dedicated directory credential.")
    with closing(store.open()) as db:
        db.execute("PRAGMA query_only=ON")
        for row in db.execute("SELECT id,path FROM apps"):
            check_pair(row["id"], row["path"])
    app.config["CONSOLE_HOME"] = True
    manager_directory.install(app, store)
    clear = os.environ.get("RC_CLEAR_NATIVE_COOKIES", "0")
    if clear not in ("0", "1"):
        raise Problem("Unexpected cookie cleanup policy.")
    return manager_cleanup.install(app, enabled=clear == "1")
