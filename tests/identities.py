"""Only the isolated suite supplies accounts, fixture permissions and an in-process gateway."""

from secrets import token_bytes, token_urlsafe

from flask.testing import FlaskClient

from research_console import access, create_app


USERS = {
    "demo": "00000000-0000-4000-8000-000000000001",
    "second": "00000000-0000-4000-8000-000000000002",
}
EAST = "10000000-0000-4000-8000-000000000001"
WEST = "10000000-0000-4000-8000-000000000002"
ORIGIN = "https://console.invalid:8100"


def workspace(account="demo", installation=EAST):
    return access.workspace_for(installation, USERS[account])


class Authority:
    def __init__(self, installation):
        self.installation = installation
        self.now = 0
        self.online = True
        self.sessions = {}
        self.scopes = {user: access.Scope(frozenset({"irs", "cfor"}), 1)
                       for user in USERS.values()}

    def login(self, account="demo", role="User"):
        actor = access.Login(USERS[account], access.APP_ID, role, token_urlsafe(32))
        self.sessions[actor] = self.now + 60
        return actor

    def revoke(self, actor):
        del self.sessions[actor]

    def set_grants(self, grants, account="demo"):
        user = USERS[account]
        self.scopes[user] = access.Scope(frozenset(grants), self.scopes[user].generation + 1)

    def check(self, installation, actor):
        if not self.online:
            raise OSError("fixture identity service offline")
        if installation == self.installation and self.sessions.get(actor, 0) > self.now:
            return self.scopes[actor.user_id]
        return None


class Browser(FlaskClient):
    """Model a trusted server injecting the checked login outside HTTP headers."""

    def __init__(self, *args, account="demo", role="User", **kwargs):
        super().__init__(*args, **kwargs)
        self.authority = self.application.extensions["test_authority"]
        if account is not None:
            self.sign_in(account, role)

    def sign_in(self, account="demo", role="User"):
        self.actor = self.authority.login(account, role)
        self.environ_base[access.LOGIN_KEY] = self.actor

    @property
    def grants(self):
        return self.authority.scopes[self.actor.user_id].sources


def fixture_app(*, installation=EAST, mount="/", authority=None, key=None, directory=None, reader=None):
    authority = authority or Authority(installation)
    protection = access.Protection(installation, ORIGIN, mount, key or token_bytes(32), authority.check)
    app = create_app(protection=protection, directory=directory, reader=reader)
    app.config.update(TESTING=True, SERVER_NAME=ORIGIN.removeprefix("https://"),
                      PREFERRED_URL_SCHEME="https")
    app.extensions["test_authority"] = authority
    app.test_client_class = Browser
    return app


def browser(account="demo"):
    return fixture_app().test_client(account=account)
