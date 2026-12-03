"""Register, sign in, sign out -- through the rendered UI, on the shared credential path.

The point of these tests is that the SECOND surface does not get its own opinion. Password
verification, timing equalisation, throttling and the audit trail all live in
`requestauth.authenticate`, which the console API calls too, so what is asserted here is that the
Flask routes DELEGATE to it and carry its answer correctly -- not that Flask has a login
implementation of its own.

The cookie is the one deliberate divergence from the API. `gui_auth` refuses a cookie for sessions
because a cookie rides along on cross-site requests; a browser navigating between pages has nowhere
else to put a token, so this surface signs a cookie instead, HttpOnly and SameSite=Strict, and
checks a CSRF nonce on every form post. Those two properties are tested here rather than assumed.
"""

import re

import pytest

flask = pytest.importorskip("flask")

from weirvern.admin import flask_app, requestauth  # noqa: E402
from weirvern.admin import users as users_mod  # noqa: E402

# ── a context with a real store and a real session registry ───────────────────────────────────

class _FakeK8s:
    """The minimal client a UserStore persists through."""

    def __init__(self):
        self.data: dict = {}
        self.exists = False

    def read(self):
        if not self.exists:
            from weirvern.admin.cluster_config import NotFoundError

            raise NotFoundError("weirvern-users does not exist")
        return dict(self.data)

    def create(self, data):
        self.data = dict(data)
        self.exists = True

    def patch_data(self, data):
        self.data = dict(data)
        self.exists = True


def _ctx(*, with_store=True, accounts_note="", connect_factory=None):
    note = accounts_note
    factory = connect_factory or (lambda settings: None)

    class _Auth:
        enabled = False

        def check(self, presented, client=""):
            return False

    class _Ctx:
        settings = None
        backend = None
        config_client = None
        connect_factory = staticmethod(factory)
        throttle = users_mod.LoginThrottle()
        sessions = users_mod.SessionRegistry()
        auth = _Auth()
        accounts_note = note

        def __init__(self):
            self.user_store = None

    ctx = _Ctx()
    if with_store:
        store = users_mod.UserStore(_FakeK8s())
        store.load()
        ctx.user_store = store
    return ctx


def _app(ctx, secret="test-secret-not-a-deployment-key"):
    app = flask_app.create_app(ctx, secret_key=secret)
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    return app


def _csrf(client, path="/register"):
    """Read the nonce out of the rendered form, the way a browser would."""
    body = client.get(path).data.decode("utf-8", "replace")
    m = re.search(r'name="csrf" value="([^"]+)"', body)
    assert m, f"no CSRF nonce in the form at {path}: {body[:300]}"
    return m.group(1)


def _active_auth_tab(body: str) -> str:
    """The href of the tab the page marks as current, or an empty string."""
    m = re.search(
        r'<a\b(?=[^>]*aria-current="page")(?=[^>]*href="([^"]+)")[^>]*>',
        body,
    )
    return m.group(1) if m else ""


# ── the rendered pages exist and are forms, not string assembly ──────────────────────────────

def test_the_console_gate_renders_a_real_sign_in_form():
    ctx = _ctx(with_store=False)
    body = _app(ctx).test_client().get("/").data.decode()

    assert 'id="gate-form"' in body
    assert 'id="gate-user"' in body and 'id="gate-pass"' in body
    assert "Sign in" in body


def test_both_auth_pages_offer_the_two_modes_and_mark_the_current_one():
    ctx = _ctx()
    client = _app(ctx).test_client()

    gate = client.get("/").data.decode()
    assert 'href="/register"' in gate
    assert _active_auth_tab(gate) == "/"

    register = client.get("/register").data.decode()
    assert 'href="/"' in register
    assert 'href="/register"' in register
    assert _active_auth_tab(register) == "/register"


def test_both_auth_pages_opt_into_the_same_cross_document_swap():
    """The gate and /register are separate documents, so a tab click is a navigation. Without an
    opt-in on BOTH sides and the same view-transition name on each shared box, the browser makes
    no transition and one side silently falls back to a page load. A name present on only one
    side is a no-op, not an error, so assert the shared set against both sheets."""
    ctx = _ctx()
    client = _app(ctx).test_client()

    gate = client.get("/").data.decode()
    register = client.get("/register").data.decode()
    css = client.get("/style.css").data.decode()
    js = client.get("/app.js").data.decode()

    assert "@view-transition { navigation: auto; }" in css
    assert "@view-transition { navigation: auto; }" in register
    assert "@view-transition { navigation: none; }" in css
    assert "@view-transition { navigation: none; }" in register

    shared = (
        "auth-header", "auth-panel", "auth-lockup", "auth-switch",
        "auth-heading", "auth-lede", "auth-card", "auth-submit", "demo-banner",
    )
    for name in shared:
        rule = f"view-transition-name: {name}"
        assert rule in css, f"/style.css has no {name} name"
        assert rule in register, f"/register has no {name} name"

    # The hidden operator-token card sits in the same panel; naming it too would give the gate
    # two auth-card elements, and a duplicate name silently drops that box from the transition.
    assert "#auth-gate .auth-panel > .card:not(#gate-token-block)" in css

    assert 'history.scrollRestoration = "manual"' in js
    assert 'history.scrollRestoration = "manual"' in register
    assert "autofocus" not in register, "the username field pulls the new page down mid-swap"
    assert "autofocus" not in gate


def test_the_first_paint_in_an_anonymous_tab_is_the_full_gate():
    """The dashboard markup is already in index.html and /api/session is a round trip. A tab with
    no stored session must paint the gate during that round trip, not the Health tab, or a
    cross-document transition snapshots the dashboard for the whole morph. The switch must carry
    both modes from that frame too: can_register is a placeholder false until the answer, and
    narrowing on it is the one-mode flash on the return from /register. The prepaint class is
    overridden by .hidden unless showGate spends it, so pin both halves."""
    ctx = _ctx()
    client = _app(ctx).test_client()
    gate = client.get("/").data.decode()
    css = client.get("/style.css").data.decode()
    js = client.get("/app.js").data.decode()

    assert 'document.documentElement.classList.add("gate-first")' in gate
    assert 'sessionStorage.getItem("weirvern-session")' in gate
    assert "html.gate-first #auth-gate" in css
    assert 'document.documentElement.classList.remove("gate-first")' in js
    assert 'const SESSION_KEY = "weirvern-session";' in js, (
        "the prepaint guard and SESSION_KEY have drifted apart"
    )

    note = ("Sign in to view this dashboard, or create an account. "
            "An administrator approves new accounts.")
    assert " ".join(note.split()) in " ".join(gate.split())
    assert note in js, "the prepaint note and GATE_NOTE_OPEN have drifted apart"
    assert 'class="auth-tab hidden" id="gate-register"' not in gate, (
        "the create mode is added after paint instead of being carried by the markup"
    )
    assert "if (register && AUTH.loaded)" in js
    assert "loaded: true" in js


def test_the_only_sign_in_screen_is_the_console_gate():
    ctx = _ctx(with_store=False, accounts_note="accounts already exist")
    client = _app(ctx).test_client()

    login = client.get("/login")
    assert login.status_code == 302
    assert login.headers["Location"] == "/"

    gate = client.get("/").data.decode()
    assert "accounts already exist" not in gate
    assert 'id="gate-form"' in gate


def test_the_rendered_register_page_carries_the_demo_banner_into_the_console(monkeypatch):
    """A seeded deployment says so on the rendered pages too, and the tab remembers it so the
    console's banner does not vanish for one /api/demo read on the way back from /register."""
    from contextlib import contextmanager

    from weirvern.admin import payloads

    class _Client:
        pass

    @contextmanager
    def _factory(settings):
        yield _Client()

    ctx = _ctx(connect_factory=_factory)
    monkeypatch.setattr(payloads, "demo", lambda client: {
        "available": True,
        "demo": {"enabled": True, "hosts": 36},
    })

    client = _app(ctx).test_client()
    body = client.get("/register").data.decode()
    gate = client.get("/").data.decode()
    js = client.get("/app.js").data.decode()

    assert "DEMO DATA" in body
    assert "36 hosts" in body
    assert 'sessionStorage.setItem("weirvern-demo", "on")' in body
    assert 'sessionStorage.setItem("weirvern-demo-text"' in body
    assert 'sessionStorage.getItem("weirvern-demo")' in gate
    assert 'sessionStorage.getItem("weirvern-demo-text")' in gate
    assert "banner.hidden = false" in gate
    assert 'sessionStorage.setItem("weirvern-demo-text", text.textContent)' in js
    assert "banner.hidden = true" in js, "a cleared seed cannot take the banner back"


def test_register_is_open_on_a_FIRST_RUN_and_says_which_role_it_grants():
    """A self-service register form that accepted a role would be a privilege-escalation hole, so
    the page must state the role it gives rather than offer a choice."""
    ctx = _ctx()                       # a real store with no accounts yet
    body = _app(ctx).test_client().get("/register").data.decode()

    assert 'name="password2"' in body
    assert "viewer" in body.lower(), "the page does not say which role registration grants"
    assert 'name="role"' not in body, "the form offers a role selector -- that is an escalation hole"


def test_register_stays_open_once_an_account_exists_and_creates_a_PENDING_account():
    """Registration is no longer a first-run door: it stays open and an admin approves the account."""
    ctx = _ctx()
    assert ctx.user_store is not None
    ctx.user_store.create_user("sam", users_mod.ROLE_ADMIN, "a long enough password")
    client = _app(ctx).test_client()

    page = client.get("/register")
    assert page.status_code == 200
    assert b"administrator must approve" in page.data

    nonce = _csrf(client, "/register")
    posted = client.post("/register", data={
        "username": "newbie", "password": "a long enough password2",
        "password2": "a long enough password2", "csrf": nonce,
    })
    assert posted.status_code == 302
    assert posted.headers["Location"].endswith("/register")
    page = client.get(posted.headers["Location"])
    assert page.status_code == 200
    assert b"Your account was created" in page.data
    again = client.get("/register")
    assert b"Your account was created" not in again.data, "the notice survived a reload"
    record = ctx.user_store.find("newbie")
    assert record is not None
    assert record.approved is False, "self-registration created an account that can sign in"


def test_register_is_CLOSED_when_the_store_is_unreadable():
    """An unreadable store is not an empty one; registration must fail closed."""
    class _Broken:
        exists = None

        def has_users(self):
            return False

    ctx = _ctx()
    ctx.user_store = _Broken()

    got = _app(ctx).test_client().get("/register")

    assert got.status_code == 403
    assert b"self-registration is closed" in got.data
    assert b'href="/register"' not in got.data, (
        "the create mode stayed visible after self-registration closed"
    )


def test_an_oversized_body_is_refused_before_it_is_read():
    """Werkzeug must reject it, not the view after get_data() buffered it."""
    got = _app(_ctx()).test_client().post(
        "/login", data=b"x" * (70 * 1024), content_type="application/json")

    assert got.status_code == 413
    assert b"64 KiB" in got.data


# ── the flow ────────────────────────────────────────────────────────────────────────────────

def test_register_then_approve_then_sign_in_then_sign_out():
    ctx = _ctx()
    assert ctx.user_store is not None
    app = _app(ctx)
    client = app.test_client()

    nonce = _csrf(client, "/register")
    got = client.post("/register", data={
        "username": "sam", "password": "a long enough password",
        "password2": "a long enough password", "csrf": nonce,
    }, follow_redirects=True)
    assert got.status_code == 200, got.data[:300]
    assert got.request.path == "/register"
    assert b"Your account was created" in got.data
    assert client.get("/home").status_code == 302, "a pending account was signed in"

    # the account landed in the SHARED store, pending
    record = ctx.user_store.find("sam")
    assert record is not None and record.approved is False

    # the console sign-in endpoint refuses the right password while the account is pending
    refused = client.post("/api/login", json={
        "username": "sam", "password": "a long enough password",
    })
    assert refused.status_code == 401
    assert b"waiting for an administrator" in refused.data

    # an admin approves it; the console sign-in now returns a session and sets the cookie
    ctx.user_store.set_approved("sam", True)
    ok = client.post("/api/login", json={
        "username": "sam", "password": "a long enough password",
    })
    assert ok.status_code == 200, ok.data[:300]
    assert ok.get_json().get("session"), "the console sign-in returned no session"

    home = client.get("/home")
    assert home.status_code == 200
    assert b"sam" in home.data

    # sign out revokes the registry token and clears the cookie
    body = home.data.decode()
    logout_nonce = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
    out = client.post("/logout", data={"csrf": logout_nonce})
    assert out.status_code == 302
    assert client.get("/home").status_code == 302, "the session survived a sign out"


def test_the_cookie_session_also_authenticates_the_api():
    """One carrier, read and write alike: the rendered form's cookie must not read as anonymous."""
    ctx = _ctx()
    assert ctx.user_store is not None
    client = _app(ctx).test_client()

    nonce = _csrf(client, "/register")
    client.post("/register", data={
        "username": "sam", "password": "a long enough password",
        "password2": "a long enough password", "csrf": nonce,
    })
    ctx.user_store.set_approved("sam", True)
    signed_in = client.post("/api/login", json={
        "username": "sam", "password": "a long enough password",
    })
    assert signed_in.status_code == 200, signed_in.data[:300]
    assert signed_in.get_json().get("session")

    got = client.get("/api/session")

    assert got.status_code == 200
    body = got.get_json()
    assert body["authenticated"] is True
    assert body["username"] == "sam"


def test_cross_origin_api_writes_are_refused():
    got = _app(_ctx()).test_client().post(
        "/api/login", json={}, headers={"Origin": "http://evil.example"})
    assert got.status_code == 403
    assert b"cross-origin" in got.data


def test_form_encoded_api_writes_are_refused():
    got = _app(_ctx()).test_client().post(
        "/api/login", data={"username": "sam"},
        content_type="application/x-www-form-urlencoded")
    assert got.status_code == 415
    assert b"application/json" in got.data


def test_a_wrong_password_is_refused_without_saying_which_half_was_wrong():
    ctx = _ctx()
    ctx.user_store.create_user("sam", users_mod.ROLE_VIEWER, "a long enough password")
    client = _app(ctx).test_client()

    nonce = _csrf(client)
    got = client.post("/login", data={"username": "sam", "password": "wrong", "csrf": nonce})

    assert got.status_code == 401
    body = got.data.decode()
    assert "username or password is not correct" in body
    # neither half may be named specifically
    assert "no such user" not in body.lower()
    assert "wrong password" not in body.lower()


def test_an_unknown_username_gets_the_SAME_sentence():
    ctx = _ctx()
    ctx.user_store.create_user("sam", users_mod.ROLE_VIEWER, "a long enough password")
    client = _app(ctx).test_client()

    nonce = _csrf(client)
    got = client.post("/login", data={"username": "nobody", "password": "wrong", "csrf": nonce})

    assert got.status_code == 401
    assert "username or password is not correct" in got.data.decode()


def test_the_cookie_is_httponly_and_samesite_strict():
    """The one divergence from the header-only API, and the reason it is acceptable."""
    app = _app(_ctx())
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Strict"


def test_a_form_post_without_the_nonce_is_refused():
    ctx = _ctx()
    ctx.user_store.create_user("sam", users_mod.ROLE_VIEWER, "a long enough password")
    client = _app(ctx).test_client()

    got = client.post("/login", data={"username": "sam", "password": "a long enough password"})

    assert got.status_code == 400
    assert b"did not come from this page" in got.data


def test_a_form_post_with_a_WRONG_nonce_is_refused():
    ctx = _ctx()
    ctx.user_store.create_user("sam", users_mod.ROLE_VIEWER, "a long enough password")
    client = _app(ctx).test_client()

    client.get("/register")           # mint a real nonce in the cookie
    got = client.post("/login", data={"username": "sam", "password": "a long enough password",
                                      "csrf": "not-the-nonce"})

    assert got.status_code == 400


# ── the rendered UI refuses to sign cookies without a key ───────────────────────────────────

def test_without_a_signing_key_the_rendered_pages_refuse():
    """A hardcoded default key would sign every deployment's cookies with a public string. Refusing
    is the honest failure; the console sign-in still works because it authenticates by session."""
    ctx = _ctx(with_store=False)
    app = flask_app.create_app(ctx, secret_key="")
    app.config.update(TESTING=True)

    got = app.test_client().get("/register")

    assert got.status_code == 503
    assert b"rendered UI is disabled" in got.data
    assert b"no signing key" in got.data


# ── the shared path, not a second implementation ────────────────────────────────────────────

def test_the_rendered_login_DELEGATES_to_the_shared_credential_check(monkeypatch):
    """If Flask grew its own login, this replaces the shared function and the route must notice."""
    ctx = _ctx()
    called = {}

    def fake_authenticate(context, username, password, *, addr=""):
        called.update(username=username, addr=addr)
        return None, "", "the username or password is not correct"

    monkeypatch.setattr(requestauth, "authenticate", fake_authenticate, raising=True)
    client = _app(ctx).test_client()

    nonce = _csrf(client)
    got = client.post("/login", data={"username": "sam", "password": "x", "csrf": nonce})

    assert got.status_code == 401
    assert called.get("username") == "sam", (
        "the route did not call requestauth.authenticate, so this surface has its own login"
    )
    assert b"autofocus" not in got.data, "the fallback login page steals focus on load"
