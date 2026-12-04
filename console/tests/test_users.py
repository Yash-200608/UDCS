from __future__ import annotations

import re

import udcs_console.admin_api as admin_api

ROW = re.compile(r'action="/users/([0-9a-f-]{36})/name"')
PASSWORD = "a-long-enough-password"


def _post(browser, path, **data):
    page = browser.get("/users")
    return browser.post(path, data={"csrf": browser.csrf_from(page), **data})


def _create(browser, username="newbie", **over):
    data = {
        "username": username,
        "display_name": "New Bie",
        "role": "student",
        "password": PASSWORD,
        **over,
    }
    return _post(browser, "/users", **data)


def _row(browser, username):
    for row in browser.get("/users").text.split("<tr>")[1:]:
        if f"<td>{username}</td>" in row:
            return row
    raise AssertionError(username)


def _id_of(browser, username):
    return ROW.search(_row(browser, username)).group(1)


def test_users_list_renders(browser):
    browser.signin("root")
    page = browser.get("/users")
    assert page.status_code == 200
    for name in ("ada", "sam", "root"):
        assert f"<td>{name}</td>" in page.text
    assert 'type="password"' in page.text


def test_user_create_never_echoes_password(browser):
    browser.signin("root")
    created = _create(browser)
    assert created.status_code == 303
    page = browser.get(created.headers["location"])
    assert "User created." in page.text
    assert "<td>newbie</td>" in page.text
    assert all(PASSWORD not in r.text for r in browser.responses)
    assert "<td>student</td>" in _row(browser, "newbie")


def test_user_create_refusals_are_verbatim_and_keep_the_form(browser):
    browser.signin("root")
    dup = _create(browser, username="ada", password="secret-value-123456")
    assert dup.status_code == 409
    assert "username already exists" in dup.text
    assert 'value="ada"' in dup.text
    assert "secret-value-123456" not in dup.text
    short = _create(browser, username="tiny", password="x")
    assert short.status_code == 422
    assert "Password must be 12" in short.text
    assert "HTTP 422" not in short.text
    assert "<td>tiny</td>" not in browser.get("/users").text


def test_role_change_and_rename(browser):
    browser.signin("root")
    _create(browser)
    uid = _id_of(browser, "newbie")
    done = _post(browser, f"/users/{uid}/role", role="researcher")
    assert done.status_code == 303
    assert "Role changed." in browser.get(done.headers["location"]).text
    assert "<td>researcher</td>" in _row(browser, "newbie")
    renamed = _post(browser, f"/users/{uid}/name", display_name="Nova <i>Bie</i>")
    assert renamed.status_code == 303
    assert "<td>Nova &lt;i&gt;Bie&lt;/i&gt;</td>" in _row(browser, "newbie")
    bad = _post(browser, f"/users/{uid}/role", role="wizard")
    assert bad.status_code == 422
    assert "HTTP 422" in bad.text


def test_deactivate_needs_the_typed_username(browser, monkeypatch):
    browser.signin("root")
    _create(browser)
    uid = _id_of(browser, "newbie")

    def forbidden(*args, **kwargs):
        raise AssertionError("the controller must not be called on a mismatch")

    with monkeypatch.context() as m:
        m.setattr(admin_api, "patch", forbidden)
        for typed in ("", "newb", "NEWBIE", "newbie "):
            refused = _post(browser, f"/users/{uid}/deactivate", confirm=typed)
            assert refused.status_code == 422
            assert "Not deactivated" in refused.text
    assert "<td>active</td>" in _row(browser, "newbie")

    done = _post(browser, f"/users/{uid}/deactivate", confirm="newbie")
    assert done.status_code == 303
    assert "User deactivated" in browser.get(done.headers["location"]).text
    row = _row(browser, "newbie")
    assert "<td>deactivated</td>" in row
    assert f"/users/{uid}/activate" in row
    assert _post(browser, f"/users/{uid}/activate").status_code == 303
    assert "<td>active</td>" in _row(browser, "newbie")


def test_controller_refusal_for_own_account_is_shown_verbatim(browser):
    browser.signin("root")
    me = _id_of(browser, "root")
    refused = _post(browser, f"/users/{me}/deactivate", confirm="root")
    assert refused.status_code == 409
    assert "you cannot remove your own admin access" in refused.text
    unknown = _post(browser, "/users/00000000-0000-0000-0000-000000000000/deactivate")
    assert unknown.status_code == 404


def test_user_create_422_never_renders_the_submitted_values(browser):
    browser.signin("root")
    short = _create(browser, username="tiny", password="short-pw")
    assert short.status_code == 422
    assert "short-pw" not in short.text
    assert "Password must be 12" in short.text
    assert 'value="tiny"' in short.text  # the non-secret fields are kept
    bad_role = _create(browser, username="tiny2", role="wizard")
    assert bad_role.status_code == 422
    assert "a-long-enough-password" not in bad_role.text
    assert "wizard" not in bad_role.text.split("<h2>Create a user</h2>")[0]


def test_user_ids_are_checked_before_the_controller(browser, monkeypatch):
    browser.signin("root")
    page = browser.get("/users")

    def boom(*args, **kwargs):
        raise AssertionError("the controller must not be called")

    monkeypatch.setattr(admin_api, "patch", boom)
    response = browser.post(
        "/users/abc%3Fx=1/role", data={"csrf": browser.csrf_from(page), "role": "admin"}
    )
    assert response.status_code == 404
