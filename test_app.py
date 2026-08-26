from pathlib import Path
import tempfile


def test_full_scoring_flow(monkeypatch):
    db_path = Path(tempfile.mktemp(suffix=".db"))
    monkeypatch.setenv("CTF_DATABASE", str(db_path))
    monkeypatch.setenv("CTF_ORGANIZER_KEY", "organizer-test-key")
    import app as ctf
    ctf.DB_PATH = db_path
    ctf.init_db()
    client = ctf.app.test_client()
    response = client.post("/register", data={"username": "first_player", "password": "password123"}, follow_redirects=True)
    assert response.status_code == 200
    login_response = client.post("/login", data={"username": "first_player", "password": "password123"})
    assert login_response.status_code == 302 and login_response.location.endswith("/dashboard")
    dashboard_response = client.get("/dashboard", follow_redirects=True)
    assert dashboard_response.status_code == 200 and dashboard_response.request.path == "/dashboard/2"
    assert client.get("/dashboard/1").status_code == 200
    assert ctf.FLAG_IDOR.encode() in client.get("/dashboard/1").data
    assert b"secrets/" in client.get("/files/").data
    assert ctf.FLAG_DIRLIST.encode() in client.get("/files/secrets/flag.txt").data
    with ctf.app.app_context():
        assert ctf.get_db().execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 0
    payload = '<img src=x onerror="alert(flag)">'
    assert client.post("/notes", data={"content": payload}).status_code == 302
    notes_page = client.get("/dashboard/2")
    assert payload.encode() in notes_page.data
    assert b"var flag =" in notes_page.data
    assert ctf.FLAG_XSS.encode() in notes_page.data
    assert b"alert(flag)" in notes_page.data
    with ctf.app.app_context():
        note_id = ctf.get_db().execute("SELECT id FROM notes ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert client.post(f"/notes/{note_id}/delete").status_code == 302
    assert b"No notes yet." in client.get("/dashboard/2").data
    with ctf.app.app_context():
        assert ctf.get_db().execute("SELECT COUNT(*) FROM solves").fetchone()[0] == 0
    assert client.post("/submit", data={"flag": ctf.FLAG_IDOR}).status_code == 302
    assert client.post("/submit", data={"flag": ctf.FLAG_DIRLIST}).status_code == 302
    assert client.post("/submit", data={"flag": ctf.FLAG_XSS}).status_code == 302
    board = client.get("/leaderboard")
    assert b"first_player" in board.data and b"300" in board.data
    assert b"First solve (Nepal time)" in board.data
    assert b"Profile Pivot time" in board.data and b"Quiet Directories time" in board.data
    assert b"Shared Scribbles time" in board.data
    assert board.data.count(b"FIRST BLOOD") == 1
    assert b"202" in board.data
    assert client.post("/control", data={"organizer_key": "organizer-test-key"}).status_code == 302
    control = client.get("/control")
    assert control.status_code == 200
    assert b"account_created" in control.data and b"solve" in control.data
    organizer_dashboard = client.get("/dashboard/1")
    assert organizer_dashboard.status_code == 200
    assert ctf.FLAG_IDOR.encode() in organizer_dashboard.data
    with ctf.app.app_context():
        first_blood_count = ctf.get_db().execute("SELECT COUNT(*) FROM first_bloods").fetchone()[0]
    assert first_blood_count == 3
