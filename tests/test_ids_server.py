from ids_server import IDSDatabase, IDSEngine, MAX_ATTEMPTS

def test_block_after_threshold(tmp_path):
    db_path = tmp_path / "test.db"
    db = IDSDatabase(str(db_path))
    eng = IDSEngine(db)

    ip = "10.0.0.9"
    user = "x"

    for _ in range(MAX_ATTEMPTS):
        r = eng.record_login_attempt(ip, user, success=False)

    assert r["status"] == "blocked"
    assert eng.is_blocked(ip) is True

def test_success_does_not_block(tmp_path):
    db_path = tmp_path / "test.db"
    db = IDSDatabase(str(db_path))
    eng = IDSEngine(db)

    r = eng.record_login_attempt("10.0.0.1", "ok", success=True)
    assert r["status"] == "ok"
    assert eng.is_blocked("10.0.0.1") is False
