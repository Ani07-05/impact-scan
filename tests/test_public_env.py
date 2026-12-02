from impact_scan.public_env import classify, scan_bundle, scan_repo

KEY = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"


def test_classify_flags_vendor_and_generic_secrets_but_not_public_by_design():
    assert classify("NEXT_PUBLIC_DEEPGRAM_API_KEY")[0] == "HIGH"
    assert classify("PUBLIC_INTERNAL_TOKEN")[0] == "MEDIUM"
    assert classify("VITE_SUPABASE_ANON_KEY") is None
    assert classify("NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY") is None
    assert classify("NEXT_PUBLIC_API_URL") is None


def test_repo_scan_finds_env_file_and_code_reference_and_collects_value(tmp_path):
    (tmp_path / ".env").write_text(f"NEXT_PUBLIC_DEEPGRAM_API_KEY={KEY}\nNEXT_PUBLIC_API_URL=https://x.io\n")
    (tmp_path / "app.tsx").write_text("const k = process.env.NEXT_PUBLIC_DEEPGRAM_API_KEY;\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("process.env.NEXT_PUBLIC_OPENAI_KEY")
    found, values = scan_repo(tmp_path)
    assert {(e.path, e.name) for e in found} == {(".env", "NEXT_PUBLIC_DEEPGRAM_API_KEY"), ("app.tsx", "NEXT_PUBLIC_DEEPGRAM_API_KEY")}
    assert values == {"NEXT_PUBLIC_DEEPGRAM_API_KEY": {KEY}}


def test_placeholder_value_downgrades_generic_but_not_vendor(tmp_path):
    (tmp_path / ".env.example").write_text("NEXT_PUBLIC_SESSION_SECRET=your_secret_here\nNEXT_PUBLIC_OPENAI_API_KEY=changeme\n")
    found, values = scan_repo(tmp_path)
    sev = {e.name: e.severity for e in found}
    assert sev == {"NEXT_PUBLIC_SESSION_SECRET": "LOW", "NEXT_PUBLIC_OPENAI_API_KEY": "HIGH"}
    assert values == {}


def test_bundle_scan_finds_leaked_value_known_formats_and_service_role_jwt(tmp_path):
    import base64, json

    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

    jwt = f"{b64({'alg': 'HS256'})}.{b64({'role': 'service_role'})}.signaturesignature"
    anon = f"{b64({'alg': 'HS256'})}.{b64({'role': 'anon'})}.signaturesignature"
    (tmp_path / "chunk.js").write_text(f'x="{KEY}";y="AKIAABCDEFGHIJKLMNOP";z="{jwt}";w="{anon}"')
    found = scan_bundle(tmp_path, {"NEXT_PUBLIC_DEEPGRAM_API_KEY": {KEY}})
    names = {e.name for e in found}
    assert names == {"NEXT_PUBLIC_DEEPGRAM_API_KEY", "AWS access key id", "Supabase service_role JWT"}
    assert all(e.severity == "CRITICAL" for e in found)
