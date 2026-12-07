from __future__ import annotations

import os
import subprocess
import zipfile

import pytest

from src.webapi.ingestion import (
    REMOTE_MARKER,
    build_clone_url,
    clone_repo,
    extract_archive,
    prepare_repo,
    write_remote_marker,
)


def _make_zip(path, files: dict[str, str]):
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)


_GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


def _git(repo, *args) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, env=_GIT_ENV,
                          capture_output=True, text=True).stdout.strip()


def _repo_with_history(path):
    """A repo whose first commit holds a secret that the second commit removes."""
    path.mkdir(parents=True)
    _git(path, "init", "-q")
    (path / "settings.env").write_text("API_KEY=hunter2\n")
    _git(path, "add", ".")
    _git(path, "commit", "-qm", "add settings")
    (path / "settings.env").write_text("API_KEY=\n")
    _git(path, "commit", "-qam", "remove key")
    return path


class TestExtractArchive:
    def test_extract_zip(self, tmp_path):
        archive = tmp_path / "src.zip"
        _make_zip(archive, {"app.py": "print(1)", "sub/x.txt": "hi"})
        dest = tmp_path / "repo"
        extract_archive(str(archive), str(dest))
        assert (dest / "app.py").read_text() == "print(1)"
        assert (dest / "sub" / "x.txt").read_text() == "hi"

    def test_zip_traversal_rejected(self, tmp_path):
        archive = tmp_path / "evil.zip"
        _make_zip(archive, {"../escape.txt": "nope"})
        with pytest.raises(ValueError):
            extract_archive(str(archive), str(tmp_path / "repo"))

    def test_unsupported_type(self, tmp_path):
        bad = tmp_path / "x.rar"
        bad.write_text("nope")
        with pytest.raises(ValueError):
            extract_archive(str(bad), str(tmp_path / "repo"))

    def test_strips_single_wrapper_dir(self, tmp_path):
        # macOS Finder / GitHub tarballs nest content under one wrapper dir; it must
        # be descended so the source lands at the repo root, not one level too deep.
        archive = tmp_path / "wrapped.zip"
        _make_zip(archive, {"proj/app.py": "print(1)", "proj/sub/x.txt": "hi"})
        dest = tmp_path / "repo"
        extract_archive(str(archive), str(dest))
        assert (dest / "app.py").read_text() == "print(1)"
        assert (dest / "sub" / "x.txt").read_text() == "hi"
        assert not (dest / "proj").exists()

    def test_drops_macosx_sidecar(self, tmp_path):
        archive = tmp_path / "finder.zip"
        _make_zip(archive, {"proj/app.py": "x=1", "__MACOSX/._app.py": "junk"})
        dest = tmp_path / "repo"
        extract_archive(str(archive), str(dest))
        assert (dest / "app.py").exists()
        assert not (dest / "__MACOSX").exists()

    def test_keeps_multiple_top_level_entries(self, tmp_path):
        # More than one top-level entry => not a wrapper, keep the layout as-is.
        archive = tmp_path / "flat.zip"
        _make_zip(archive, {"a.py": "1", "b/c.py": "2"})
        dest = tmp_path / "repo"
        extract_archive(str(archive), str(dest))
        assert (dest / "a.py").exists() and (dest / "b" / "c.py").exists()


class TestCloneUrl:
    def test_token_injected(self):
        url = build_clone_url("https://gitlab.internal/group/proj.git", "glpat-secret")
        assert url == "https://oauth2:glpat-secret@gitlab.internal/group/proj.git"

    def test_token_special_characters_are_escaped(self):
        # Unescaped, '/' ends the authority and git reads the rest as host:port.
        url = build_clone_url("https://gl.example/a/b.git", "ab/c:d@e#f?g")
        assert url == "https://oauth2:ab%2Fc%3Ad%40e%23f%3Fg@gl.example/a/b.git"
        from urllib.parse import unquote, urlparse
        p = urlparse(url)
        assert (p.hostname, p.port, unquote(p.password)) == ("gl.example", None, "ab/c:d@e#f?g")

    def test_url_pasted_as_token_is_refused(self):
        with pytest.raises(ValueError, match="looks like a URL"):
            build_clone_url("https://gl.example/a/b.git", "https://gl.example/a/b.git")

    def test_preserves_port_and_path(self):
        url = build_clone_url("https://gl.example:8443/a/b.git", "tok")
        assert url == "https://oauth2:tok@gl.example:8443/a/b.git"


class TestCloneRepo:
    def test_clone_local_repo(self, tmp_path):
        # Create a real source repo to clone from (git available in CI/dev).
        origin = tmp_path / "origin"
        origin.mkdir()
        subprocess.run(["git", "init", "-q", str(origin)], check=True)
        (origin / "README.md").write_text("hello")
        subprocess.run(["git", "-C", str(origin), "add", "."], check=True)
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "-C", str(origin), "commit", "-qm", "init"],
                       check=True, env=env)
        dest = tmp_path / "clone"
        clone_repo(f"file://{origin}", str(dest))
        assert (dest / "README.md").read_text() == "hello"

    def test_clone_keeps_full_history(self, tmp_path):
        # Secrets removed in a later commit must still be findable: no shallow clone.
        origin = _repo_with_history(tmp_path / "origin")
        dest = tmp_path / "clone"
        clone_repo(f"file://{origin}", str(dest))
        assert _git(dest, "rev-parse", "--is-shallow-repository") == "false"
        assert _git(dest, "rev-list", "--count", "HEAD") == "2"
        assert "API_KEY=hunter2" in _git(dest, "log", "-p", "--all")

    def test_clone_failure_scrubs_url(self, tmp_path):
        def fake_runner(cmd, capture_output, text, env=None):
            class R:
                returncode = 1
                stderr = f"fatal: could not read {cmd[-2]}"
            return R()
        with pytest.raises(RuntimeError) as ei:
            clone_repo("https://oauth2:SECRET@gl/x.git", str(tmp_path / "d"),
                       runner=fake_runner)
        assert "SECRET" not in str(ei.value)
        assert "<clone-url>" in str(ei.value)


class TestPrepareRepo:
    def test_prepare_upload(self, tmp_path):
        archive = tmp_path / "s.zip"
        _make_zip(archive, {"main.py": "x=1"})
        repo_dir = tmp_path / "run" / "repo"
        prepare_repo(source_type="upload", repo_dir=str(repo_dir),
                     upload_path=str(archive))
        assert (repo_dir / "main.py").exists()

    def test_prepare_upload_keeps_git_history(self, tmp_path):
        # A zip of a working copy (with .git, inside a wrapper dir) keeps its history.
        origin = _repo_with_history(tmp_path / "proj")
        archive = tmp_path / "s.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            for root, _dirs, files in os.walk(origin):
                for f in files:
                    full = os.path.join(root, f)
                    zf.write(full, os.path.relpath(full, tmp_path))
        repo_dir = tmp_path / "run" / "repo"
        prepare_repo(source_type="upload", repo_dir=str(repo_dir), upload_path=str(archive))
        assert _git(repo_dir, "rev-list", "--count", "HEAD") == "2"
        assert "API_KEY=hunter2" in _git(repo_dir, "log", "-p")

    def test_upload_repository_with_nothing_uploaded(self, tmp_path):
        """No archive and no folder: a clear message, not 'not a .zip archive'."""
        from src.webapi.ingestion import upload_source_path
        assert upload_source_path(str(tmp_path), "f12423fe") is None
        with pytest.raises(ValueError, match="no uploaded source code"):
            prepare_repo(source_type="upload", repo_dir=str(tmp_path / "repo"),
                         upload_path=None)
        with pytest.raises(ValueError, match="no uploaded source code"):
            prepare_repo(source_type="upload", repo_dir=str(tmp_path / "repo"),
                         upload_path=str(tmp_path / "f12423fe"))

    def test_upload_source_path_prefers_the_archive(self, tmp_path):
        from src.webapi.ingestion import upload_source_path
        (tmp_path / "r1").mkdir()
        assert upload_source_path(str(tmp_path), "r1") == str(tmp_path / "r1")
        _make_zip(tmp_path / "r1.zip", {"a.py": "x"})
        assert upload_source_path(str(tmp_path), "r1") == str(tmp_path / "r1.zip")

    def test_marker_has_no_token(self, tmp_path):
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        write_remote_marker(str(repo_dir), "https://gitlab.internal/g/p.git")
        content = (repo_dir / REMOTE_MARKER).read_text()
        assert content.strip() == "https://gitlab.internal/g/p.git"
        assert "oauth2" not in content and "@" not in content
