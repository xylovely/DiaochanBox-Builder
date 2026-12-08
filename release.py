"""Build from the authenticated request and send artifacts directly to a private release."""

import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


class BuildError(RuntimeError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(path, token, *, method="GET", body=None, asset=None):
    if not token:
        raise BuildError("A required repository credential is missing")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "User-Agent": "DiaochanBox-Builder", "X-GitHub-Api-Version": "2022-11-28"}
    host = "api.github.com"
    data = None
    if asset:
        host = "uploads.github.com"
        headers.update({"Content-Type": "application/octet-stream", "Content-Length": str(asset.stat().st_size)})
        data = asset.open("rb")
    elif body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    try:
        message = Request(f"https://{host}{path}", data=data, headers=headers, method=method)
        with build_opener(NoRedirect).open(message, timeout=120) as response:
            return json.load(response) if response.status != 204 else None
    except HTTPError as error:
        if method == "GET" and error.code == 404:
            return None
        raise BuildError(f"GitHub {method} request returned HTTP {error.code}") from None
    finally:
        if asset:
            data.close()


def checked_run(label, args, cwd, *, env=None):
    # The runner belongs to a public repository. Keep source output on this runner.
    with (TEMP / "private-build.log").open("ab") as output:
        result = subprocess.run(args, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT)
    if result.returncode:
        if label == "Package installer and generate updater manifests" or label.startswith("Verify GitHub in-app update"):
            report_encrypted_build_error()
        raise BuildError(f"{label} failed with exit code {result.returncode}")
    print(f"{label} completed", flush=True)


def report_encrypted_build_error():
    key = os.environ.get("BUILD_DIAGNOSTICS_KEY", "")
    if not re.fullmatch(r"[a-fA-F0-9]{64}", key):
        return
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    log = TEMP / "private-build.log"
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 8192))
        tail = stream.read()
    nonce = os.urandom(12)
    sealed = AESGCM(bytes.fromhex(key)).encrypt(nonce, tail, b"diaochanbox-packaging")
    print("Encrypted build diagnostic: " + base64.b64encode(nonce + sealed).decode(), flush=True)


def verify_source(context, token):
    source_path = "/repos/" + context["source"]
    repo = request(source_path, token)
    if not repo or not repo["private"]:
        raise BuildError("The private source repository is unavailable")
    tag = request(f"{source_path}/git/ref/tags/{quote(context['tag'], safe='/')}", token)
    if not tag or tag["object"]["type"] != "tag":
        raise BuildError("Source request tag is unavailable")
    annotated = request(f"{source_path}/git/tags/{tag['object']['sha']}", token)
    target = (annotated or {}).get("object", {})
    if target.get("type") != "commit" or target.get("sha") != context["commit"]:
        raise BuildError("Source request tag no longer points to the authorized commit")


def expected_files(context, release, build, system):
    mac = system == "macos"
    architecture = build["macPublishArchitecture" if mac else "publishArchitecture"]
    template = build["macInstallerArtifactName" if mac else "installerArtifactName"]
    extensions = ("dmg", "zip") if mac else ("exe",)
    names = [template.replace("${version}", context["version"]).replace("${arch}", architecture)
             .replace("${ext}", extension) for extension in extensions]
    names += [names[-1] + ".blockmap", "latest-mac.yml" if mac else release["manifestFilename"]]
    if len(set(names)) != len(names) or any(not re.fullmatch(r"[\w.-]+", name, re.ASCII) for name in names):
        raise BuildError("Artifact names must be distinct and use ASCII filename characters")
    return names


def get_source_config(context, token, section, key):
    path = f"/repos/{context['source']}/contents/Toolbox/config/development/{section}.json"
    config = request(f"{path}?ref={context['commit']}", token)
    if not config:
        raise BuildError("Could not retrieve the source build configuration")
    return json.loads(base64.b64decode(config["content"]))[key]


def find_release(base, token, tag):
    # The tag endpoint covers published releases. List with write access to include drafts.
    page = 1
    while True:
        releases = request(f"{base}?per_page=100&page={page}", token)
        if releases is None:
            raise BuildError("Private release listing is unavailable")
        match = next((release for release in releases if release["tag_name"] == tag), None)
        if match or len(releases) < 100:
            return match
        page += 1


def release_metadata(context):
    identity = {key: value for key, value in context.items() if key != "tag"}
    signature = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    marker = f"<!-- diaochanbox-build:{signature} -->"
    tag = f"v{context['version']}"
    if context["mode"] == "draft":
        tag = f"draft-{tag}"
    return tag, marker


def private_destination(context, token):
    path = f"/repos/{context['destination']}"
    repo = request(path, token)
    if not repo or not repo["private"]:
        raise BuildError("The release destination must be an accessible private repository")
    return path, repo["default_branch"]


def prepare(context):
    source_token = os.environ.get("SOURCE_READ_TOKEN")
    token = os.environ.get("RELEASE_WRITE_TOKEN")
    verify_source(context, source_token)
    path, branch = private_destination(context, token)
    ref = request(f"{path}/git/ref/heads/{quote(branch, safe='/')}", token)
    if not ref:
        raise BuildError("Initialize the private release repository with README.md")
    snapshot = ref["object"]["sha"]
    contents = request(f"{path}/contents?ref={snapshot}", token)
    if not contents or [(item["name"], item["type"]) for item in contents] != [("README.md", "file")]:
        raise BuildError("Release snapshots must contain only README.md")
    base = path + "/releases"
    tag, marker = release_metadata(context)
    if context["mode"] == "publish":
        latest = request(base + "/latest", token)
        if latest and re.fullmatch(r"v\d+\.\d+\.\d+", latest["tag_name"]):
            if tuple(map(int, tag[1:].split("."))) <= tuple(map(int, latest["tag_name"][1:].split("."))):
                raise BuildError("The requested version must be newer than the current official release")
    release = find_release(base, token, tag)
    body = marker + "\n\n" + "\n".join(f"- {note}" for note in context["notes"])
    payload = {"tag_name": tag, "target_commitish": snapshot, "name": tag, "body": body,
               "draft": True, "prerelease": context["mode"] == "draft"}
    if release:
        if not release["draft"] or not (release.get("body") or "").startswith("<!-- diaochanbox-build:"):
            raise BuildError("The tag already has a published or manually managed release")
        if not (release["body"].startswith(marker) and release["target_commitish"] == snapshot):
            for asset in release["assets"]:
                request(f"{base}/assets/{asset['id']}", token, method="DELETE")
            request(f"{base}/{release['id']}", token, method="PATCH", body=payload)
    else:
        request(base, token, method="POST", body=payload)
    print("Private draft prepared")


def checkout(context):
    token = os.environ.get("SOURCE_READ_TOKEN")
    if not token:
        raise BuildError("SOURCE_READ_TOKEN is missing")
    SOURCE.mkdir(exist_ok=True)
    auth = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    env = {**os.environ, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
           "GIT_CONFIG_VALUE_0": f"Authorization: basic {auth}", "GIT_TERMINAL_PROMPT": "0"}
    checked_run("Initialize source", ["git", "init", "--quiet"], SOURCE)
    checked_run("Fetch authorized commit", [
        "git", "fetch", "--depth=1", f"https://github.com/{context['source']}.git", context["commit"],
    ], SOURCE, env=env)
    checked_run("Checkout authorized commit", ["git", "checkout", "--detach", context["commit"]], SOURCE)


def local_assets(context):
    config = TOOLBOX / "config" / "development"
    system = "macos" if platform.system() == "Darwin" else "windows"
    release = json.loads((config / "release.json").read_text(encoding="utf-8"))["release"]
    build = json.loads((config / "packaging.json").read_text(encoding="utf-8"))["build"]
    output = TOOLBOX / build["outputDirectory"]
    return [output / name for name in expected_files(context, release, build, system)]


def build(context):
    mac = platform.system() == "Darwin"
    env = dict(os.environ)
    env.pop("BUILD_DIAGNOSTICS_KEY", None)
    update_token = env.pop("TOOLBOX_GITHUB_UPDATE_TOKEN", "")
    signing_env = {key: env.pop(key, "") for key in ("CSC_LINK", "CSC_KEY_PASSWORD", "APPLE_ID",
                   "APPLE_APP_SPECIFIC_PASSWORD", "APPLE_TEAM_ID")}
    notarized = mac and context["mode"] == "publish" and context["channel"] != "github"
    if context["channel"] == "github" and not update_token.startswith("github_pat_"):
        raise BuildError("GitHub-channel packages require the scoped UPDATE_READ_TOKEN")
    if notarized and not all(signing_env.values()):
        raise BuildError("Production macOS for the legacy intranet updater requires Developer ID and Apple notarization credentials")
    npm = "npm.cmd" if platform.system() == "Windows" else "npm"
    checked_run("Install Node dependencies", [npm, "ci", "--no-audit", "--no-fund"], TOOLBOX, env=env)
    checked_run("Install Electron runtime", ["node", "node_modules/electron/install.js"], TOOLBOX, env=env)
    checked_run("Install Python dependencies", [sys.executable, "-m", "pip", "install", "-r",
                "python/requirements-dev.txt"], TOOLBOX, env=env)
    checked_run("Set package version", [npm, "version", context["version"], "--no-git-tag-version",
                "--allow-same-version", "--ignore-scripts"], TOOLBOX, env=env)
    checked_run("Write release notes", [sys.executable, "-c",
                "import json,sys; sys.path.insert(0,'scripts'); from toolbox import write_release_notes; "
                "r=json.load(open(sys.argv[1],encoding='utf-8')); write_release_notes(r['version'],r['notes'])",
                str(TEMP / "release-request.json")], TOOLBOX, env=env)
    checked_run("Prepare Electron and Python workers",
                [npm, "run", "build:worker"], TOOLBOX, env={**env, "TOOLBOX_PYTHON": sys.executable})
    checked_run("Build Electron application", [npm, "run", "build"], TOOLBOX, env=env)
    env["TOOLBOX_UPDATE_CHANNEL"] = context["channel"]
    if context["channel"] == "github":
        env["TOOLBOX_GITHUB_UPDATE_TOKEN"] = update_token
    if mac:
        if notarized:
            env.update(signing_env)
            env["TOOLBOX_MAC_DISTRIBUTION_MODE"] = "notarized"
        else:
            env["TOOLBOX_MAC_DISTRIBUTION_MODE"] = "internal"
            env["TOOLBOX_MAC_SIGNING_IDENTITY"] = "-"
    checked_run("Package installer and generate updater manifests",
                ["node", "scripts/package-installer.mjs", "--publish", "always"], TOOLBOX, env=env)
    assets = local_assets(context)
    if any(not file.is_file() or not file.stat().st_size for file in assets):
        raise BuildError("One or more required release files are missing or empty")
    checked_run("Verify Electron update manifest", ["node", str(Path(__file__).with_name("verify-update.mjs")),
                str(assets[-1]), str(assets[1 if mac else 0]), context["version"]], TOOLBOX)
    packaged_app = assets[0].parent / "win-unpacked"
    if mac:
        checked_run("Verify disk image", ["hdiutil", "verify", str(assets[0])], TOOLBOX)
        checked_run("Verify ZIP archive", ["unzip", "-tq", str(assets[1])], TOOLBOX)
        apps = list(assets[0].parent.glob("mac-*/*.app"))
        if len(apps) != 1:
            raise BuildError("Expected a single macOS application bundle")
        packaged_app = apps[0]
        checked_run("Verify macOS code signature", ["codesign", "--verify", "--deep", "--strict", str(packaged_app)], TOOLBOX)
        if notarized:
            checked_run("Verify notarization ticket", ["xcrun", "stapler", "validate", str(packaged_app)], TOOLBOX)
    if context["channel"] == "github":
        verify_env = {key: value for key, value in env.items() if key != "TOOLBOX_GITHUB_UPDATE_TOKEN"}
        system = "macOS" if mac else "Windows"
        checked_run(f"Verify GitHub in-app update on {system} (differential, full fallback, install, restart)",
                    ["node", "scripts/verify-github-update.mjs", str(packaged_app), str(assets[1 if mac else 0]),
                     str(assets[-1]), context["version"]], TOOLBOX, env=verify_env)


def current_draft(context, token):
    path, _ = private_destination(context, token)
    base = path + "/releases"
    tag, marker = release_metadata(context)
    release = find_release(base, token, tag)
    if not release or not release["draft"] or not (release.get("body") or "").startswith(marker):
        raise BuildError("Expected private release draft has changed or disappeared")
    return base, release


def valid_asset(asset, *, size=None, digest=None):
    return (asset.get("state") == "uploaded" and asset.get("size", 0) > 0
            and re.fullmatch(r"sha256:[a-f0-9]{64}", asset.get("digest") or "")
            and (size is None or asset["size"] == size) and (digest is None or asset["digest"] == digest))


def upload(context):
    token = os.environ.get("RELEASE_WRITE_TOKEN")
    base, release = current_draft(context, token)
    existing = {asset["name"]: asset for asset in release["assets"]}
    for file in local_assets(context):
        with file.open("rb") as stream:
            digest = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
        size = file.stat().st_size
        asset = existing.get(file.name)
        if asset and valid_asset(asset, size=size, digest=digest):
            continue
        if asset:
            request(f"{base}/assets/{asset['id']}", token, method="DELETE")
        uploaded = request(f"{base}/{release['id']}/assets?{urlencode({'name': file.name})}",
                           token, method="POST", asset=file)
        if uploaded.get("name") != file.name or not valid_asset(uploaded, size=size, digest=digest):
            raise BuildError("A private release asset failed integrity verification")
    print("Platform files uploaded and verified")


def finalize(context):
    token = os.environ.get("RELEASE_WRITE_TOKEN")
    source = os.environ.get("SOURCE_READ_TOKEN")
    release_config = get_source_config(context, source, "release", "release")
    build_config = get_source_config(context, source, "packaging", "build")
    expected = [name for system in ("windows", "macos")
                for name in expected_files(context, release_config, build_config, system)]
    base, release = current_draft(context, token)
    if sorted(asset["name"] for asset in release["assets"]) != sorted(expected) or not all(map(valid_asset, release["assets"])):
        raise BuildError("Private release draft lacks the verified Windows and macOS asset sets")
    if context["mode"] == "publish":
        published = request(f"{base}/{release['id']}", token, method="PATCH",
                            body={"tag_name": release["tag_name"], "draft": False, "prerelease": False, "make_latest": "true"})
        if published["draft"] or published["tag_name"] != release["tag_name"]:
            raise BuildError("GitHub did not confirm the requested publication")
        print("Private release published")
    else:
        print("Windows and macOS completed; files are available in the private draft")


if __name__ == "__main__":
    TEMP = Path(os.environ["RUNNER_TEMP"]).resolve()
    SOURCE = TEMP / "source"
    TOOLBOX = SOURCE / "Toolbox"
    try:
        context = json.loads((TEMP / "release-request.json").read_text(encoding="utf-8"))
        {"prepare": prepare, "checkout": checkout, "build": build, "upload": upload, "finalize": finalize}[sys.argv[1]](context)
    except BuildError as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit(f"Build operation failed ({type(error).__name__}); private details withheld")
