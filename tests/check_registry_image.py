"""Проверка образа, опубликованного тестовым заданием GitLab Registry."""

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


client = build_opener(NoRedirect())
registry = os.environ["CI_REGISTRY"]
if registry != "gitlab:5050":
    raise ValueError("This check is restricted to the private GitLab registry")
prefix = registry + "/"
image = os.environ["CI_REGISTRY_IMAGE"]
if not image.startswith(prefix):
    raise ValueError("Unexpected registry image path")
repo = image[len(prefix):] + "/sbomfuzz"
tag = "registry-check-" + os.environ["CI_COMMIT_SHA"]
user = os.environ["CI_REGISTRY_USER"]
password = os.environ["CI_REGISTRY_PASSWORD"]
basic = base64.b64encode(f"{user}:{password}".encode()).decode()
query = urlencode({"service": "container_registry", "scope": f"repository:{repo}:pull"})
with client.open(Request(f"http://gitlab:8929/jwt/auth?{query}",
                         headers={"Authorization": "Basic " + basic}), timeout=20) as response:
    token = json.load(response)["token"]


def get(path, accept=None):
    headers = {"Authorization": "Bearer " + token}
    if accept:
        headers["Accept"] = accept
    with client.open(Request(f"http://{registry}/v2/{repo}/{path}", headers=headers),
                     timeout=20) as response:
        return response.read()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


manifest = get("manifests/" + tag, "application/vnd.docker.distribution.manifest.v2+json, "
              "application/vnd.oci.image.manifest.v1+json")
expected = Path("registry-image.digest").read_text().strip()
assert re.fullmatch(r"sha256:[0-9a-f]{64}", expected)
assert digest(manifest) == expected
descriptor = json.loads(manifest)["config"]["digest"]
assert re.fullmatch(r"sha256:[0-9a-f]{64}", descriptor)
config_data = get("blobs/" + descriptor)
assert digest(config_data) == descriptor
config = json.loads(config_data)
assert config["config"]["Entrypoint"] == ["sbomfuzz"]
assert config["rootfs"]["diff_ids"]
assert not any("claude" in item.get("created_by", "").lower() for item in config["history"])
print(f"Verified published image {image}/sbomfuzz:{tag}@{expected}")
print("Image history contains no Claude installation instructions.")
