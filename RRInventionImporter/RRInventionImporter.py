import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
EDITED_DIR = os.path.join(SCRIPT_DIR, "edited")

# Newest first. v8 is what the captured client uses; servers that don't route it answer 404.
SAVE_VERSIONS = ("v8", "v9", "v7", "v6")

FILE_TYPE_HTR = 2
FILE_TYPE_INVENTION = 5
IMAGE_TYPE_ROOM_ASSET = 1
IMAGE_TYPE_INVENTION_THUMBNAIL = 5

# Seconds to wait on HTTP 429 when the server sends no Retry-After: doubles up to the max.
RATE_LIMIT_FIRST_WAIT = 5
RATE_LIMIT_MAX_WAIT = 300
# Give up once a single request has been waiting this long in total.
RATE_LIMIT_GIVE_UP = 2 * 60 * 60

# api_data.json tag types. Anything else (e.g. 2: "canrepublish", "lowink") is set by the server.
TAG_TYPE_CUSTOM = 0
TAG_TYPE_AUTO = 1

ASSET_NAME = re.compile(rb"[A-Za-z0-9_\-]+\.(?:htr|jpg|jpeg|png)", re.IGNORECASE)
ASSET_HINT = re.compile(rb"\.(?:htr|jpg|jpeg|png)", re.IGNORECASE)


class TeeFile:
    """A file-like object that writes to both a file and stdout."""

    def __init__(self, file_obj, stdout):
        self.file = file_obj
        self.stdout = stdout

    def write(self, data):
        self.file.write(data)
        self.stdout.write(data)
        self.file.flush()

    def flush(self):
        self.file.flush()
        self.stdout.flush()


class StopImport(Exception):
    """An error that would also fail every remaining invention."""


def fail(message):
    print(f"ERROR: {message}")
    raise SystemExit(1)


# ---------------------------------------------------------------------------
# HTTP (mimics the game's BestHTTP client)
# ---------------------------------------------------------------------------

def rnsig_key_from_token(token):
    """Some servers put the X-RNSIG key inside the access token."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return claims.get("vanadium.key")
    except (IndexError, ValueError, AttributeError):
        return None


def compute_rnsig(key, path, body):
    digest = hmac.new(key, path.encode("ascii"), hashlib.sha256)
    if body:
        digest.update(struct.pack("<I", len(body)))
        if len(body) > 2048:
            step = len(body) // 16
            for i in range(16):
                digest.update(body[i * step:i * step + 128])
        else:
            digest.update(body)
    return base64.b64encode(digest.digest()).decode("ascii")


def retry_after_seconds(response):
    """The server's Retry-After (seconds or an HTTP date) as seconds, or None."""
    value = response.headers.get("Retry-After")
    if not value:
        return None
    if value.strip().isdigit():
        return int(value)
    try:
        return max(0, (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError):
        return None


class Client:
    def __init__(self, token, rnsig_key=None):
        self.token = token
        key = rnsig_key or rnsig_key_from_token(token)
        self.rnsig_key = base64.b64decode(key) if key else None
        self.session = requests.Session()
        self.last_boundary = None
        self.save_version = None

    def request(self, method, url, body=None, content_type=None):
        """Send a request, waiting and retrying while the server answers 429."""
        backoff = RATE_LIMIT_FIRST_WAIT
        waited = 0
        while True:
            response = self.send(method, url, body, content_type)
            # The daily image cap won't lift by waiting; upload_image_file stops the run on it.
            if response.status_code != 429 or "DailyImagesUploadReached" in response.text:
                break
            if waited >= RATE_LIMIT_GIVE_UP:
                raise StopImport(f"Still rate limited by {url} after {waited / 60:.0f} minutes.")

            delay = retry_after_seconds(response)
            if delay is None:
                delay = backoff
                backoff = min(backoff * 2, RATE_LIMIT_MAX_WAIT)
            delay = max(1, delay)
            print(f"  Rate limited; retrying in {delay:.0f}s...")
            time.sleep(delay)
            waited += delay

        if not response.ok:
            raise requests.HTTPError(
                f"HTTP {response.status_code} from {url}: {response.text[:300]}", response=response
            )
        return response

    def send(self, method, url, body, content_type):
        # A callable body is rebuilt on every attempt and also supplies the content type.
        if callable(body):
            body, content_type = body()
        headers = {
            "Authorization": f"Bearer {self.token}",
            "User-Agent": "BestHTTP",
            "accept-language": "en",
            "Accept-Encoding": "gzip, identity",
            "Connection": "Keep-Alive, TE",
            "TE": "identity",
        }
        if content_type:
            headers["Content-Type"] = content_type
        if self.rnsig_key and method in ("POST", "PUT"):
            headers["X-RNSIG"] = compute_rnsig(self.rnsig_key, urlsplit(url).path, body)

        return self.session.request(method, url, data=body, headers=headers, timeout=120, verify=False)

    def request_json(self, method, url, body=None, content_type=None):
        response = self.request(method, url, body, content_type)
        try:
            return response.json()
        except ValueError as exc:
            raise ValueError(f"Non-JSON response from {url}: {response.text[:400]}") from exc

    def post_json(self, url, payload):
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.request_json("POST", url, body, "application/json")

    def post_multipart(self, url, parts):
        def build():
            # The real client uses a new boundary per request, and some servers treat a
            # repeated one on image uploads as tampering.
            boundary = self.last_boundary
            while boundary == self.last_boundary:
                boundary = f"BestHTTP_HTTPMultiPartForm_{os.urandom(4).hex().upper()}"
            self.last_boundary = boundary
            return build_multipart(parts, boundary), f'multipart/form-data; boundary="{boundary}"'

        return self.request_json("POST", url, build)


def build_multipart(parts, boundary):
    body = bytearray()
    boundary_bytes = boundary.encode("ascii")

    for disposition, content_type, data in parts:
        body.extend(b"--" + boundary_bytes + b"\r\n")
        body.extend(f"Content-Disposition: {disposition}\r\n".encode("utf-8"))
        body.extend(f"Content-Type: {content_type}\r\n".encode("utf-8"))
        body.extend(f"Content-Length: {len(data)}\r\n\r\n".encode("ascii"))
        body.extend(data)
        body.extend(b"\r\n")

    body.extend(b"--" + boundary_bytes + b"--\r\n")
    return bytes(body)


def text_part(name, value):
    return (f'form-data; name="{name}"', "text/plain; charset=utf-8", value.encode("utf-8"))


def get_ci(payload, key):
    """Case-insensitive lookup: servers answer with both "Filename" and "filename"."""
    if isinstance(payload, dict):
        for name, value in payload.items():
            if name.lower() == key.lower():
                return value
    return None


def upload_image_file(client, file_path, api_url, room_id, saved_image_type):
    with open(file_path, "rb") as f:
        image_data = f.read()

    # Go by content, not extension: exported "image.jpg" files are sometimes PNGs.
    if image_data.startswith(b"\x89PNG"):
        content_type = "image/png"
    elif image_data.startswith(b"\xff\xd8"):
        content_type = "image/jpeg"
    else:
        raise ValueError(f"Not a PNG or JPEG image: {file_path}")

    meta = json.dumps(
        {
            "playerIds": None,
            "savedImageType": saved_image_type,
            "roomId": room_id,
            "playerEventId": 0,
            "accessibility": 0,
            "description": None,
        },
        separators=(",", ":"),
    )
    parts = [
        text_part("imgMeta", meta),
        ('form-data; name="image"; filename="file.bin"', content_type, image_data),
    ]

    try:
        payload = client.post_multipart(f"{api_url}/api/images/v4/uploadsaved", parts)
    except requests.HTTPError as exc:
        if "DailyImagesUploadReached" in str(exc):
            raise StopImport("The account hit its daily image upload limit.") from exc
        raise

    image_name = get_ci(payload, "ImageName")
    if not image_name:
        raise ValueError(f"Image upload JSON does not include ImageName: {payload}")
    return image_name


def upload_storage_file(client, data, storage_url, file_type, references=None):
    parts = [
        text_part("FileType", str(file_type)),
        ('form-data; name="File"; filename="file.bin"', "application/octet-stream", data),
    ]
    if references:
        parts.append(text_part("References", ",".join(references)))

    payload = client.post_multipart(f"{storage_url}/upload", parts)
    filename = get_ci(payload, "filename")
    if not filename:
        raise ValueError(f"Storage upload JSON does not include a filename: {payload}")
    return filename


# ---------------------------------------------------------------------------
# .inv files (protobuf)
#
# Asset references are plain string fields holding a filename. Walking the wire
# format directly means only those strings and their parents' lengths change;
# every other byte of the invention is left exactly as it was.
# ---------------------------------------------------------------------------

def read_varint(data, pos):
    value = shift = 0
    while True:
        if pos >= len(data) or shift > 63:
            raise ValueError("bad varint")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7


def write_varint(value):
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def parse_message(data):
    """Return [(raw_bytes, tag_bytes, value)]; value is None unless the field is length-delimited."""
    fields = []
    pos = 0
    while pos < len(data):
        start = pos
        tag, pos = read_varint(data, pos)
        tag_end = pos
        wire_type = tag & 7
        value = None
        if tag >> 3 == 0:
            raise ValueError("field number 0")
        if wire_type == 0:
            _, pos = read_varint(data, pos)
        elif wire_type == 1:
            pos += 8
        elif wire_type == 5:
            pos += 4
        elif wire_type == 2:
            length, pos = read_varint(data, pos)
            value = data[pos:pos + length]
            pos += length
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
        if pos > len(data):
            raise ValueError("truncated field")
        fields.append((data[start:pos], data[start:tag_end], value))
    return fields


def rewrite_asset_names(data, mapping, found):
    """
    Return `data` with asset filenames replaced according to `mapping` (bytes -> bytes).
    Every asset filename seen is added to the `found` list, in file order.
    """
    out = bytearray()
    for raw, tag, value in parse_message(data):
        new_value = value
        if value is not None and ASSET_HINT.search(value):
            if ASSET_NAME.fullmatch(value):
                if value not in found:
                    found.append(value)
                new_value = mapping.get(value, value)
            else:
                try:
                    new_value = rewrite_asset_names(value, mapping, found)
                except ValueError:
                    pass  # ordinary text that merely mentions a file extension

        if new_value == value:
            out.extend(raw)
        else:
            out.extend(tag + write_varint(len(new_value)) + new_value)
    return bytes(out)


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------

def load_json_object(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        payload = json.load(f)
    if isinstance(payload, list):
        payload = payload[0] if payload else {}
    if not isinstance(payload, dict):
        raise ValueError(f"Top-level JSON in {path} is not an object")
    return payload


def created_date(invention):
    """Date (YYYY-MM-DD) of the newest thing in the invention: itself or its current version."""
    version = invention.get("CurrentVersion") or {}
    dates = [str(d)[:10] for d in (invention.get("CreatedAt"), version.get("CreatedAt")) if d]
    return max(dates) if dates else None


def find_invention_blob(folder, invention):
    blob_name = (invention.get("CurrentVersion") or {}).get("BlobName")
    if blob_name:
        path = os.path.join(folder, os.path.basename(blob_name))
        return path if os.path.isfile(path) else None

    candidates = [name for name in os.listdir(folder) if name.lower().endswith(".inv")]
    return os.path.join(folder, candidates[0]) if len(candidates) == 1 else None


def find_thumbnail(folder):
    for name in ("image.jpg", "image.jpeg", "image.png"):
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return None


def upload_assets(client, folder, data, urls, room_id):
    """Upload every file the invention references. Returns (edited data, uploaded .htr names)."""
    references = []
    rewrite_asset_names(data, {}, references)

    mapping = {}
    htr_names = []
    for reference in references:
        old_name = reference.decode("ascii")
        path = os.path.join(folder, old_name)
        if not os.path.isfile(path):
            print(f"  WARNING: {old_name} is referenced but not in the folder; keeping the old name.")
            continue

        if old_name.lower().endswith(".htr"):
            with open(path, "rb") as f:
                new_name = upload_storage_file(client, f.read(), urls["Storage"], FILE_TYPE_HTR)
            htr_names.append(new_name)
            print(f"  Uploaded HTR: {old_name} -> {new_name}")
        else:
            new_name = upload_image_file(client, path, urls["API"], room_id, IMAGE_TYPE_ROOM_ASSET)
            print(f"  Uploaded image: {old_name} -> {new_name}")
        mapping[reference] = new_name.encode("utf-8")

    if mapping:
        data = rewrite_asset_names(data, mapping, [])
    return data, htr_names


def save_invention(client, api_url, body):
    """POST the invention, remembering which save version the server supports."""
    versions = [client.save_version] if client.save_version else SAVE_VERSIONS
    for version in versions:
        try:
            payload = client.post_json(f"{api_url}/api/inventions/{version}/save", body)
        except requests.HTTPError as exc:
            if exc.response.status_code in (404, 405):
                continue
            raise

        client.save_version = version
        # v9 wraps the result: {"success": true, "value": {...}}
        result = payload.get("value") if isinstance(payload.get("value"), dict) else payload
        invention = result.get("Invention")
        if payload.get("success") is False or result.get("Status") != 0 or not invention:
            raise ValueError(f"Save was rejected: {payload}")
        return invention["InventionId"]

    raise StopImport(f"The server has none of the invention save endpoints ({', '.join(SAVE_VERSIONS)}).")


def set_tags(client, api_url, invention_id, api_data):
    tags = (api_data.get("details") or {}).get("Tags") or []
    auto_tags = [t["Tag"] for t in tags if t.get("Type") == TAG_TYPE_AUTO]
    custom_tags = [t["Tag"] for t in tags if t.get("Type") == TAG_TYPE_CUSTOM]
    if not auto_tags and not custom_tags:
        return

    payload = client.post_json(
        f"{api_url}/api/inventions/v1/settags",
        {"InventionId": invention_id, "AutoTags": auto_tags, "CustomTags": custom_tags},
    )
    if get_ci(payload, "Result") != 0:
        raise ValueError(f"settags was rejected: {payload}")
    print(f"  Set tags: {', '.join(auto_tags + custom_tags)}")


def process_invention(client, folder, urls, room_id, before=None):
    """Import one exported invention folder. Returns "imported" or "skipped"."""
    print(f"\nProcessing: {folder}")

    invention = load_json_object(os.path.join(folder, "invention.json"))
    api_path = os.path.join(folder, "api_data.json")
    api_data = load_json_object(api_path) if os.path.isfile(api_path) else {}

    if before:
        date = created_date(invention)
        if date is None or date >= before:
            print(f"  Skipping: dated {date}, not before {before}.")
            return "skipped"

    blob_path = find_invention_blob(folder, invention)
    if not blob_path:
        print("  Skipping: the .inv file named in invention.json is missing.")
        return "skipped"

    with open(blob_path, "rb") as f:
        data = f.read()

    version = invention.get("CurrentVersion") or api_data.get("version") or {}
    if (api_data.get("version") or {}).get("ReferencedInventions"):
        print("  WARNING: this invention references other inventions; those links are not carried over.")

    thumbnail = find_thumbnail(folder)
    image_name = ""
    if thumbnail:
        image_name = upload_image_file(client, thumbnail, urls["API"], room_id, IMAGE_TYPE_INVENTION_THUMBNAIL)
        print(f"  Uploaded thumbnail: {image_name}")
    else:
        print("  WARNING: no image.jpg/.png; saving without a thumbnail.")

    edited, htr_names = upload_assets(client, folder, data, urls, room_id)
    if edited != data:
        os.makedirs(EDITED_DIR, exist_ok=True)
        tag = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        edited_path = os.path.join(EDITED_DIR, f"edited_{tag}_{os.path.basename(blob_path)}")
        with open(edited_path, "wb") as f:
            f.write(edited)
        print(f"  Edited invention file saved: {edited_path}")

    data_filename = upload_storage_file(
        client, edited, urls["Storage"], FILE_TYPE_INVENTION, references=htr_names
    )
    print(f"  Uploaded invention file: {data_filename}")

    name = invention.get("Name") or os.path.basename(folder)
    body = {
        "name": name,
        "description": invention.get("Description") or "No description yet",
        "imageName": image_name,
        "hasBetaContent": bool(version.get("HasBetaContent")),
        "instantiationCost": version.get("InstantiationCost") or 0,
        "lightsCost": version.get("LightsCost") or 0,
        "chipsCost": version.get("ChipsCost") or 0,
        "cloudVariablesCost": version.get("CloudVariablesCost") or 0,
        "aiCost": version.get("AICost") or 0,
        "ugcVersion": invention.get("UgcVersion") or 1,
        "creationRoomId": room_id,
        "inventionDataFilename": data_filename,
        "referencedInventions": [],
        "creatorAccountRole": 255,
        "convertedFromInventionId": None,
        "displayMetadataJson": invention.get("DisplayMetadataJson") or '{"0":0,"99":0}',
        "longDescription": invention.get("LongDescription") or "",
    }
    invention_id = save_invention(client, urls["API"], body)
    print(f"  Saved invention '{name}' with InventionId {invention_id}.")

    try:
        set_tags(client, urls["API"], invention_id, api_data)
    except Exception as exc:
        # The invention exists at this point, so don't report it as failed (a re-run would duplicate it).
        print(f"  WARNING: saved, but setting tags failed: {exc}")

    return "imported"


def find_invention_folders(root):
    if os.path.isfile(os.path.join(root, "invention.json")):
        return [root]
    return sorted(
        os.path.join(root, name)
        for name in os.listdir(root)
        if os.path.isfile(os.path.join(root, name, "invention.json"))
    )


def fetch_nameserver_urls(client, nameserver_url):
    base = nameserver_url.rstrip("/")
    payload = None
    # Some servers reject ?v=2 and only serve the URL list at the root.
    for url in (base + "/?v=2", base + "/"):
        payload = client.request_json("GET", url)
        if isinstance(payload, list):
            payload = payload[0] if payload else {}
        if isinstance(payload, dict) and payload.get("API") and payload.get("Storage"):
            return {"API": payload["API"].rstrip("/"), "Storage": payload["Storage"].rstrip("/")}
    fail(f"NameServer response missing API/Storage values: {payload}")


def parse_args():
    parser = argparse.ArgumentParser(description="RRInventionImporter")
    parser.add_argument("--token", help="Bearer token for authentication")
    parser.add_argument("--folder", help="Folder of exported inventions (or a single invention folder)")
    parser.add_argument("--nameserver", help="NameServer URL")
    parser.add_argument("--room-id", help="ID of a room you own, recorded as the inventions' creation room")
    parser.add_argument("--rnsig-key", help='X-RNSIG key (the "key" field of the /connect/token response)')
    parser.add_argument("--before", help="Only import inventions made before this date (YYYY-MM-DD)")
    return parser.parse_args()


def prompt_if_missing(args):
    if args.token:
        token = args.token.strip()
    else:
        print("Enter your Bearer token: ", end="", flush=True)
        token = sys.stdin.readline().strip()
    if not token:
        fail("Bearer token cannot be empty.")

    root_folder = (args.folder or input("Enter the path to the folder: ")).strip().strip('"')
    if not os.path.isdir(root_folder):
        fail(f"Folder not found: {root_folder}")

    nameserver_url = (args.nameserver or input("Enter NameServer URL: ")).strip()
    if not nameserver_url:
        fail("NameServer URL cannot be empty.")

    room_id = (args.room_id or input("Enter Room ID to save the inventions from: ")).strip()
    if not room_id.isdigit():
        fail("Room ID must be a number.")

    if args.before:
        try:
            datetime.strptime(args.before, "%Y-%m-%d")
        except ValueError:
            fail("--before must look like 2023-01-01.")

    return token, root_folder, nameserver_url, int(room_id)


def main():
    # Invention names often contain characters the Windows console can't print.
    sys.stdout.reconfigure(errors="replace")
    print("=== RRInventionImporter ===\n")
    args = parse_args()
    token, root_folder, nameserver_url, room_id = prompt_if_missing(args)

    log_name = f"RRInventionImporter_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    log_path = os.path.join(SCRIPT_DIR, log_name)
    original_stdout = sys.stdout
    log_file = open(log_path, "w", encoding="utf-8")
    sys.stdout = TeeFile(log_file, original_stdout)

    counts = {"imported": 0, "skipped": 0, "failed": 0}
    try:
        print(f"Log file: {log_path}")
        client = Client(token, args.rnsig_key)
        urls = fetch_nameserver_urls(client, nameserver_url)
        print(f"Resolved URLs from NameServer -> API: {urls['API']}, Storage: {urls['Storage']}")
        print(f"X-RNSIG signing: {'on' if client.rnsig_key else 'off (no key)'}")

        folders = find_invention_folders(root_folder)
        print(f"Found {len(folders)} invention folder(s) under: {root_folder}")

        for index, folder in enumerate(folders, start=1):
            print(f"\n[{index}/{len(folders)}]", end="")
            try:
                counts[process_invention(client, folder, urls, room_id, args.before)] += 1
            except StopImport as exc:
                counts["failed"] += 1
                print(f"  ERROR: {exc} Stopping.")
                break
            except Exception as exc:
                counts["failed"] += 1
                print(f"  ERROR: {exc}")
                response = getattr(exc, "response", None)
                if response is not None and response.status_code == 401:
                    print("  The token was rejected (expired?). Stopping.")
                    break

        print(f"\nDone. Imported: {counts['imported']}, skipped: {counts['skipped']}, failed: {counts['failed']}")
    finally:
        sys.stdout = original_stdout
        log_file.close()
        print(f"Log saved to: {log_path}")

    if counts["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
