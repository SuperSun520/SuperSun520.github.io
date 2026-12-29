import bz2
import gzip
import hashlib
import io
import os
import re
import subprocess
import tarfile
import time
from urllib.parse import urljoin, urlparse
import requests

# ==========================================
# 1. 在这里填入你想克隆的所有上游越狱源地址
# ==========================================
UPSTREAM_REPOS = [
    "https://iosios.net",
    # "https://其他源地址/",
]

# ==========================================
# 2. 双目录隔离配置
# ==========================================
MIRROR_DIR = "."
SYNC_DEBS_DIR = os.path.join(MIRROR_DIR, "debs")
LOCAL_DEBS_DIR = os.path.join(MIRROR_DIR, "local_debs")
MAX_FILE_SIZE_MB = 95

HEADERS = {
    "User-Agent": "Sileo/2.5 CoreFoundation/1946.102 Darwin/22.6.0",
    "X-Machine": "iPhone14,2",
    "X-Unique-ID": "8843d7f92416211de9ebb963ff4ce28125932878",
    "X-Firmware": "16.5",
}


def get_hashes(filepath):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def extract_deb_control(deb_path):
    try:
        res = subprocess.run(
            ["dpkg-deb", "-f", deb_path],
            capture_output=True, text=True, check=True
        )
        if res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass

    try:
        with open(deb_path, "rb") as f:
            if f.read(8) != b"!<arch>\n":
                return None
            while True:
                header = f.read(60)
                if len(header) < 60:
                    break
                name = header[:16].decode("utf-8", errors="ignore").strip()
                size = int(header[48:58].decode("utf-8", errors="ignore").strip())
                data = f.read(size)
                if size % 2 == 1:
                    f.read(1)

                if name.startswith("control.tar"):
                    mode = "r:gz" if name.endswith(".gz") else ("r:xz" if name.endswith(".xz") else "r:*")
                    with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tar:
                        for member in tar.getmembers():
                            if member.name.endswith("control"):
                                extracted = tar.extractfile(member)
                                if extracted:
                                    return extracted.read().decode("utf-8", errors="ignore").strip()
    except Exception as e:
        print(f"  [警告] 解析本地 DEB 失败 ({deb_path}): {e}")
    return None


def scan_local_debs(local_dir):
    os.makedirs(local_dir, exist_ok=True)
    local_packages = {}
    print(f"\n==========================================")
    print(f"正在扫描自有归档目录: {local_dir} ...")

    for root, _, files in os.walk(local_dir):
        for file in files:
            if not file.endswith(".deb"):
                continue
            full_path = os.path.join(root, file)
            rel_path = os.path.relpath(full_path, MIRROR_DIR).replace("\\", "/")

            control_text = extract_deb_control(full_path)
            if not control_text:
                print(f"  [跳过] 无法读取 control 信息: {rel_path}")
                continue

            pkg_match = re.search(r"^Package:\s*(.+)$", control_text, re.M)
            ver_match = re.search(r"^Version:\s*(.+)$", control_text, re.M)
            if not (pkg_match and ver_match):
                continue

            pkg_id = pkg_match.group(1).strip()
            pkg_ver = ver_match.group(1).strip()
            size, md5_val, sha1_val, sha256_val = get_hashes(full_path)

            cleaned_lines = [
                line for line in control_text.splitlines()
                if not line.startswith(("Filename:", "Size:", "MD5sum:", "SHA1:", "SHA256:"))
            ]
            cleaned_lines.extend([
                f"Filename: {rel_path}",
                f"Size: {size}",
                f"MD5sum: {md5_val}",
                f"SHA1: {sha1_val}",
                f"SHA256: {sha256_val}",
            ])

            local_packages[(pkg_id, pkg_ver)] = "\n".join(cleaned_lines)
            print(f"  [自有归档] 已收录: {pkg_id} ({pkg_ver}) -> {rel_path}")

    return local_packages


def get_repo_tag(repo_url):
    netloc = urlparse(repo_url).netloc
    return re.sub(r"[^a-zA-Z0-9]", "_", netloc)


def fetch_upstream_packages(repo_url):
    candidates = [
        "Packages.bz2", "Packages.gz", "Packages",
        "dists/stable/main/binary-iphoneos-arm/Packages.bz2",
        "dists/stable/main/binary-iphoneos-arm64/Packages.bz2",
    ]
    try:
        r_resp = requests.get(urljoin(repo_url, "Release"), headers=HEADERS, timeout=10)
        if r_resp.status_code == 200 and "Suite:" in r_resp.text:
            matches = re.findall(r'\s+([^\s]+Packages(?:\.bz2|\.gz)?)', r_resp.text)
            if matches:
                candidates = list(dict.fromkeys(matches + candidates))
    except Exception:
        pass

    for path in candidates:
        url = urljoin(repo_url, path)
        try:
            resp = requests.get(url, headers=HEADERS, timeout=15)
            if resp.status_code == 200 and not resp.content[:15].lower().startswith(b"<!doctype"):
                if path.endswith(".bz2"):
                    return bz2.decompress(resp.content).decode("utf-8", errors="ignore")
                elif path.endswith(".gz"):
                    return gzip.decompress(resp.content).decode("utf-8", errors="ignore")
                return resp.text
        except Exception:
            pass
    return None


def sync_all_repos(repo_list):
    os.makedirs(SYNC_DEBS_DIR, exist_ok=True)
    merged_packages = scan_local_debs(LOCAL_DEBS_DIR)
    local_count = len(merged_packages)

    valid_synced_files = set()
    total_new = 0

    for repo_url in repo_list:
        print(f"\n==========================================")
        print(f"正在同步上游源: {repo_url}")
        index_text = fetch_upstream_packages(repo_url)
        if not index_text:
            print(f"  [失败] 无法获取索引")
            continue

        repo_tag = get_repo_tag(repo_url)
        blocks = index_text.strip().split("\n\n")

        for block in blocks:
            pkg_match = re.search(r"^Package:\s*(.+)$", block, re.M)
            ver_match = re.search(r"^Version:\s*(.+)$", block, re.M)
            filename_match = re.search(r"^Filename:\s*(.+)$", block, re.M)
            sha256_match = re.search(r"^SHA256:\s*([a-fA-F0-9]+)$", block, re.M)
            size_match = re.search(r"^Size:\s*(\d+)$", block, re.M)

            if not (pkg_match and ver_match and filename_match):
                continue
            if size_match and int(size_match.group(1)) > MAX_FILE_SIZE_MB * 1024 * 1024:
                continue

            pkg_id = pkg_match.group(1).strip()
            pkg_ver = ver_match.group(1).strip()
            unique_key = (pkg_id, pkg_ver)

            if unique_key in merged_packages:
                continue

            rel_path = filename_match.group(1).strip().lstrip("./")
            orig_deb_name = os.path.basename(rel_path)
            local_deb_name = f"{repo_tag}__{orig_deb_name}"
            local_deb_path = os.path.join(SYNC_DEBS_DIR, local_deb_name)

            upstream_deb_url = urljoin(repo_url, rel_path)
            expected_sha256 = sha256_match.group(1).lower() if sha256_match else None

            need_download = True
            if os.path.exists(local_deb_path) and os.path.getsize(local_deb_path) > 0:
                _, _, _, current_sha256 = get_hashes(local_deb_path)
                if expected_sha256 and current_sha256 == expected_sha256:
                    need_download = False
                elif not expected_sha256:
                    need_download = False

            if need_download:
                print(f"  [下载更新] {pkg_id} ({pkg_ver})")
                try:
                    resp = requests.get(upstream_deb_url, headers=HEADERS, stream=True, timeout=30)
                    if resp.status_code == 200:
                        with open(local_deb_path, "wb") as f:
                            for chunk in resp.iter_content(chunk_size=8192):
                                f.write(chunk)
                        if os.path.getsize(local_deb_path) > MAX_FILE_SIZE_MB * 1024 * 1024:
                            os.remove(local_deb_path)
                            continue
                        total_new += 1
                        time.sleep(0.2)
                    else:
                        continue
                except Exception:
                    continue

            valid_synced_files.add(local_deb_name)
            new_block = re.sub(
                r"^Filename:\s*.+$", f"Filename: debs/{local_deb_name}", block, flags=re.M
            )
            merged_packages[unique_key] = new_block

    for existing_file in os.listdir(SYNC_DEBS_DIR):
        if existing_file.endswith(".deb") and existing_file not in valid_synced_files:
            os.remove(os.path.join(SYNC_DEBS_DIR, existing_file))
            print(f"  [清理上游过期] {existing_file}")

    final_packages_text = "\n\n".join(merged_packages.values()) + "\n"
    raw_bytes = final_packages_text.encode("utf-8")

    with open(os.path.join(MIRROR_DIR, "Packages"), "wb") as f:
        f.write(raw_bytes)
    with gzip.open(os.path.join(MIRROR_DIR, "Packages.gz"), "wb") as f:
        f.write(raw_bytes)
    with bz2.open(os.path.join(MIRROR_DIR, "Packages.bz2"), "wb") as f:
        f.write(raw_bytes)

    release_path = os.path.join(MIRROR_DIR, "Release")
    if not os.path.exists(release_path):
        release_content = (
            "Origin: My Personal & Mirror Repo\n"
            "Label: Personal Mirror Repo\n"
            "Suite: stable\n"
            "Version: 1.0\n"
            "Codename: ios\n"
            "Architectures: iphoneos-arm iphoneos-arm64\n"
            "Components: main\n"
            "Description: Combined personal archive and auto-synced upstream repos\n"
        )
        with open(release_path, "w", encoding="utf-8") as f:
            f.write(release_content)

    print("\n==========================================")
    print(f"全部完成！自有归档: {local_count} 个 | 上游新增: {total_new} 个 | 源内总计: {len(merged_packages)} 个插件。")


if __name__ == "__main__":
    sync_all_repos(UPSTREAM_REPOS)
