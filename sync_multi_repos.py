import bz2
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import hashlib
import io
import os
import re
import subprocess
import tarfile
import time
from urllib.parse import urljoin
import requests

# ==========================================
# 1. 全局默认同步参数配置
# ==========================================
MIRROR_DIR = "."
SYNC_DEBS_DIR = os.path.join(MIRROR_DIR, "debs")
LOCAL_DEBS_DIR = os.path.join(MIRROR_DIR, "local_debs")

DEFAULT_MAX_FILE_SIZE_MB = 95    # 默认单文件大小上限 (MB)
DEFAULT_MAX_WORKERS = 6          # 默认并发下载线程数
MAX_NEW_PER_REPO = 500           # 每个源每次运行最多新下载的插件数（已存在的跳过不计入，剩余下次继续）

DEFAULT_HEADERS = {
    "User-Agent": "Sileo/2.5 CoreFoundation/1946.102 Darwin/22.6.0",
    "X-Machine": "iPhone14,2",
    "X-Unique-ID": "8843d7f92416211de9ebb963ff4ce28125932878",
    "X-Firmware": "16.5",
}

# ==========================================
# 2. 上游源列表（支持针对特定源独立配置请求头、线程数、超时和体积限制）
# ==========================================
UPSTREAM_REPOS = {
    "电话助手源": {
        "url": "https://apt.htv123.com/",
    },
    "老牌猫源": {
        "url": "https://apt.25mao.com/",
    },
    "px86源": {
        "url": "https://repo.px86.dev/",
    },
    "Hello真皮源": {
        "url": "https://rootless.002599.xyz/",
    },
    "iosdump源": {
        "url": "https://iosdumpzzz.github.io/iosdump.repo/",
    },
    "来了老弟源": {
        "url": "https://laileld.github.io/repo/",
    },
    "乌贼力量源": {
        "url": "https://lclrc.github.io/repo/",
    },
    "赵楠源": {
        "url": "https://invalidunit.github.io/repo/",
    },
    "刀刀源": {
        "url": "https://xiangfeidexiaohuo.github.io/",
    },
    "lenglengyu源": {
        "url": "https://lenglengyu.com/",
        "workers": 1,
        "delay": 0.5,
        "timeout": (10, 30),
        "max_new": 30,
        "headers": {
            "User-Agent": "Sileo/2.5 CoreFoundation/1946.102 Darwin/22.6.0",
            "X-Machine": "iPhone14,2",
            "X-Unique-ID": "0000000000000000000000000000000000000000",
            "X-Firmware": "16.5",
        },
    },
    "季伯之家源": {
        "url": "https://sini921.github.io",
    },
    "CyPwn源": {
        "url": "https://repo.cypwn.xyz/",
        "max_new": 500,
    },
    "搬运工源": {
        "url": "https://byg.iosios.net/",
        "workers": 1,
        "delay": 0.5,
        "timeout": (10, 30),
        "max_new": 500,
        "headers": {
            "User-Agent": "Sileo/2.5 CoreFoundation/1946.102 Darwin/22.6.0",
            "X-Machine": "iPhone14,2",
            "X-Unique-ID": "0000000000000000000000000000000000000000",
            "X-Firmware": "16.5",
        },
    },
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
    except Exception:
        pass
    return None

def scan_local_debs(local_dir):
    os.makedirs(local_dir, exist_ok=True)
    local_packages = {}
    print("\n==========================================")
    print(f"正在扫描自有归档目录: {local_dir} ...")

    for root, _, files in os.walk(local_dir):
        for file in files:
            if not file.endswith(".deb"):
                continue
            full_path = os.path.join(root, file)
            rel_path = os.path.relpath(full_path, MIRROR_DIR).replace("\\", "/")

            control_text = extract_deb_control(full_path)
            if not control_text:
                continue

            pkg_match = re.search(r"^Package:\s*(.+)$", control_text, re.M)
            ver_match = re.search(r"^Version:\s*(.+)$", control_text, re.M)
            name_match = re.search(r"^Name:\s*(.+)$", control_text, re.M)
            arch_match = re.search(r"^Architecture:\s*(.+)$", control_text, re.M)

            if not (pkg_match and ver_match):
                continue

            pkg_id = pkg_match.group(1).strip()
            pkg_ver = ver_match.group(1).strip()
            orig_name = name_match.group(1).strip() if name_match else pkg_id
            arch_str = arch_match.group(1).strip() if arch_match else "unknown"

            safe_ver = re.sub(r"[^a-zA-Z0-9.+~-]", ".", pkg_ver).strip(".")
            unique_local_id = f"local.{pkg_id}.{safe_ver}.{arch_str}".lower()
            display_name = f"{orig_name} [v{pkg_ver}]"

            size, md5_val, sha1_val, sha256_val = get_hashes(full_path)

            cleaned_lines = [
                line for line in control_text.splitlines()
                if not line.startswith(("Package:", "Name:", "Filename:", "Size:", "MD5sum:", "SHA1:", "SHA256:", "Section:"))
            ]
            cleaned_lines.extend([
                f"Package: {unique_local_id}",
                f"Name: {display_name}",
                "Section: 自有归档",
                f"Filename: {rel_path}",
                f"Size: {size}",
                f"MD5sum: {md5_val}",
                f"SHA1: {sha1_val}",
                f"SHA256: {sha256_val}",
            ])

            local_packages[(unique_local_id, pkg_ver)] = "\n".join(cleaned_lines)
            print(f"  [自有归档] {display_name} -> {rel_path}")

    return local_packages
def fetch_upstream_packages(repo_url, headers):
    if not repo_url.endswith("/"):
        repo_url += "/"

    candidates = [
        "Packages.bz2", "Packages.gz", "Packages",
        "dists/stable/main/binary-iphoneos-arm/Packages.bz2",
        "dists/stable/main/binary-iphoneos-arm64/Packages.bz2",
    ]
    try:
        r_resp = requests.get(urljoin(repo_url, "Release"), headers=headers, timeout=(8, 10))
        if r_resp.status_code == 200 and "Suite:" in r_resp.text:
            matches = re.findall(r'\s+([^\s]+Packages(?:\.bz2|\.gz)?)', r_resp.text)
            if matches:
                candidates = list(dict.fromkeys(matches + candidates))
    except Exception:
        pass

    for path in candidates:
        url = urljoin(repo_url, path)
        try:
            resp = requests.get(url, headers=headers, timeout=(8, 15))
            if resp.status_code == 200 and not resp.content[:15].lower().startswith(b"<!doctype"):
                if path.endswith(".bz2"):
                    return bz2.decompress(resp.content).decode("utf-8", errors="ignore")
                elif path.endswith(".gz"):
                    return gzip.decompress(resp.content).decode("utf-8", errors="ignore")
                return resp.text
        except Exception:
            pass
    return None

def download_worker(task, headers, timeout, max_size_mb, delay):
    pkg_id, pkg_ver, upstream_url, local_path, index_rel_path, new_block = task
    try:
        resp = requests.get(upstream_url, headers=headers, stream=True, timeout=timeout)
        if resp.status_code == 200:
            with open(local_path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=16384):
                    f.write(chunk)
            if os.path.getsize(local_path) > max_size_mb * 1024 * 1024:
                os.remove(local_path)
                return False, task
            if delay > 0:
                time.sleep(delay)
            return True, task
    except Exception:
        if os.path.exists(local_path):
            try:
                os.remove(local_path)
            except Exception:
                pass
    return False, task

def sync_all_repos(repo_dict):
    os.makedirs(SYNC_DEBS_DIR, exist_ok=True)
    merged_packages = scan_local_debs(LOCAL_DEBS_DIR)
    local_count = len(merged_packages)

    valid_rel_paths = set()
    total_new = 0

    for repo_name, cfg in repo_dict.items():
        # 兼容字符串或字典两种写法，提取源专属配置
        if isinstance(cfg, str):
            cfg = {"url": cfg}
        repo_url = cfg["url"]
        if not repo_url.endswith("/"):
            repo_url += "/"

        headers = cfg.get("headers", DEFAULT_HEADERS)
        workers = cfg.get("workers", DEFAULT_MAX_WORKERS)
        timeout = cfg.get("timeout", (8, 15))
        max_size_mb = cfg.get("max_size_mb", DEFAULT_MAX_FILE_SIZE_MB)
        max_new = cfg.get("max_new", MAX_NEW_PER_REPO)
        delay = cfg.get("delay", 0.0)

        print("\n==========================================")
        print(f"正在同步 [{repo_name}]: {repo_url} (线程:{workers}, 单次上限:{max_new})")
        index_text = fetch_upstream_packages(repo_url, headers)
        if not index_text:
            print(f"  [失败] 无法获取 [{repo_name}] 的索引")
            continue

        repo_sub_dir = os.path.join(SYNC_DEBS_DIR, repo_name)
        os.makedirs(repo_sub_dir, exist_ok=True)

        blocks = index_text.strip().split("\n\n")
        skipped_dup = 0
        download_tasks = []

        for block in blocks:
            pkg_match = re.search(r"^Package:\s*(.+)$", block, re.M)
            ver_match = re.search(r"^Version:\s*(.+)$", block, re.M)
            filename_match = re.search(r"^Filename:\s*(.+)$", block, re.M)
            sha256_match = re.search(r"^SHA256:\s*([a-fA-F0-9]+)$", block, re.M)
            size_match = re.search(r"^Size:\s*(\d+)$", block, re.M)

            if not (pkg_match and ver_match and filename_match):
                continue
            if size_match and int(size_match.group(1)) > max_size_mb * 1024 * 1024:
                continue

            pkg_id = pkg_match.group(1).strip()
            pkg_ver = ver_match.group(1).strip()
            unique_key = (pkg_id, pkg_ver)

            if unique_key in merged_packages:
                skipped_dup += 1
                continue

            rel_path = filename_match.group(1).strip().lstrip("./")
            orig_deb_name = os.path.basename(rel_path)
            local_deb_path = os.path.join(repo_sub_dir, orig_deb_name)
            index_rel_path = f"debs/{repo_name}/{orig_deb_name}"

            upstream_deb_url = urljoin(repo_url, rel_path)
            expected_sha256 = sha256_match.group(1).lower() if sha256_match else None

            new_block = re.sub(
                r"^Filename:\s*.+$", f"Filename: {index_rel_path}", block, flags=re.M
            )
            if re.search(r"^Section:\s*.+$", new_block, re.M):
                new_block = re.sub(r"^Section:\s*.+$", f"Section: {repo_name}", new_block, flags=re.M)
            else:
                new_block += f"\nSection: {repo_name}"

            need_download = True
            if os.path.exists(local_deb_path) and os.path.getsize(local_deb_path) > 0:
                _, _, _, current_sha256 = get_hashes(local_deb_path)
                if expected_sha256 and current_sha256 == expected_sha256:
                    need_download = False
                elif not expected_sha256:
                    need_download = False

            if need_download:
                # 达到单次新增数量上限（如 500 个）时，剩余未下载的留待下次增量接力，且不写入本次索引防 404
                if len(download_tasks) < max_new:
                    download_tasks.append((pkg_id, pkg_ver, upstream_deb_url, local_deb_path, index_rel_path, new_block))
            else:
                # 本地已存在的插件直接保留进索引并跳过下载
                valid_rel_paths.add(index_rel_path)
                merged_packages[unique_key] = new_block

        if download_tasks:
            print(f"  [并发下载] 本次待拉取 {len(download_tasks)} 个新插件 (上限 {max_new})...")
            repo_downloaded = 0
            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = [
                    executor.submit(download_worker, t, headers, timeout, max_size_mb, delay)
                    for t in download_tasks
                ]
                for future in as_completed(futures):
                    success, task = future.result()
                    if success:
                        pkg_id, pkg_ver, _, _, index_rel_path, new_block = task
                        valid_rel_paths.add(index_rel_path)
                        merged_packages[(pkg_id, pkg_ver)] = new_block
                        repo_downloaded += 1
                        total_new += 1
                        if repo_downloaded % 50 == 0:
                            print(f"    -> [{repo_name}] 已完成 {repo_downloaded}/{len(download_tasks)}")
            print(f"  [完成] [{repo_name}] 本次成功下载 {repo_downloaded}/{len(download_tasks)} 个")

        if skipped_dup > 0:
            print(f"  [去重] 已跳过 {skipped_dup} 个高优先级源中已存在的同版本插件")

    for root, _, files in os.walk(SYNC_DEBS_DIR):
        for file in files:
            if file.endswith(".deb"):
                full_p = os.path.join(root, file)
                rel_p = os.path.relpath(full_p, MIRROR_DIR).replace("\\", "/")
                if rel_p not in valid_rel_paths:
                    os.remove(full_p)
                    print(f"  [清理过期] {rel_p}")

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
            "Architectures: iphoneos-arm iphoneos-arm64 iphoneos-arm64e\n"
            "Components: main\n"
            "Description: Combined personal archive and auto-synced upstream repos\n"
        )
        with open(release_path, "w", encoding="utf-8") as f:
            f.write(release_content)

    print("\n==========================================")
    print(f"全部完成！自有归档: {local_count} 个 | 上游新增: {total_new} 个 | 源内总计: {len(merged_packages)} 个插件。")

if __name__ == "__main__":
    sync_all_repos(UPSTREAM_REPOS)
